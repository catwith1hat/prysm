package pq_das

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/helpers"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/time"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	"github.com/OffchainLabs/prysm/v7/math"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1/attestation"
	"github.com/OffchainLabs/prysm/v7/time/slots"
	"github.com/pkg/errors"
)

// GetCommitteeCountPerSlot partitions active validators of epoch into S audit
// committees per slot targeting TARGET_AUDITED_ATTESTERS_PER_EPOCH per epoch.
func GetCommitteeCountPerSlot(st state.ReadOnlyBeaconState, epoch primitives.Epoch) (uint64, error) {
	cfg := params.BeaconConfig()
	activeCount, err := helpers.ActiveValidatorCount(context.Background(), st, epoch)
	if err != nil {
		return 0, err
	}
	target := cfg.TargetAuditedAttestersPerEpoch
	groups := (activeCount + target - 1) / target
	if groups < 1 {
		groups = 1
	}
	if groups > cfg.MaxCommitteesPerSlotPQDas {
		groups = cfg.MaxCommitteesPerSlotPQDas
	}
	return groups, nil
}

// GetMaxFFGRoundEpochs returns 1 if S == 1, or FFG_ROUND_TIMEOUT_MULTIPLIER * S otherwise.
func GetMaxFFGRoundEpochs(st state.ReadOnlyBeaconState) (uint64, error) {
	s, err := GetCommitteeCountPerSlot(st, time.CurrentEpoch(st))
	if err != nil {
		return 0, err
	}
	if s <= 1 {
		return 1, nil
	}
	return params.BeaconConfig().FFGRoundTimeoutMultiplier * s, nil
}

// IsInInactivityLeak measures finality delay in FFG rounds.
func IsInInactivityLeak(st state.ReadOnlyBeaconState) (bool, error) {
	currentRound, err := st.CurrentFFGRound()
	if err != nil {
		return false, err
	}
	if currentRound <= 1 {
		return false, nil
	}
	finalizedRound, err := st.FinalizedRound()
	if err != nil {
		return false, err
	}
	return (currentRound - 1 - finalizedRound) > params.BeaconConfig().MinRoundsToInactivityPenalty, nil
}

// ComputeSubnetForAttestation maps (slot, committee_index) onto the static pool
// of PQ_DAS_SUBNET_COUNT (= 128) gossipsub attestation subnets.
func ComputeSubnetForAttestation(committeesPerSlot uint64, slot primitives.Slot, committeeIndex primitives.CommitteeIndex) uint64 {
	cfg := params.BeaconConfig()
	slotsSinceEpochStart := uint64(slot % cfg.SlotsPerEpoch)
	committeesSinceEpochStart := committeesPerSlot * slotsSinceEpochStart
	return (committeesSinceEpochStart + uint64(committeeIndex)) % cfg.PQDasSubnetCount
}

// GetProposerAuditSeed derives the deterministic, ungrindable 32-byte audit
// seed from the proposer's verified RANDAO reveal.
func GetProposerAuditSeed(st state.ReadOnlyBeaconState, proposerIdx primitives.ValidatorIndex, randaoReveal []byte) ([32]byte, error) {
	cfg := params.BeaconConfig()
	isPQ, err := IsPQValidator(st, proposerIdx, time.CurrentEpoch(st))
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write(cfg.DomainPQDasAudit[:])
	if isPQ {
		if len(randaoReveal) != VRFProofSize {
			return [32]byte{}, fmt.Errorf("invalid VRF proof length %d, want %d", len(randaoReveal), VRFProofSize)
		}
		h.Write(randaoReveal[:VRFNodeSize])
	} else {
		h.Write(randaoReveal)
		var slotBytes [8]byte
		binary.LittleEndian.PutUint64(slotBytes[:], uint64(st.Slot()))
		h.Write(slotBytes[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ComputeAuditedCommitteeIndex selects the single secret-audited committee for auditedSlot.
func ComputeAuditedCommitteeIndex(auditSeed [32]byte, auditedSlot primitives.Slot, committeeCount uint64) primitives.CommitteeIndex {
	var buf [40]byte
	copy(buf[:32], auditSeed[:])
	binary.LittleEndian.PutUint64(buf[32:], uint64(auditedSlot))
	digest := sha256.Sum256(buf[:])
	return primitives.CommitteeIndex(binary.LittleEndian.Uint64(digest[:8]) % committeeCount)
}

// GetBlockAuditedSlotRange returns the prior un-audited slot(s) audited by a
// block at stateSlot (strictly [stateSlot - 1] when MAX_AUDITED_SLOTS_PER_BLOCK == 1).
func GetBlockAuditedSlotRange(stateSlot, parentSlot primitives.Slot) []primitives.Slot {
	cfg := params.BeaconConfig()
	forkSlot := primitives.Slot(0)
	if cfg.PQDasForkEpoch < cfg.FarFutureEpoch {
		forkSlot, _ = slots.EpochStart(cfg.PQDasForkEpoch)
	}
	sub := primitives.Slot(0)
	if uint64(stateSlot) > cfg.MaxAuditedSlotsPerBlock {
		sub = stateSlot - primitives.Slot(cfg.MaxAuditedSlotsPerBlock)
	}
	startSlot := max(forkSlot, parentSlot, sub)
	if startSlot >= stateSlot {
		return nil
	}
	out := make([]primitives.Slot, 0, stateSlot-startSlot)
	for s := startSlot; s < stateSlot; s++ {
		out = append(out, s)
	}
	return out
}

// RecordAuditedSlots records the secret VRF-audited committee for each slot in
// GetBlockAuditedSlotRange(st.Slot(), parentSlot).
func RecordAuditedSlots(ctx context.Context, st state.BeaconState, parentSlot primitives.Slot, auditSeed [32]byte) error {
	spe := params.BeaconConfig().SlotsPerEpoch
	currentEpoch := time.CurrentEpoch(st)
	for _, auditedSlot := range GetBlockAuditedSlotRange(st.Slot(), parentSlot) {
		attEpoch := slots.ToEpoch(auditedSlot)
		committeeCount, err := GetCommitteeCountPerSlot(st, attEpoch)
		if err != nil {
			return err
		}
		committeeIdx := ComputeAuditedCommitteeIndex(auditSeed, auditedSlot, committeeCount)
		bufIdx := uint64(auditedSlot % spe)
		if attEpoch == currentEpoch {
			bufIdx += uint64(spe)
		}
		entry := &ethpb.AuditedSlot{
			Slot:           auditedSlot,
			CommitteeIndex: committeeIdx,
			CommitteeCount: committeeCount,
			Audited:        true,
		}
		if err := st.SetAuditedSlotAtIndex(bufIdx, entry); err != nil {
			return err
		}
	}
	return nil
}

// IsSlashableAttestationDataPQDas enforces the 3-clause PQ-DAS slashing rules:
//  1. Same-epoch equivocation (distinct attestations in the same epoch)
//  2. FFG double vote (same target.epoch with conflicting target.root or source)
//  3. FFG surround vote (strictly nested source..target spans)
func IsSlashableAttestationDataPQDas(d1, d2 *ethpb.AttestationData) bool {
	if d1 == nil || d2 == nil || d1.Source == nil || d2.Source == nil || d1.Target == nil || d2.Target == nil {
		return false
	}
	sameEpochEquivocation := slots.ToEpoch(d1.Slot) == slots.ToEpoch(d2.Slot) && !attestation.AttDataIsEqual(d1, d2)
	targetRootDiff := bytesutil.ToBytes32(d1.Target.Root) != bytesutil.ToBytes32(d2.Target.Root)
	sourceDiff := d1.Source.Epoch != d2.Source.Epoch || bytesutil.ToBytes32(d1.Source.Root) != bytesutil.ToBytes32(d2.Source.Root)
	ffgDoubleVote := d1.Target.Epoch == d2.Target.Epoch && (targetRootDiff || sourceDiff)
	ffgSurroundVote := d1.Source.Epoch < d2.Source.Epoch && d2.Target.Epoch < d1.Target.Epoch
	return sameEpochEquivocation || ffgDoubleVote || ffgSurroundVote
}

// GetAttesterSlashingSignatureCount returns the total signatures carried by slashings.
func GetAttesterSlashingSignatureCount(body *ethpb.BeaconBlockBodyPQDas) uint64 {
	var total uint64
	for _, s := range body.AttesterSlashings {
		if s == nil {
			continue
		}
		if s.Attestation_1 != nil {
			total += uint64(len(s.Attestation_1.AttestingIndices))
		}
		if s.Attestation_2 != nil {
			total += uint64(len(s.Attestation_2.AttestingIndices))
		}
	}
	return total
}

// GetAttestationSignatureCount returns total attestation + slashing signatures in body.
func GetAttestationSignatureCount(body *ethpb.BeaconBlockBodyPQDas) uint64 {
	total := GetAttesterSlashingSignatureCount(body)
	for _, a := range body.Attestations {
		if a == nil {
			continue
		}
		total += a.AggregationBits.Count()
	}
	return total
}

// HasValidSignatureCounts checks per-block attestation and slashing signature caps.
func HasValidSignatureCounts(body *ethpb.BeaconBlockBodyPQDas) error {
	cfg := params.BeaconConfig()
	if uint64(len(body.Attestations)) > cfg.MaxAttestationsPQDas {
		return fmt.Errorf("too many attestations: %d > %d", len(body.Attestations), cfg.MaxAttestationsPQDas)
	}
	if uint64(len(body.AttesterSlashings)) > cfg.MaxAttesterSlashingsPQDas {
		return fmt.Errorf("too many attester slashings: %d > %d", len(body.AttesterSlashings), cfg.MaxAttesterSlashingsPQDas)
	}
	slashingSigs := GetAttesterSlashingSignatureCount(body)
	if slashingSigs > cfg.MaxAttesterSlashingSignaturesPerBlock {
		return fmt.Errorf("too many attester slashing signatures: %d > %d", slashingSigs, cfg.MaxAttesterSlashingSignaturesPerBlock)
	}
	attSigs := GetAttestationSignatureCount(body)
	if attSigs > cfg.MaxAttestationSignaturesPerBlock {
		return fmt.Errorf("too many attestation signatures: %d > %d", attSigs, cfg.MaxAttestationSignaturesPerBlock)
	}
	return nil
}

// IsAttestationSameSlot checks whether data.slot == block_slot(data.beacon_block_root)
// and differs from the previous slot's block root (matching Gloas/PQ-DAS spec).
func IsAttestationSameSlot(st state.ReadOnlyBeaconState, data *ethpb.AttestationData) (bool, error) {
	if data.Slot == 0 {
		return true, nil
	}
	blockRoot, err := helpers.BlockRootAtSlot(st, data.Slot)
	if err != nil {
		return false, err
	}
	prevBlockRoot, err := helpers.BlockRootAtSlot(st, data.Slot-1)
	if err != nil {
		return false, err
	}
	attRoot := bytesutil.ToBytes32(data.BeaconBlockRoot)
	return attRoot == bytesutil.ToBytes32(blockRoot) && attRoot != bytesutil.ToBytes32(prevBlockRoot), nil
}

// IsAttestationPayloadStatusMatching checks data.index against payload availability at parentSlot.
func IsAttestationPayloadStatusMatching(st state.ReadOnlyBeaconState, data *ethpb.AttestationData, parentSlot primitives.Slot) (bool, error) {
	sameSlot, err := IsAttestationSameSlot(st, data)
	if err != nil {
		return false, err
	}
	if sameSlot {
		if data.CommitteeIndex != 0 {
			return false, errors.New("same-slot attestation must have data.index == 0")
		}
		return true, nil
	}
	avail, err := st.ExecutionPayloadAvailability(parentSlot)
	if err != nil {
		return false, err
	}
	return uint64(data.CommitteeIndex) == avail, nil
}

// GetAttestationParticipationFlagIndices returns participation flags satisfied
// by data within its FFG round context.
func GetAttestationParticipationFlagIndices(
	st state.ReadOnlyBeaconState,
	data *ethpb.AttestationData,
	inclusionDelay primitives.Slot,
	parentSlot primitives.Slot,
) ([]uint8, error) {
	cfg := params.BeaconConfig()
	attEpoch := slots.ToEpoch(data.Slot)
	curRoundStart, err := st.CurrentRoundStartEpoch()
	if err != nil {
		return nil, err
	}

	var (
		justifiedCP     *ethpb.Checkpoint
		roundTargetRoot [32]byte
		expectedTarget  primitives.Epoch
	)
	if attEpoch >= curRoundStart {
		expectedTarget = curRoundStart
		justifiedCP = st.CurrentJustifiedCheckpoint()
		roundTargetRoot, err = st.CurrentRoundTargetRoot()
		if err != nil {
			return nil, err
		}
	} else {
		round, err := st.CurrentFFGRound()
		if err != nil {
			return nil, err
		}
		if round <= 1 {
			return nil, errors.New("attestation predates round 1")
		}
		expectedTarget, err = st.PreviousRoundStartEpoch()
		if err != nil {
			return nil, err
		}
		justifiedCP = st.PreviousJustifiedCheckpoint()
		roundTargetRoot, err = st.PreviousRoundTargetRoot()
		if err != nil {
			return nil, err
		}
	}

	if data.Target.Epoch != expectedTarget {
		return nil, fmt.Errorf("target epoch %d != expected round start epoch %d", data.Target.Epoch, expectedTarget)
	}
	if data.Source.Epoch != justifiedCP.Epoch || bytesutil.ToBytes32(data.Source.Root) != bytesutil.ToBytes32(justifiedCP.Root) {
		return nil, errors.New("attestation source does not match justified checkpoint")
	}

	isMatchingTarget := bytesutil.ToBytes32(data.Target.Root) == roundTargetRoot
	payloadMatches, err := IsAttestationPayloadStatusMatching(st, data, parentSlot)
	if err != nil {
		return nil, err
	}
	blockRoot, err := helpers.BlockRootAtSlot(st, data.Slot)
	if err != nil {
		return nil, err
	}
	isMatchingHead := isMatchingTarget && bytesutil.ToBytes32(data.BeaconBlockRoot) == bytesutil.ToBytes32(blockRoot) && payloadMatches

	var flags []uint8
	sqrtSlots := primitives.Slot(math.IntegerSquareRoot(uint64(cfg.SlotsPerEpoch)))
	if inclusionDelay <= sqrtSlots {
		flags = append(flags, cfg.TimelySourceFlagIndex)
	}
	if isMatchingTarget {
		flags = append(flags, cfg.TimelyTargetFlagIndex)
	}
	if isMatchingHead && inclusionDelay == cfg.MinAttestationInclusionDelay {
		flags = append(flags, cfg.TimelyHeadFlagIndex)
	}
	return flags, nil
}
