package pq_das

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/helpers"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/pq_das"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/time"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	"github.com/OffchainLabs/prysm/v7/math"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/time/slots"
)

// CheckpointKey is a comparable representation of an FFG Checkpoint.
type CheckpointKey struct {
	Epoch primitives.Epoch
	Root  [32]byte
}

func checkpointKey(cp *ethpb.Checkpoint) CheckpointKey {
	if cp == nil {
		return CheckpointKey{}
	}
	return CheckpointKey{Epoch: cp.Epoch, Root: bytesutil.ToBytes32(cp.Root)}
}

// LatestMessage tracks a validator's latest verified vote in fork choice.
type LatestMessage struct {
	Slot           primitives.Slot
	Root           [32]byte
	PayloadPresent bool
}

// Store implements the PQ-DAS fork-choice Store per specs/_features/pq_das/fork-choice.md.
type Store struct {
	GenesisTime                   uint64
	TimeMS                        uint64
	JustifiedCheckpoint           CheckpointKey
	FinalizedCheckpoint           CheckpointKey
	UnrealizedJustifiedCheckpoint CheckpointKey
	UnrealizedFinalizedCheckpoint CheckpointKey
	ProposerBoostRoot             [32]byte
	EquivocatingIndices           map[primitives.ValidatorIndex]struct{}
	Blocks                        map[[32]byte]*ethpb.BeaconBlockPQDas
	BlockStates                   map[[32]byte]state.BeaconState
	CheckpointStates              map[CheckpointKey]state.BeaconState
	LatestMessages                map[primitives.ValidatorIndex]LatestMessage
	PayloadsVerified              map[[32]byte]bool
	PayloadTimelinessVote         map[[32]byte][]*bool
	PayloadDataAvailabilityVote   map[[32]byte][]*bool
	HeadRoot                      [32]byte
}

// NewStore initializes a Store from an anchor state and anchor block.
func NewStore(anchorState state.BeaconState, anchorBlock *ethpb.BeaconBlockPQDas) (*Store, error) {
	if anchorState == nil || anchorBlock == nil {
		return nil, errors.New("nil anchor state or block")
	}
	anchorRoot, err := anchorBlock.HashTreeRoot()
	if err != nil {
		return nil, err
	}
	anchorEpoch := time.CurrentEpoch(anchorState)
	cp := CheckpointKey{Epoch: anchorEpoch, Root: anchorRoot}
	genUnix := uint64(anchorState.GenesisTime().Unix())
	return &Store{
		GenesisTime:                   genUnix,
		TimeMS:                        genUnix*1000 + uint64(anchorState.Slot())*params.BeaconConfig().SlotDurationMilliseconds,
		JustifiedCheckpoint:           cp,
		FinalizedCheckpoint:           cp,
		UnrealizedJustifiedCheckpoint: cp,
		UnrealizedFinalizedCheckpoint: cp,
		EquivocatingIndices:           make(map[primitives.ValidatorIndex]struct{}),
		Blocks:                        map[[32]byte]*ethpb.BeaconBlockPQDas{anchorRoot: anchorBlock},
		BlockStates:                   map[[32]byte]state.BeaconState{anchorRoot: anchorState.Copy()},
		CheckpointStates:              map[CheckpointKey]state.BeaconState{cp: anchorState.Copy()},
		LatestMessages:                make(map[primitives.ValidatorIndex]LatestMessage),
		PayloadsVerified:              make(map[[32]byte]bool),
		PayloadTimelinessVote:         map[[32]byte][]*bool{anchorRoot: make([]*bool, fieldparams.PTCSizePQDas)},
		PayloadDataAvailabilityVote:   map[[32]byte][]*bool{anchorRoot: make([]*bool, fieldparams.PTCSizePQDas)},
		HeadRoot:                      anchorRoot,
	}, nil
}

// CurrentSlot returns the current slot derived from store time.
func (s *Store) CurrentSlot() primitives.Slot {
	cfg := params.BeaconConfig()
	genesisMS := s.GenesisTime * 1000
	if s.TimeMS <= genesisMS {
		return cfg.GenesisSlot
	}
	return primitives.Slot((s.TimeMS - genesisMS) / cfg.SlotDurationMilliseconds)
}

// CurrentEpoch returns the current store epoch.
func (s *Store) CurrentEpoch() primitives.Epoch {
	return slots.ToEpoch(s.CurrentSlot())
}

// GetHeadState returns the beacon state at HeadRoot.
func (s *Store) GetHeadState() state.ReadOnlyBeaconState {
	if s.HeadRoot != ([32]byte{}) {
		if st, ok := s.BlockStates[s.HeadRoot]; ok {
			return st
		}
	}
	for _, st := range s.BlockStates {
		return st
	}
	return nil
}

// GetBlockEpoch returns the epoch of root's block slot.
func (s *Store) GetBlockEpoch(root [32]byte) primitives.Epoch {
	if blk, ok := s.Blocks[root]; ok {
		return slots.ToEpoch(blk.Slot)
	}
	return 0
}

// GetBlockSlot returns root's block slot.
func (s *Store) GetBlockSlot(root [32]byte) primitives.Slot {
	if blk, ok := s.Blocks[root]; ok {
		return blk.Slot
	}
	return 0
}

// GetAncestorRoot returns the ancestor of root at or before slot.
func (s *Store) GetAncestorRoot(root [32]byte, slot primitives.Slot) [32]byte {
	cur := root
	for {
		blk, ok := s.Blocks[cur]
		if !ok || blk.Slot <= slot {
			return cur
		}
		parent := bytesutil.ToBytes32(blk.ParentRoot)
		if _, ok := s.Blocks[parent]; !ok {
			return cur
		}
		cur = parent
	}
}

// GetCheckpointBlock returns the block root at epoch start on root's chain.
func (s *Store) GetCheckpointBlock(root [32]byte, epoch primitives.Epoch) [32]byte {
	epochStart, _ := slots.EpochStart(epoch)
	return s.GetAncestorRoot(root, epochStart)
}

// GetCheckpointForBlock returns CheckpointKey(epoch, checkpointBlock(root, epoch)).
func (s *Store) GetCheckpointForBlock(root [32]byte, epoch primitives.Epoch) CheckpointKey {
	return CheckpointKey{Epoch: epoch, Root: s.GetCheckpointBlock(root, epoch)}
}

// IsAncestor reports whether ancestor is equal to or an ancestor of descendant.
func (s *Store) IsAncestor(descendant, ancestor [32]byte) bool {
	if descendant == ancestor {
		return true
	}
	cur := descendant
	for {
		blk, ok := s.Blocks[cur]
		if !ok {
			return false
		}
		parent := bytesutil.ToBytes32(blk.ParentRoot)
		if parent == ancestor {
			return true
		}
		if parent == cur {
			return false
		}
		cur = parent
	}
}

// GetAncestorRoots returns roots strictly after startExclusive up to tip (oldest first).
func (s *Store) GetAncestorRoots(tip, startExclusive [32]byte) [][32]byte {
	var rev [][32]byte
	cur := tip
	for cur != startExclusive {
		blk, ok := s.Blocks[cur]
		if !ok {
			return nil
		}
		rev = append(rev, cur)
		parent := bytesutil.ToBytes32(blk.ParentRoot)
		if parent == cur {
			return nil
		}
		cur = parent
	}
	slices.Reverse(rev)
	return rev
}

// GetCheckpointState retrieves (or caches via block state) checkpoint state,
// clamping pre-fork checkpoint epochs up to PQ_DAS_FORK_EPOCH.
func (s *Store) GetCheckpointState(cp CheckpointKey) (state.ReadOnlyBeaconState, error) {
	cfg := params.BeaconConfig()
	if cfg.PQDasForkEpoch < cfg.FarFutureEpoch && cp.Epoch < cfg.PQDasForkEpoch {
		cp.Epoch = cfg.PQDasForkEpoch
	}
	if st, ok := s.CheckpointStates[cp]; ok {
		return st, nil
	}
	st, ok := s.BlockStates[cp.Root]
	if !ok {
		return nil, fmt.Errorf("checkpoint root %#x not found in store", cp.Root)
	}
	cpCopy := st.Copy()
	s.CheckpointStates[cp] = cpCopy
	return cpCopy, nil
}

// HasPayloadVoteMargin returns true iff yes votes exceed no votes by more than
// PROPOSER_SCORE_BOOST percent of len(votes).
func HasPayloadVoteMargin(votes []*bool) bool {
	score := 0
	for _, v := range votes {
		if v == nil {
			continue
		}
		if *v {
			score++
		} else {
			score--
		}
	}
	threshold := int(uint64(len(votes)) * params.BeaconConfig().ProposerScoreBoost / 100)
	return score > threshold
}

func payloadMajority(votes []*bool) bool {
	yes := 0
	for _, v := range votes {
		if v != nil && *v {
			yes++
		}
	}
	return yes > len(votes)/2
}

// ShouldExtendPayload implements the PQ-DAS gossip-only PTC margin defense.
func (s *Store) ShouldExtendPayload(root [32]byte) bool {
	if !s.PayloadsVerified[root] {
		return false
	}
	tVotes := s.PayloadTimelinessVote[root]
	dVotes := s.PayloadDataAvailabilityVote[root]
	timely := payloadMajority(tVotes) && HasPayloadVoteMargin(tVotes)
	available := payloadMajority(dVotes) && HasPayloadVoteMargin(dVotes)
	if timely && available {
		return true
	}
	if s.ProposerBoostRoot == ([32]byte{}) {
		return true
	}
	boostBlk, ok := s.Blocks[s.ProposerBoostRoot]
	if !ok {
		return true
	}
	return bytesutil.ToBytes32(boostBlk.ParentRoot) != root
}

// CalculateCommitteeFraction scales PROPOSER_SCORE_BOOST and reorg thresholds
// to ONE audited committee weight: total_unslashed_balance // (SLOTS_PER_EPOCH * S).
func CalculateCommitteeFraction(st state.ReadOnlyBeaconState, committeePercent uint64) (uint64, error) {
	epoch := time.CurrentEpoch(st)
	var total uint64
	for _, val := range st.ValidatorsReadOnlySeq() {
		if helpers.IsActiveValidatorUsingTrie(val, epoch) && !val.Slashed() {
			total += val.EffectiveBalance()
		}
	}
	s, err := pq_das.GetCommitteeCountPerSlot(st, epoch)
	if err != nil {
		return 0, err
	}
	auditedWeight := total / (uint64(params.BeaconConfig().SlotsPerEpoch) * s)
	return (auditedWeight * committeePercent) / 100, nil
}

// IsFinalizationOk measures finality delay in FFG rounds.
func (s *Store) IsFinalizationOk() (bool, error) {
	headState := s.GetHeadState()
	if headState == nil {
		return false, errors.New("empty head state")
	}
	curRound, err := headState.CurrentFFGRound()
	if err != nil {
		return false, err
	}
	finRound, err := headState.FinalizedRound()
	if err != nil {
		return false, err
	}
	var diff uint64
	if curRound > finRound {
		diff = curRound - finRound
	}
	return diff <= uint64(params.BeaconConfig().ReorgMaxEpochsSinceFinalization), nil
}

// GetAttestationScore computes canonical audited LMD-GHOST support for root.
func (s *Store) GetAttestationScore(root [32]byte, balanceSource state.ReadOnlyBeaconState) uint64 {
	epoch := time.CurrentEpoch(balanceSource)
	var total uint64
	for idx, msg := range s.LatestMessages {
		if _, eq := s.EquivocatingIndices[idx]; eq {
			continue
		}
		if int(idx) >= balanceSource.NumValidators() {
			continue
		}
		val, err := balanceSource.ValidatorAtIndexReadOnly(idx)
		if err != nil || !helpers.IsActiveValidatorUsingTrie(val, epoch) || val.Slashed() {
			continue
		}
		if s.IsAncestor(msg.Root, root) {
			total += val.EffectiveBalance()
		}
	}
	return total
}

// IsHeadWeak compares head weight against REORG_HEAD_WEIGHT_THRESHOLD of ONE
// audited committee, normalizing equivocator stake by S and bounds-checking
// index < len(justifiedState.validators).
func (s *Store) IsHeadWeak(ctx context.Context, headRoot [32]byte) (bool, error) {
	justifiedState, err := s.GetCheckpointState(s.JustifiedCheckpoint)
	if err != nil {
		return false, err
	}
	reorgThreshold, err := CalculateCommitteeFraction(justifiedState, params.BeaconConfig().ReorgHeadWeightThreshold)
	if err != nil {
		return false, err
	}
	headState, ok := s.BlockStates[headRoot]
	if !ok {
		return false, errors.New("head root not in block states")
	}
	headBlk := s.Blocks[headRoot]
	epoch := slots.ToEpoch(headBlk.Slot)
	headWeight := s.GetAttestationScore(headRoot, justifiedState)

	sCount, err := pq_das.GetCommitteeCountPerSlot(headState, epoch)
	if err != nil {
		return false, err
	}
	numJustified := justifiedState.NumValidators()
	var equivWeight uint64
	for ci := uint64(0); ci < sCount; ci++ {
		committee, err := helpers.BeaconCommitteeFromState(ctx, headState, headBlk.Slot, primitives.CommitteeIndex(ci))
		if err != nil {
			return false, err
		}
		for _, idx := range committee {
			if _, eq := s.EquivocatingIndices[idx]; !eq || int(idx) >= numJustified {
				continue
			}
			val, err := justifiedState.ValidatorAtIndexReadOnly(idx)
			if err == nil {
				equivWeight += val.EffectiveBalance()
			}
		}
	}
	headWeight += equivWeight / sCount
	return headWeight < reorgThreshold, nil
}

// GetCurrentTarget returns the active FFG round target checkpoint on head.
func (s *Store) GetCurrentTarget() (CheckpointKey, error) {
	headState := s.GetHeadState()
	if headState == nil {
		return CheckpointKey{}, errors.New("empty head state")
	}
	roundStart, err := headState.CurrentRoundStartEpoch()
	if err != nil {
		return CheckpointKey{}, err
	}
	return s.GetCheckpointForBlock(s.HeadRoot, roundStart), nil
}

// GetCurrentTargetScore sums effective balances of unslashed non-equivocating
// validators whose latest message was cast in epoch >= current_round_start_epoch
// for the active FFG round target.
func (s *Store) GetCurrentTargetScore() (uint64, error) {
	target, err := s.GetCurrentTarget()
	if err != nil {
		return 0, err
	}
	headState := s.GetHeadState()
	roundStart, err := headState.CurrentRoundStartEpoch()
	if err != nil {
		return 0, err
	}
	epoch := time.CurrentEpoch(headState)
	var total uint64
	for idx, msg := range s.LatestMessages {
		if _, eq := s.EquivocatingIndices[idx]; eq {
			continue
		}
		if slots.ToEpoch(msg.Slot) < roundStart {
			continue
		}
		if s.GetCheckpointForBlock(msg.Root, roundStart) != target {
			continue
		}
		val, err := headState.ValidatorAtIndexReadOnly(idx)
		if err != nil || !helpers.IsActiveValidatorUsingTrie(val, epoch) || val.Slashed() {
			continue
		}
		total += val.EffectiveBalance()
	}
	return total, nil
}

// ValidateOnAttestation enforces PQ-DAS fork-choice attestation validation.
func (s *Store) ValidateOnAttestation(att *ethpb.AttestationPQDas, isFromBlock bool) error {
	if att == nil || att.Data == nil || att.Data.Target == nil || att.Data.Source == nil {
		return errors.New("nil attestation or data")
	}
	data := att.Data
	cfg := params.BeaconConfig()
	attEpoch := slots.ToEpoch(data.Slot)
	if cfg.PQDasForkEpoch < cfg.FarFutureEpoch {
		if attEpoch < cfg.PQDasForkEpoch || data.Target.Epoch < cfg.PQDasForkEpoch {
			return errors.New("pre-fork attestation")
		}
	}
	if data.Target.Epoch > attEpoch {
		return errors.New("target epoch after attestation epoch")
	}
	if !isFromBlock {
		curEpoch := s.CurrentEpoch()
		prevEpoch := primitives.Epoch(0)
		if curEpoch > 0 {
			prevEpoch = curEpoch - 1
		}
		if attEpoch != curEpoch && attEpoch != prevEpoch {
			return errors.New("attestation outside current/previous epoch")
		}
	}
	targetRoot := bytesutil.ToBytes32(data.Target.Root)
	blockRoot := bytesutil.ToBytes32(data.BeaconBlockRoot)
	blk, ok := s.Blocks[blockRoot]
	if !ok {
		return errors.New("unknown beacon block root")
	}
	if _, ok := s.Blocks[targetRoot]; !ok {
		return errors.New("unknown target root")
	}
	if blk.Slot > data.Slot {
		return errors.New("attestation precedes attested block")
	}
	if data.CommitteeIndex >= 2 {
		return errors.New("invalid data.index")
	}
	if blk.Slot == data.Slot && data.CommitteeIndex != 0 {
		return errors.New("same-slot attestation must have data.index == 0")
	}
	if data.CommitteeIndex == 1 && !s.PayloadsVerified[blockRoot] {
		return errors.New("attested payload not verified")
	}
	if s.GetCheckpointBlock(blockRoot, data.Target.Epoch) != targetRoot {
		return errors.New("target root mismatch")
	}
	if s.CurrentSlot() < data.Slot+1 {
		return errors.New("attestation not yet mature")
	}
	return nil
}

// OnAttestation validates att resolving committees and dual BLS/XMSS keys at
// compute_epoch_at_slot(data.slot).
func (s *Store) OnAttestation(ctx context.Context, att *ethpb.AttestationPQDas, isFromBlock bool) error {
	if err := s.ValidateOnAttestation(att, isFromBlock); err != nil {
		return err
	}
	data := att.Data
	attEpoch := slots.ToEpoch(data.Slot)
	attCP := s.GetCheckpointForBlock(bytesutil.ToBytes32(data.BeaconBlockRoot), attEpoch)
	attState, err := s.GetCheckpointState(attCP)
	if err != nil {
		return err
	}
	indexed, err := pq_das.GetIndexedAttestation(ctx, attState, att)
	if err != nil {
		return err
	}
	if err := pq_das.IsValidIndexedAttestation(attState, indexed); err != nil {
		return err
	}
	blockRoot := bytesutil.ToBytes32(data.BeaconBlockRoot)
	for _, rawIdx := range indexed.AttestingIndices {
		idx := primitives.ValidatorIndex(rawIdx)
		if prev, ok := s.LatestMessages[idx]; !ok || data.Slot > prev.Slot {
			s.LatestMessages[idx] = LatestMessage{
				Slot:           data.Slot,
				Root:           blockRoot,
				PayloadPresent: data.CommitteeIndex == 1,
			}
		}
	}
	return nil
}

// OnAttesterSlashing verifies slashable evidence against get_head_state(store).
func (s *Store) OnAttesterSlashing(as *ethpb.AttesterSlashingPQDas) error {
	if as == nil || as.Attestation_1 == nil || as.Attestation_2 == nil {
		return errors.New("nil attester slashing")
	}
	if !pq_das.IsSlashableAttestationDataPQDas(as.Attestation_1.Data, as.Attestation_2.Data) {
		return errors.New("attestation data not slashable under 3-clause rules")
	}
	headState := s.GetHeadState()
	if headState == nil {
		return errors.New("empty head state")
	}
	if err := pq_das.IsValidIndexedAttestation(headState, as.Attestation_1); err != nil {
		return err
	}
	if err := pq_das.IsValidIndexedAttestation(headState, as.Attestation_2); err != nil {
		return err
	}
	seen := make(map[uint64]struct{}, len(as.Attestation_1.AttestingIndices))
	for _, idx := range as.Attestation_1.AttestingIndices {
		seen[idx] = struct{}{}
	}
	for _, idx := range as.Attestation_2.AttestingIndices {
		if _, ok := seen[idx]; ok {
			s.EquivocatingIndices[primitives.ValidatorIndex(idx)] = struct{}{}
		}
	}
	return nil
}

// ShouldAbandonBlockFromSampledSubnets implements conservative high-margin
// (80% observed, 70% against) off-chain sampled block abandonment.
func ShouldAbandonBlockFromSampledSubnets(
	ctx context.Context,
	st state.ReadOnlyBeaconState,
	slot primitives.Slot,
	blockRoot [32]byte,
	sampledSubnets []uint64,
	observedVotes map[primitives.ValidatorIndex][32]byte,
) (bool, error) {
	epoch := slots.ToEpoch(slot)
	sCount, err := pq_das.GetCommitteeCountPerSlot(st, epoch)
	if err != nil {
		return false, err
	}
	subnetSet := make(map[uint64]struct{}, len(sampledSubnets))
	for _, sn := range sampledSubnets {
		subnetSet[sn] = struct{}{}
	}
	sampledVals := make(map[primitives.ValidatorIndex]struct{})
	for ci := uint64(0); ci < sCount; ci++ {
		sn := pq_das.ComputeSubnetForAttestation(sCount, slot, primitives.CommitteeIndex(ci))
		if _, ok := subnetSet[sn]; !ok {
			continue
		}
		committee, err := helpers.BeaconCommitteeFromState(ctx, st, slot, primitives.CommitteeIndex(ci))
		if err != nil {
			return false, err
		}
		for _, idx := range committee {
			val, err := st.ValidatorAtIndexReadOnly(idx)
			if err == nil && !val.Slashed() {
				sampledVals[idx] = struct{}{}
			}
		}
	}
	if len(sampledVals) == 0 {
		return false, nil
	}
	var totalStake, observedStake, againstStake uint64
	for idx := range sampledVals {
		val, err := st.ValidatorAtIndexReadOnly(idx)
		if err != nil {
			continue
		}
		bal := val.EffectiveBalance()
		totalStake += bal
		if voted, ok := observedVotes[idx]; ok {
			observedStake += bal
			if voted != blockRoot {
				againstStake += bal
			}
		}
	}
	if totalStake == 0 {
		return false, nil
	}
	if observedStake*params.SampledAbandonmentScale < totalStake*params.SampledAbandonmentMinObservationBPS {
		return false, nil
	}
	return againstStake*params.SampledAbandonmentScale >= observedStake*params.SampledAbandonmentAgainstThresholdBPS, nil
}

// IsSupernodeFFGConfirmed returns true iff >= 2/3 of total active effective
// balance has cast verified slashable target votes across the 128 subnets.
func IsSupernodeFFGConfirmed(ctx context.Context, st state.ReadOnlyBeaconState, voters map[primitives.ValidatorIndex]struct{}) bool {
	epoch := time.CurrentEpoch(st)
	numVals := st.NumValidators()
	var votedBalance uint64
	for idx := range voters {
		if int(idx) >= numVals {
			continue
		}
		val, err := st.ValidatorAtIndexReadOnly(idx)
		if err == nil && helpers.IsActiveValidatorUsingTrie(val, epoch) && !val.Slashed() {
			votedBalance += val.EffectiveBalance()
		}
	}
	if votedBalance == 0 {
		return false
	}
	totalActive, err := helpers.TotalActiveBalance(ctx, st)
	if err != nil || totalActive == 0 {
		return false
	}
	return votedBalance*3 >= totalActive*2
}

// --- Supernode Fast Confirmation Rule (fast-confirmation.md) ---

type EvidenceKey struct {
	Epoch          primitives.Epoch
	ValidatorIndex primitives.ValidatorIndex
}

type AttestationEvidence struct {
	Data      *ethpb.AttestationData
	Signature []byte
}

// SupernodeFastConfirmationStore runs alongside canonical Store on 128-subnet
// supernodes without mutating store.LatestMessages.
type SupernodeFastConfirmationStore struct {
	Store                                    *Store
	ConfirmedRoot                            [32]byte
	GossipLatestMessages                     map[primitives.ValidatorIndex]LatestMessage
	GossipEquivocatingIndices                map[primitives.ValidatorIndex]struct{}
	EpochEvidence                            map[EvidenceKey]AttestationEvidence
	RoundEvidence                            map[primitives.ValidatorIndex]map[primitives.Epoch]AttestationEvidence
	SupernodeTargetVotes                     map[CheckpointKey]map[primitives.ValidatorIndex]struct{}
	SupernodeJustifiedCheckpoint             CheckpointKey
	PreviousEpochObservedJustifiedCheckpoint CheckpointKey
	CurrentEpochObservedJustifiedCheckpoint  CheckpointKey
	PreviousEpochGreatestJustifiedCheckpoint CheckpointKey
	PreviousSlotHead                         [32]byte
	CurrentSlotHead                          [32]byte
}

// GetSupernodeFastConfirmationStore initializes a SupernodeFastConfirmationStore.
func GetSupernodeFastConfirmationStore(store *Store) *SupernodeFastConfirmationStore {
	eq := make(map[primitives.ValidatorIndex]struct{}, len(store.EquivocatingIndices))
	maps.Copy(eq, store.EquivocatingIndices)
	return &SupernodeFastConfirmationStore{
		Store:                                    store,
		ConfirmedRoot:                            store.FinalizedCheckpoint.Root,
		GossipLatestMessages:                     make(map[primitives.ValidatorIndex]LatestMessage),
		GossipEquivocatingIndices:                eq,
		EpochEvidence:                            make(map[EvidenceKey]AttestationEvidence),
		RoundEvidence:                            make(map[primitives.ValidatorIndex]map[primitives.Epoch]AttestationEvidence),
		SupernodeTargetVotes:                     make(map[CheckpointKey]map[primitives.ValidatorIndex]struct{}),
		SupernodeJustifiedCheckpoint:             store.JustifiedCheckpoint,
		PreviousEpochObservedJustifiedCheckpoint: store.FinalizedCheckpoint,
		CurrentEpochObservedJustifiedCheckpoint:  store.FinalizedCheckpoint,
		PreviousEpochGreatestJustifiedCheckpoint: store.JustifiedCheckpoint,
		PreviousSlotHead:                         store.FinalizedCheckpoint.Root,
		CurrentSlotHead:                          store.FinalizedCheckpoint.Root,
	}
}

// BuildSingleAttesterSlashing constructs a 1-validator on-chain AttesterSlashingPQDas.
func BuildSingleAttesterSlashing(
	idx primitives.ValidatorIndex,
	d1 *ethpb.AttestationData, s1 []byte,
	d2 *ethpb.AttestationData, s2 []byte,
) *ethpb.AttesterSlashingPQDas {
	return &ethpb.AttesterSlashingPQDas{
		Attestation_1: &ethpb.IndexedAttestationPQDas{
			AttestingIndices: []uint64{uint64(idx)},
			Data:             d1,
			Signatures:       [][]byte{bytes.Clone(s1)},
		},
		Attestation_2: &ethpb.IndexedAttestationPQDas{
			AttestingIndices: []uint64{uint64(idx)},
			Data:             d2,
			Signatures:       [][]byte{bytes.Clone(s2)},
		},
	}
}

// PruneSupernodeEvidence bounds rolling slashing evidence.
func PruneSupernodeEvidence(fcr *SupernodeFastConfirmationStore, retainEpochs, retainRounds uint64) {
	curEpoch := fcr.Store.CurrentEpoch()
	minEpoch := primitives.Epoch(0)
	if uint64(curEpoch) > retainEpochs {
		minEpoch = curEpoch - primitives.Epoch(retainEpochs)
	}
	for k := range fcr.EpochEvidence {
		if k.Epoch < minEpoch {
			delete(fcr.EpochEvidence, k)
		}
	}
	for valIdx, rounds := range fcr.RoundEvidence {
		if uint64(len(rounds)) <= retainRounds {
			continue
		}
		keys := slices.Sorted(maps.Keys(rounds))
		for _, ep := range keys[:uint64(len(keys))-retainRounds] {
			delete(rounds, ep)
		}
		fcr.RoundEvidence[valIdx] = rounds
	}
}

// GetSupernodeSlotCommittee returns all validators assigned across all S committees of slot.
func GetSupernodeSlotCommittee(ctx context.Context, store *Store, slot primitives.Slot) (map[primitives.ValidatorIndex]struct{}, error) {
	st := store.GetHeadState()
	sCount, err := pq_das.GetCommitteeCountPerSlot(st, slots.ToEpoch(slot))
	if err != nil {
		return nil, err
	}
	out := make(map[primitives.ValidatorIndex]struct{})
	for ci := uint64(0); ci < sCount; ci++ {
		c, err := helpers.BeaconCommitteeFromState(ctx, st, slot, primitives.CommitteeIndex(ci))
		if err != nil {
			return nil, err
		}
		for _, idx := range c {
			out[idx] = struct{}{}
		}
	}
	return out, nil
}

// GetSupernodeEquivocatingIndices returns the union of on-chain and gossip equivocators.
func GetSupernodeEquivocatingIndices(fcr *SupernodeFastConfirmationStore) map[primitives.ValidatorIndex]struct{} {
	out := make(map[primitives.ValidatorIndex]struct{}, len(fcr.Store.EquivocatingIndices)+len(fcr.GossipEquivocatingIndices))
	maps.Copy(out, fcr.Store.EquivocatingIndices)
	maps.Copy(out, fcr.GossipEquivocatingIndices)
	return out
}

// GetSupernodeAttestationScore sums unsampled gossip LMD-GHOST support for root.
func GetSupernodeAttestationScore(fcr *SupernodeFastConfirmationStore, root [32]byte, balanceSource state.ReadOnlyBeaconState) uint64 {
	store := fcr.Store
	currentSlot := store.CurrentSlot()
	equiv := GetSupernodeEquivocatingIndices(fcr)
	epoch := time.CurrentEpoch(balanceSource)
	var total uint64
	for idx, msg := range fcr.GossipLatestMessages {
		if _, eq := equiv[idx]; eq || msg.Slot >= currentSlot || int(idx) >= balanceSource.NumValidators() {
			continue
		}
		val, err := balanceSource.ValidatorAtIndexReadOnly(idx)
		if err != nil || !helpers.IsActiveValidatorUsingTrie(val, epoch) || val.Slashed() {
			continue
		}
		if store.IsAncestor(msg.Root, root) {
			total += val.EffectiveBalance()
		}
	}
	return total
}

func isFullValidatorSetCovered(startSlot, endSlot primitives.Slot) bool {
	return endSlot >= startSlot && uint64(endSlot-startSlot+1) >= uint64(params.BeaconConfig().SlotsPerEpoch)
}

// ComputeSupernodeCommitteeWeightBetweenSlots computes active stake across [startSlot, endSlot].
func ComputeSupernodeCommitteeWeightBetweenSlots(ctx context.Context, store *Store, balanceSource state.ReadOnlyBeaconState, startSlot, endSlot primitives.Slot) (uint64, error) {
	if startSlot > endSlot {
		return 0, nil
	}
	if isFullValidatorSetCovered(startSlot, endSlot) {
		return helpers.TotalActiveBalance(ctx, balanceSource)
	}
	participants := make(map[primitives.ValidatorIndex]struct{})
	for slot := startSlot; slot <= endSlot; slot++ {
		c, err := GetSupernodeSlotCommittee(ctx, store, slot)
		if err != nil {
			return 0, err
		}
		maps.Copy(participants, c)
	}
	epoch := time.CurrentEpoch(balanceSource)
	numVals := balanceSource.NumValidators()
	var total uint64
	for idx := range participants {
		if int(idx) >= numVals {
			continue
		}
		val, err := balanceSource.ValidatorAtIndexReadOnly(idx)
		if err == nil && helpers.IsActiveValidatorUsingTrie(val, epoch) {
			total += val.EffectiveBalance()
		}
	}
	return total, nil
}

// GetSupernodeEquivocationScore returns equivocator stake in [startSlot, endSlot].
func GetSupernodeEquivocationScore(ctx context.Context, fcr *SupernodeFastConfirmationStore, balanceSource state.ReadOnlyBeaconState, startSlot, endSlot primitives.Slot) (uint64, error) {
	if startSlot > endSlot {
		return 0, nil
	}
	equiv := GetSupernodeEquivocatingIndices(fcr)
	participants := make(map[primitives.ValidatorIndex]struct{})
	for slot := startSlot; slot <= endSlot; slot++ {
		c, err := GetSupernodeSlotCommittee(ctx, fcr.Store, slot)
		if err != nil {
			return 0, err
		}
		maps.Copy(participants, c)
	}
	epoch := time.CurrentEpoch(balanceSource)
	numVals := balanceSource.NumValidators()
	var total uint64
	for idx := range participants {
		if _, eq := equiv[idx]; !eq || int(idx) >= numVals {
			continue
		}
		val, err := balanceSource.ValidatorAtIndexReadOnly(idx)
		if err == nil && helpers.IsActiveValidatorUsingTrie(val, epoch) {
			total += val.EffectiveBalance()
		}
	}
	return total, nil
}

// ComputeSupernodeAdversarialWeight computes max remaining Byzantine stake in [startSlot, endSlot].
func ComputeSupernodeAdversarialWeight(ctx context.Context, fcr *SupernodeFastConfirmationStore, balanceSource state.ReadOnlyBeaconState, startSlot, endSlot primitives.Slot) (uint64, error) {
	maxW, err := ComputeSupernodeCommitteeWeightBetweenSlots(ctx, fcr.Store, balanceSource, startSlot, endSlot)
	if err != nil {
		return 0, err
	}
	maxAdv := (maxW / 100) * params.BeaconConfig().ConfirmationByzantineThreshold
	eqScore, err := GetSupernodeEquivocationScore(ctx, fcr, balanceSource, startSlot, endSlot)
	if err != nil {
		return 0, err
	}
	if maxAdv > eqScore {
		return maxAdv - eqScore, nil
	}
	return 0, nil
}

// ComputeSupernodeProposerScore returns the FULL-SLOT proposer boost equivalent.
// Unlike lean-node calculate_committee_fraction, this MUST NOT divide by S.
func ComputeSupernodeProposerScore(balanceSource state.ReadOnlyBeaconState) uint64 {
	epoch := time.CurrentEpoch(balanceSource)
	var total uint64
	for _, val := range balanceSource.ValidatorsReadOnlySeq() {
		if helpers.IsActiveValidatorUsingTrie(val, epoch) && !val.Slashed() {
			total += val.EffectiveBalance()
		}
	}
	fullSlotWeight := total / uint64(params.BeaconConfig().SlotsPerEpoch)
	return (fullSlotWeight * params.BeaconConfig().ProposerScoreBoost) / 100
}

// ComputeSupernodeSamplingMargin returns the finite-sample concentration buffer
// scaling as sqrt(num_slots); collapses to 0 when S <= 1.
func ComputeSupernodeSamplingMargin(ctx context.Context, balanceSource state.ReadOnlyBeaconState, startSlot, endSlot primitives.Slot) (uint64, error) {
	if startSlot > endSlot {
		return 0, nil
	}
	sCount, err := pq_das.GetCommitteeCountPerSlot(balanceSource, time.CurrentEpoch(balanceSource))
	if err != nil {
		return 0, err
	}
	if sCount <= 1 {
		return 0, nil
	}
	totalActive, err := helpers.TotalActiveBalance(ctx, balanceSource)
	if err != nil {
		return 0, err
	}
	numSlots := uint64(endSlot - startSlot + 1)
	singleSlotWeight := totalActive / uint64(params.BeaconConfig().SlotsPerEpoch)
	sqrtSlotsScaled := math.IntegerSquareRoot(numSlots * params.SupernodeSamplingMarginScale)
	return (singleSlotWeight * params.SupernodeSamplingMarginBPS * sqrtSlotsScaled) / (params.SupernodeSamplingMarginScale * 100), nil
}

// ComputeSupernodeSafetyThreshold computes the unsampled LMD-GHOST safety threshold.
func ComputeSupernodeSafetyThreshold(ctx context.Context, fcr *SupernodeFastConfirmationStore, blockRoot [32]byte, balanceSource state.ReadOnlyBeaconState) (uint64, error) {
	store := fcr.Store
	currentSlot := store.CurrentSlot()
	blk := store.Blocks[blockRoot]
	parentBlk := store.Blocks[bytesutil.ToBytes32(blk.ParentRoot)]
	proposerScore := ComputeSupernodeProposerScore(balanceSource)
	if currentSlot == 0 || parentBlk == nil || parentBlk.Slot+1 > currentSlot-1 {
		return proposerScore / 2, nil
	}
	startSlot := parentBlk.Slot + 1
	endSlot := currentSlot - 1
	maxSupport, err := ComputeSupernodeCommitteeWeightBetweenSlots(ctx, store, balanceSource, startSlot, endSlot)
	if err != nil {
		return 0, err
	}
	var discount uint64
	if parentBlk.Slot+1 < blk.Slot {
		parentRoot := bytesutil.ToBytes32(blk.ParentRoot)
		var parentSupport uint64
		equiv := GetSupernodeEquivocatingIndices(fcr)
		participants := make(map[primitives.ValidatorIndex]struct{})
		for sl := parentBlk.Slot + 1; sl < blk.Slot; sl++ {
			c, err := GetSupernodeSlotCommittee(ctx, store, sl)
			if err != nil {
				return 0, err
			}
			maps.Copy(participants, c)
		}
		epoch := time.CurrentEpoch(balanceSource)
		for idx := range participants {
			msg, ok := fcr.GossipLatestMessages[idx]
			if !ok || msg.Slot >= currentSlot || msg.Root != parentRoot {
				continue
			}
			if _, eq := equiv[idx]; eq || int(idx) >= balanceSource.NumValidators() {
				continue
			}
			val, err := balanceSource.ValidatorAtIndexReadOnly(idx)
			if err == nil && helpers.IsActiveValidatorUsingTrie(val, epoch) && !val.Slashed() {
				parentSupport += val.EffectiveBalance()
			}
		}
		emptyAdv, err := ComputeSupernodeAdversarialWeight(ctx, fcr, balanceSource, parentBlk.Slot+1, blk.Slot-1)
		if err != nil {
			return 0, err
		}
		if parentSupport > emptyAdv {
			discount = parentSupport - emptyAdv
		}
	}
	advStart := blk.Slot
	if store.GetBlockEpoch(blockRoot) > store.GetBlockEpoch(bytesutil.ToBytes32(blk.ParentRoot)) {
		advStart, _ = slots.EpochStart(store.GetBlockEpoch(blockRoot))
	}
	advWeight, err := ComputeSupernodeAdversarialWeight(ctx, fcr, balanceSource, advStart, endSlot)
	if err != nil {
		return 0, err
	}
	margin, err := ComputeSupernodeSamplingMargin(ctx, balanceSource, startSlot, endSlot)
	if err != nil {
		return 0, err
	}
	if discount > maxSupport {
		discount = maxSupport
	}
	base := (maxSupport + proposerScore + 2*advWeight - discount) / 2
	return base + margin, nil
}

// IsSupernodeOneConfirmed reports whether blockRoot is LMD-GHOST safe under 128-subnet gossip.
func IsSupernodeOneConfirmed(ctx context.Context, fcr *SupernodeFastConfirmationStore, balanceSource state.ReadOnlyBeaconState, blockRoot [32]byte) (bool, error) {
	support := GetSupernodeAttestationScore(fcr, blockRoot, balanceSource)
	threshold, err := ComputeSupernodeSafetyThreshold(ctx, fcr, blockRoot, balanceSource)
	if err != nil {
		return false, err
	}
	return support > threshold, nil
}

// IsSupernodeConfirmedChainSafe reconfirms the recent suffix of confirmedRoot.
func IsSupernodeConfirmedChainSafe(ctx context.Context, fcr *SupernodeFastConfirmationStore, confirmedRoot [32]byte) (bool, error) {
	store := fcr.Store
	eff := fcr.CurrentEpochObservedJustifiedCheckpoint
	if eff != store.GetCheckpointForBlock(confirmedRoot, eff.Epoch) {
		return false, nil
	}
	currentEpoch := store.CurrentEpoch()
	var startExclusive [32]byte
	if eff.Epoch+1 >= currentEpoch {
		startExclusive = eff.Root
	} else {
		prevEpochStart := primitives.Slot(0)
		if currentEpoch > 0 {
			prevEpochStart, _ = slots.EpochStart(currentEpoch - 1)
		}
		anc := store.GetAncestorRoot(confirmedRoot, prevEpochStart)
		if store.GetBlockEpoch(anc)+1 == currentEpoch {
			startExclusive = bytesutil.ToBytes32(store.Blocks[anc].ParentRoot)
		} else {
			startExclusive = anc
		}
	}
	balanceSource := store.GetHeadState()
	for _, r := range store.GetAncestorRoots(confirmedRoot, startExclusive) {
		ok, err := IsSupernodeOneConfirmed(ctx, fcr, balanceSource, r)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// GetSupernodeCurrentTargetScore sums verified off-chain FFG support for the active target.
func GetSupernodeCurrentTargetScore(ctx context.Context, fcr *SupernodeFastConfirmationStore) (uint64, error) {
	target, err := fcr.Store.GetCurrentTarget()
	if err != nil {
		return 0, err
	}
	st := fcr.Store.GetHeadState()
	voters := fcr.SupernodeTargetVotes[target]
	equiv := GetSupernodeEquivocatingIndices(fcr)
	epoch := time.CurrentEpoch(st)
	numVals := st.NumValidators()
	var total uint64
	for idx := range voters {
		if _, eq := equiv[idx]; eq || int(idx) >= numVals {
			continue
		}
		val, err := st.ValidatorAtIndexReadOnly(idx)
		if err == nil && helpers.IsActiveValidatorUsingTrie(val, epoch) && !val.Slashed() {
			total += val.EffectiveBalance()
		}
	}
	return total, nil
}

// ComputeSupernodeHonestFFGSupport computes guaranteed honest FFG support for the active round target.
func ComputeSupernodeHonestFFGSupport(ctx context.Context, fcr *SupernodeFastConfirmationStore) (uint64, error) {
	store := fcr.Store
	currentSlot := store.CurrentSlot()
	currentEpoch := slots.ToEpoch(currentSlot)
	st := store.GetHeadState()
	roundStartEpoch, err := st.CurrentRoundStartEpoch()
	if err != nil {
		return 0, err
	}
	totalActive, err := helpers.TotalActiveBalance(ctx, st)
	if err != nil {
		return 0, err
	}
	ffgSupport, err := GetSupernodeCurrentTargetScore(ctx, fcr)
	if err != nil {
		return 0, err
	}
	roundStartSlot, _ := slots.EpochStart(roundStartEpoch)
	if currentEpoch == roundStartEpoch {
		var wTillNow, adv uint64
		if currentSlot > roundStartSlot {
			wTillNow, err = ComputeSupernodeCommitteeWeightBetweenSlots(ctx, store, st, roundStartSlot, currentSlot-1)
			if err != nil {
				return 0, err
			}
			adv, err = ComputeSupernodeAdversarialWeight(ctx, fcr, st, roundStartSlot, currentSlot-1)
			if err != nil {
				return 0, err
			}
		}
		rem := uint64(0)
		if totalActive > wTillNow {
			rem = totalActive - wTillNow
		}
		remHonest := (rem / 100) * (100 - params.BeaconConfig().ConfirmationByzantineThreshold)
		minHonest := uint64(0)
		if ffgSupport > adv {
			minHonest = ffgSupport - adv
		}
		return minHonest + remHonest, nil
	}
	fullEnd := roundStartSlot + params.BeaconConfig().SlotsPerEpoch - 1
	adv, err := ComputeSupernodeAdversarialWeight(ctx, fcr, st, roundStartSlot, fullEnd)
	if err != nil {
		return 0, err
	}
	if ffgSupport > adv {
		return ffgSupport - adv, nil
	}
	return 0, nil
}

// WillSupernodeNoConflictingCheckpointBeJustified checks > 1/3 honest support.
func WillSupernodeNoConflictingCheckpointBeJustified(ctx context.Context, fcr *SupernodeFastConfirmationStore) (bool, error) {
	target, err := fcr.Store.GetCurrentTarget()
	if err != nil {
		return false, err
	}
	if target == fcr.Store.UnrealizedJustifiedCheckpoint || target == fcr.SupernodeJustifiedCheckpoint {
		return true, nil
	}
	totalActive, err := helpers.TotalActiveBalance(ctx, fcr.Store.GetHeadState())
	if err != nil {
		return false, err
	}
	honest, err := ComputeSupernodeHonestFFGSupport(ctx, fcr)
	if err != nil {
		return false, err
	}
	return 3*honest > totalActive, nil
}

// WillSupernodeCurrentTargetBeJustified checks >= 2/3 honest support.
func WillSupernodeCurrentTargetBeJustified(ctx context.Context, fcr *SupernodeFastConfirmationStore) (bool, error) {
	target, err := fcr.Store.GetCurrentTarget()
	if err != nil {
		return false, err
	}
	if target == fcr.Store.UnrealizedJustifiedCheckpoint || target == fcr.SupernodeJustifiedCheckpoint {
		return true, nil
	}
	totalActive, err := helpers.TotalActiveBalance(ctx, fcr.Store.GetHeadState())
	if err != nil {
		return false, err
	}
	honest, err := ComputeSupernodeHonestFFGSupport(ctx, fcr)
	if err != nil {
		return false, err
	}
	return 3*honest >= 2*totalActive, nil
}

// GetSupernodeEffectiveJustifiedCheckpoint returns the higher-epoch justified checkpoint.
func GetSupernodeEffectiveJustifiedCheckpoint(fcr *SupernodeFastConfirmationStore) CheckpointKey {
	if fcr.SupernodeJustifiedCheckpoint.Epoch > fcr.Store.UnrealizedJustifiedCheckpoint.Epoch {
		return fcr.SupernodeJustifiedCheckpoint
	}
	return fcr.Store.UnrealizedJustifiedCheckpoint
}

// UpdateSupernodeFastConfirmationVariables updates per-slot and epoch-boundary state.
func UpdateSupernodeFastConfirmationVariables(fcr *SupernodeFastConfirmationStore) {
	fcr.PreviousSlotHead = fcr.CurrentSlotHead
	fcr.CurrentSlotHead = fcr.Store.HeadRoot
	eff := GetSupernodeEffectiveJustifiedCheckpoint(fcr)
	if slots.IsEpochStart(fcr.Store.CurrentSlot()) {
		fcr.PreviousEpochObservedJustifiedCheckpoint = fcr.CurrentEpochObservedJustifiedCheckpoint
		fcr.CurrentEpochObservedJustifiedCheckpoint = fcr.PreviousEpochGreatestJustifiedCheckpoint
	}
	if eff.Epoch > fcr.PreviousEpochGreatestJustifiedCheckpoint.Epoch {
		fcr.PreviousEpochGreatestJustifiedCheckpoint = eff
	}
}

// FindSupernodeLatestConfirmedDescendant advances latestConfirmedRoot along head chain.
func FindSupernodeLatestConfirmedDescendant(ctx context.Context, fcr *SupernodeFastConfirmationStore, latestConfirmedRoot [32]byte) ([32]byte, error) {
	store := fcr.Store
	headState := store.GetHeadState()
	roundStart, err := headState.CurrentRoundStartEpoch()
	if err != nil {
		return latestConfirmedRoot, err
	}
	canonical := store.GetAncestorRoots(store.HeadRoot, latestConfirmedRoot)
	if len(canonical) == 0 {
		return latestConfirmedRoot, nil
	}
	isEpochStart := slots.IsEpochStart(store.CurrentSlot())
	if store.GetBlockEpoch(latestConfirmedRoot) < roundStart && !isEpochStart {
		ok, err := WillSupernodeNoConflictingCheckpointBeJustified(ctx, fcr)
		if err != nil || !ok {
			return latestConfirmedRoot, err
		}
	}
	tentative := latestConfirmedRoot
	checkedFFG := false
	for _, r := range canonical {
		if store.GetBlockEpoch(r) >= roundStart && !checkedFFG {
			ok, err := WillSupernodeCurrentTargetBeJustified(ctx, fcr)
			if err != nil || !ok {
				break
			}
			checkedFFG = true
		}
		ok, err := IsSupernodeOneConfirmed(ctx, fcr, headState, r)
		if err != nil || !ok {
			break
		}
		tentative = r
	}
	if tentative != latestConfirmedRoot {
		if store.GetBlockEpoch(tentative) >= roundStart || isEpochStart {
			return tentative, nil
		}
		ok, err := WillSupernodeNoConflictingCheckpointBeJustified(ctx, fcr)
		if err == nil && ok {
			return tentative, nil
		}
	}
	return latestConfirmedRoot, nil
}

// GetSupernodeLatestConfirmed executes the supernode FCR with broken-synchrony revert guard.
func GetSupernodeLatestConfirmed(ctx context.Context, fcr *SupernodeFastConfirmationStore) ([32]byte, error) {
	store := fcr.Store
	head := store.HeadRoot
	headState := store.GetHeadState()
	currentEpoch := store.CurrentEpoch()
	confirmed := fcr.ConfirmedRoot
	eff := GetSupernodeEffectiveJustifiedCheckpoint(fcr)
	isEpochStart := slots.IsEpochStart(store.CurrentSlot())

	if store.GetBlockEpoch(confirmed)+1 < currentEpoch || !store.IsAncestor(head, confirmed) {
		confirmed = store.FinalizedCheckpoint.Root
	} else if isEpochStart && confirmed != store.FinalizedCheckpoint.Root {
		safe, err := IsSupernodeConfirmedChainSafe(ctx, fcr, confirmed)
		if err != nil || !safe {
			confirmed = store.FinalizedCheckpoint.Root
		}
	}

	if isEpochStart && store.Blocks[eff.Root] != nil && store.IsAncestor(head, eff.Root) {
		roundStart, _ := headState.CurrentRoundStartEpoch()
		if eff.Epoch+1 == currentEpoch && store.GetBlockSlot(confirmed) < store.GetBlockSlot(eff.Root) {
			confirmed = eff.Root
		} else if currentEpoch > 0 && store.GetBlockEpoch(confirmed)+1 < currentEpoch && eff.Epoch >= roundStart {
			prevEpochEnd, _ := slots.EpochStart(currentEpoch)
			prevEpochHead := store.GetAncestorRoot(head, prevEpochEnd-1)
			if store.GetBlockEpoch(prevEpochHead)+1 == currentEpoch {
				if safe, err := IsSupernodeConfirmedChainSafe(ctx, fcr, prevEpochHead); err == nil && safe {
					confirmed = prevEpochHead
				}
			}
		}
	}

	// Only advance when confirmed is within [currentEpoch-1, currentEpoch].
	if store.GetBlockEpoch(confirmed)+1 >= currentEpoch {
		return FindSupernodeLatestConfirmedDescendant(ctx, fcr, confirmed)
	}
	return confirmed, nil
}

// OnSupernodeSingleAttestation ingests a verified unsampled SingleAttestationPQDas
// without mutating canonical store.LatestMessages. Returns an AttesterSlashingPQDas
// when 3-clause slashable evidence is detected.
func OnSupernodeSingleAttestation(
	ctx context.Context,
	fcr *SupernodeFastConfirmationStore,
	att *ethpb.SingleAttestationPQDas,
) (*ethpb.AttesterSlashingPQDas, error) {
	if att == nil || att.Data == nil || att.Data.Source == nil || att.Data.Target == nil {
		return nil, errors.New("nil single attestation")
	}
	store := fcr.Store
	data := att.Data
	idx := att.AttesterIndex
	attEpoch := slots.ToEpoch(data.Slot)
	cfg := params.BeaconConfig()
	if cfg.PQDasForkEpoch < cfg.FarFutureEpoch {
		if attEpoch < cfg.PQDasForkEpoch || data.Target.Epoch < cfg.PQDasForkEpoch {
			return nil, errors.New("pre-fork attestation")
		}
	}
	if data.Target.Epoch > attEpoch || data.Slot > store.CurrentSlot() {
		return nil, errors.New("invalid attestation slot/target epoch")
	}
	blockRoot := bytesutil.ToBytes32(data.BeaconBlockRoot)
	targetRoot := bytesutil.ToBytes32(data.Target.Root)
	blk, ok := store.Blocks[blockRoot]
	if !ok {
		return nil, errors.New("unknown beacon block root")
	}
	if _, ok := store.Blocks[targetRoot]; !ok {
		return nil, errors.New("unknown target root")
	}
	if blk.Slot > data.Slot || data.CommitteeIndex >= 2 {
		return nil, errors.New("invalid attestation block slot or index")
	}
	if blk.Slot == data.Slot && data.CommitteeIndex != 0 {
		return nil, errors.New("same-slot attestation must have data.index == 0")
	}
	if data.CommitteeIndex == 1 && !store.PayloadsVerified[blockRoot] {
		return nil, errors.New("attested payload not verified")
	}
	if store.GetCheckpointBlock(blockRoot, data.Target.Epoch) != targetRoot {
		return nil, errors.New("target root mismatch")
	}
	attCP := store.GetCheckpointForBlock(blockRoot, attEpoch)
	attState, err := store.GetCheckpointState(attCP)
	if err != nil {
		return nil, err
	}
	sCount, err := pq_das.GetCommitteeCountPerSlot(attState, attEpoch)
	if err != nil {
		return nil, err
	}
	if uint64(att.CommitteeIndex) >= sCount {
		return nil, errors.New("committee index out of bounds")
	}
	committee, err := helpers.BeaconCommitteeFromState(ctx, attState, data.Slot, att.CommitteeIndex)
	if err != nil || !slices.Contains(committee, idx) {
		return nil, errors.New("attester not in committee")
	}
	if err := pq_das.VerifySingleAttestationSignature(attState, att); err != nil {
		return nil, err
	}

	// 1. Check same-epoch equivocation evidence.
	ek := EvidenceKey{Epoch: attEpoch, ValidatorIndex: idx}
	if prev, ok := fcr.EpochEvidence[ek]; ok && pq_das.IsSlashableAttestationDataPQDas(prev.Data, data) {
		fcr.GossipEquivocatingIndices[idx] = struct{}{}
		return BuildSingleAttesterSlashing(idx, prev.Data, prev.Signature, data, att.Signature), nil
	}
	// 2. Check FFG double-vote and surround-vote evidence.
	for _, prev := range fcr.RoundEvidence[idx] {
		if pq_das.IsSlashableAttestationDataPQDas(prev.Data, data) || pq_das.IsSlashableAttestationDataPQDas(data, prev.Data) {
			fcr.GossipEquivocatingIndices[idx] = struct{}{}
			return BuildSingleAttesterSlashing(idx, prev.Data, prev.Signature, data, att.Signature), nil
		}
	}
	if _, ok := fcr.EpochEvidence[ek]; !ok {
		fcr.EpochEvidence[ek] = AttestationEvidence{Data: data, Signature: bytes.Clone(att.Signature)}
	}
	if fcr.RoundEvidence[idx] == nil {
		fcr.RoundEvidence[idx] = make(map[primitives.Epoch]AttestationEvidence)
	}
	if _, ok := fcr.RoundEvidence[idx][data.Target.Epoch]; !ok {
		fcr.RoundEvidence[idx][data.Target.Epoch] = AttestationEvidence{Data: data, Signature: bytes.Clone(att.Signature)}
	}

	if _, eq := GetSupernodeEquivocatingIndices(fcr)[idx]; eq {
		return nil, nil
	}

	if prev, ok := fcr.GossipLatestMessages[idx]; !ok || data.Slot > prev.Slot {
		fcr.GossipLatestMessages[idx] = LatestMessage{
			Slot:           data.Slot,
			Root:           blockRoot,
			PayloadPresent: data.CommitteeIndex == 1,
		}
	}
	if checkpointKey(data.Source) == checkpointKey(attState.CurrentJustifiedCheckpoint()) {
		tk := checkpointKey(data.Target)
		if fcr.SupernodeTargetVotes[tk] == nil {
			fcr.SupernodeTargetVotes[tk] = make(map[primitives.ValidatorIndex]struct{})
		}
		fcr.SupernodeTargetVotes[tk][idx] = struct{}{}
		equiv := GetSupernodeEquivocatingIndices(fcr)
		clean := make(map[primitives.ValidatorIndex]struct{}, len(fcr.SupernodeTargetVotes[tk]))
		for v := range fcr.SupernodeTargetVotes[tk] {
			if _, eq := equiv[v]; !eq {
				clean[v] = struct{}{}
			}
		}
		if tk.Epoch > fcr.SupernodeJustifiedCheckpoint.Epoch && IsSupernodeFFGConfirmed(ctx, attState, clean) {
			fcr.SupernodeJustifiedCheckpoint = tk
		}
	}
	return nil, nil
}

// OnSupernodeFastConfirmation advances supernode FCR state for the slot.
func OnSupernodeFastConfirmation(ctx context.Context, fcr *SupernodeFastConfirmationStore) error {
	UpdateSupernodeFastConfirmationVariables(fcr)
	root, err := GetSupernodeLatestConfirmed(ctx, fcr)
	if err != nil {
		return err
	}
	fcr.ConfirmedRoot = root
	return nil
}

// GetSupernodeSafeExecutionBlockHash returns the parent execution block hash of ConfirmedRoot.
func GetSupernodeSafeExecutionBlockHash(fcr *SupernodeFastConfirmationStore) ([32]byte, error) {
	blk, ok := fcr.Store.Blocks[fcr.ConfirmedRoot]
	if !ok || blk.Body == nil || blk.Body.SignedExecutionPayloadBid == nil || blk.Body.SignedExecutionPayloadBid.Message == nil {
		return [32]byte{}, errors.New("confirmed block missing execution payload bid")
	}
	return bytesutil.ToBytes32(blk.Body.SignedExecutionPayloadBid.Message.ParentBlockHash), nil
}
