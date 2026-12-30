package pq_das

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/OffchainLabs/go-bitfield"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/blocks"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/gloas"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/helpers"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/requests"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/signing"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/time"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/validators"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	state_native "github.com/OffchainLabs/prysm/v7/beacon-chain/state/state-native"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/interfaces"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	enginev1 "github.com/OffchainLabs/prysm/v7/proto/engine/v1"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
	"github.com/OffchainLabs/prysm/v7/time/slots"
	"github.com/pkg/errors"
)

// UpgradeToPQDas upgrades a Gloas BeaconState directly to PQ-DAS
// (zero forced exits, proposer_lookahead preserved unchanged).
func UpgradeToPQDas(ctx context.Context, beaconState state.BeaconState) (state.BeaconState, error) {
	if beaconState.Version() != version.Gloas {
		return nil, fmt.Errorf("expected Gloas state for PQ-DAS upgrade, got %s", version.String(beaconState.Version()))
	}
	pre, err := state_native.ContainerFrom[*ethpb.BeaconStateGloas](beaconState.ToContainer())
	if err != nil {
		return nil, errors.Wrap(err, "could not convert state to Gloas container")
	}
	cfg := params.BeaconConfig()
	epoch := slots.ToEpoch(pre.Slot)
	farFuture := cfg.FarFutureEpoch

	vals := make([]*ethpb.ValidatorPQDas, len(pre.Validators))
	for i, v := range pre.Validators {
		vals[i] = &ethpb.ValidatorPQDas{
			PublicKey:                  bytes.Clone(v.PublicKey),
			WithdrawalCredentials:      bytes.Clone(v.WithdrawalCredentials),
			EffectiveBalance:           v.EffectiveBalance,
			Slashed:                    v.Slashed,
			ActivationEligibilityEpoch: v.ActivationEligibilityEpoch,
			ActivationEpoch:            v.ActivationEpoch,
			ExitEpoch:                  v.ExitEpoch,
			WithdrawableEpoch:          v.WithdrawableEpoch,
			PqPubkey:                   make([]byte, fieldparams.XMSSPubkeyLength),
			VrfRoot:                    make([]byte, fieldparams.VRFNodeLength),
			PqActivationEpoch:          farFuture,
		}
	}

	blds := make([]*ethpb.BuilderPQDas, len(pre.Builders))
	for i, b := range pre.Builders {
		blds[i] = &ethpb.BuilderPQDas{
			Pubkey:            bytes.Clone(b.Pubkey),
			Version:           bytes.Clone(b.Version),
			ExecutionAddress:  bytes.Clone(b.ExecutionAddress),
			Balance:           b.Balance,
			DepositEpoch:      b.DepositEpoch,
			WithdrawableEpoch: b.WithdrawableEpoch,
			PqPubkey:          make([]byte, fieldparams.XMSSPubkeyLength),
			PqActivationEpoch: farFuture,
		}
	}

	emptyVotes := bitfield.NewBitlist(uint64(len(vals)))
	audited := make([]*ethpb.AuditedSlot, 2*cfg.SlotsPerEpoch)
	for i := range audited {
		audited[i] = &ethpb.AuditedSlot{CommitteeCount: 1}
	}

	ptcWindow := make([]*ethpb.PTCsPQ, len(pre.PtcWindow))
	for i := 0; i < int(cfg.SlotsPerEpoch) && i < len(pre.PtcWindow); i++ {
		ptcWindow[i] = &ethpb.PTCsPQ{ValidatorIndices: slices.Clone(pre.PtcWindow[i].ValidatorIndices[:fieldparams.PTCSizePQDas])}
	}
	for i := int(cfg.SlotsPerEpoch); i < len(ptcWindow); i++ {
		ptcWindow[i] = &ethpb.PTCsPQ{ValidatorIndices: make([]primitives.ValidatorIndex, fieldparams.PTCSizePQDas)}
	}

	s := &ethpb.BeaconStatePQDas{
		GenesisTime:                   pre.GenesisTime,
		GenesisValidatorsRoot:         bytes.Clone(pre.GenesisValidatorsRoot),
		Slot:                          pre.Slot,
		Fork: &ethpb.Fork{
			PreviousVersion: bytes.Clone(pre.Fork.CurrentVersion),
			CurrentVersion:  bytes.Clone(cfg.PQDasForkVersion),
			Epoch:           epoch,
		},
		LatestBlockHeader:             pre.LatestBlockHeader.Copy(),
		BlockRoots:                    bytesutil.SafeCopy2dBytes(pre.BlockRoots),
		StateRoots:                    bytesutil.SafeCopy2dBytes(pre.StateRoots),
		HistoricalRoots:               bytesutil.SafeCopy2dBytes(pre.HistoricalRoots),
		Eth1Data:                      pre.Eth1Data.Copy(),
		Eth1DataVotes:                 pre.Eth1DataVotes,
		Eth1DepositIndex:              pre.Eth1DepositIndex,
		Validators:                    vals,
		Balances:                      slices.Clone(pre.Balances),
		RandaoMixes:                   bytesutil.SafeCopy2dBytes(pre.RandaoMixes),
		Slashings:                     slices.Clone(pre.Slashings),
		PreviousEpochParticipation:    make([]byte, len(vals)),
		CurrentEpochParticipation:     make([]byte, len(vals)),
		JustificationBits:             bitfield.NewBitvector4(),
		PreviousJustifiedCheckpoint:   pre.PreviousJustifiedCheckpoint.Copy(),
		CurrentJustifiedCheckpoint:    pre.CurrentJustifiedCheckpoint.Copy(),
		FinalizedCheckpoint:           pre.FinalizedCheckpoint.Copy(),
		InactivityScores:              slices.Clone(pre.InactivityScores),
		LatestBlockHash:               bytes.Clone(pre.LatestBlockHash),
		NextWithdrawalIndex:           pre.NextWithdrawalIndex,
		NextWithdrawalValidatorIndex:  pre.NextWithdrawalValidatorIndex,
		HistoricalSummaries:           pre.HistoricalSummaries,
		DepositRequestsStartIndex:     pre.DepositRequestsStartIndex,
		DepositBalanceToConsume:       pre.DepositBalanceToConsume,
		ExitBalanceToConsume:          pre.ExitBalanceToConsume,
		EarliestExitEpoch:             pre.EarliestExitEpoch,
		ConsolidationBalanceToConsume: pre.ConsolidationBalanceToConsume,
		EarliestConsolidationEpoch:    pre.EarliestConsolidationEpoch,
		PendingDeposits:               pre.PendingDeposits,
		PendingPartialWithdrawals:     pre.PendingPartialWithdrawals,
		PendingConsolidations:         pre.PendingConsolidations,
		ProposerLookahead:             slices.Clone(pre.ProposerLookahead),
		Builders:                      blds,
		NextWithdrawalBuilderIndex:    pre.NextWithdrawalBuilderIndex,
		ExecutionPayloadAvailability:  bytes.Clone(pre.ExecutionPayloadAvailability),
		BuilderPendingPayments:        pre.BuilderPendingPayments,
		BuilderPendingWithdrawals:     pre.BuilderPendingWithdrawals,
		LatestExecutionPayloadBid:     pre.LatestExecutionPayloadBid.Copy(),
		PayloadExpectedWithdrawals:    pre.PayloadExpectedWithdrawals,
		PtcWindow:                     ptcWindow,
		AuditedSlots:                  audited,
		PreviousRoundTargetVotes:      bytes.Clone(emptyVotes),
		CurrentRoundTargetVotes:       bytes.Clone(emptyVotes),
		CurrentFfgRound:               1,
		PreviousRoundStartEpoch:       cfg.GenesisEpoch,
		CurrentRoundStartEpoch:        epoch,
		PreviousRoundTargetRoot:       make([]byte, 32),
		CurrentRoundTargetRoot:        make([]byte, 32),
		PreviousJustifiedRound:        0,
		CurrentJustifiedRound:         0,
		FinalizedRound:                0,
	}

	post, err := state_native.NewUnsafe(s)
	if err != nil {
		return nil, errors.Wrap(err, "could not initialize PQ-DAS state")
	}

	startSlot, err := slots.EpochStart(epoch)
	if err != nil {
		return nil, err
	}
	fullWindow, err := post.PTCWindow()
	if err != nil {
		return nil, err
	}
	for offset := int(cfg.SlotsPerEpoch); offset < len(fullWindow); offset++ {
		targetSlot := startSlot + primitives.Slot(offset) - cfg.SlotsPerEpoch
		ptc, err := ComputePTC(ctx, post, targetSlot)
		if err != nil {
			return nil, errors.Wrap(err, "could not compute PQ-DAS PTC")
		}
		fullWindow[offset] = &ethpb.PTCs{ValidatorIndices: ptc}
	}
	if err := post.SetPTCWindow(fullWindow); err != nil {
		return nil, err
	}
	return post, nil
}

// ComputePTC computes the payload timeliness committee of size PTC_SIZE_PQ_DAS.
func ComputePTC(ctx context.Context, st state.ReadOnlyBeaconState, slot primitives.Slot) ([]primitives.ValidatorIndex, error) {
	return gloas.ComputePTC(ctx, st, slot)
}

// CaptureRoundTargetRoot sets state.current_round_target_root when slot 0 of the
// active FFG round completes (called from process_slot after caching block_roots).
func CaptureRoundTargetRoot(st state.BeaconState, previousBlockRoot [32]byte) error {
	roundStartEpoch, err := st.CurrentRoundStartEpoch()
	if err != nil {
		return err
	}
	roundStartSlot, err := slots.EpochStart(roundStartEpoch)
	if err != nil {
		return err
	}
	if st.Slot() == roundStartSlot {
		return st.SetCurrentRoundTargetRoot(previousBlockRoot)
	}
	return nil
}

// ProcessRandao verifies and mixes in either the VRFProof (PQ proposer) or BLS
// randao_reveal (legacy proposer).
func ProcessRandao(ctx context.Context, st state.BeaconState, randaoReveal []byte, verifySig bool) error {
	epoch := time.CurrentEpoch(st)
	proposerIdx, err := helpers.BeaconProposerIndex(ctx, st)
	if err != nil {
		return err
	}
	isPQ, err := IsPQValidator(st, proposerIdx, epoch)
	if err != nil {
		return err
	}
	cfg := params.BeaconConfig()
	mixIdx := uint64(epoch % cfg.EpochsPerHistoricalVector)
	prevMix, err := st.RandaoMixAtIndex(mixIdx)
	if err != nil {
		return err
	}

	if isPQ {
		if len(randaoReveal) != VRFProofSize {
			return fmt.Errorf("invalid VRF proof length %d, want %d", len(randaoReveal), VRFProofSize)
		}
		if verifySig {
			if err := IsValidVRFProof(st, proposerIdx, st.Slot(), randaoReveal); err != nil {
				return err
			}
		}
		buf := make([]byte, 0, len(prevMix)+VRFNodeSize+len(cfg.DomainRandao))
		buf = append(buf, prevMix...)
		buf = append(buf, randaoReveal[:VRFNodeSize]...)
		buf = append(buf, cfg.DomainRandao[:]...)
		return st.UpdateRandaoMixesAtIndex(mixIdx, sha256.Sum256(buf))
	}

	if len(randaoReveal) != BLSSignatureSize {
		return fmt.Errorf("invalid BLS randao reveal length %d, want %d", len(randaoReveal), BLSSignatureSize)
	}
	if verifySig {
		val, err := st.ValidatorAtIndexReadOnly(proposerIdx)
		if err != nil {
			return err
		}
		domain, err := signing.Domain(st.Fork(), epoch, cfg.DomainRandao, st.GenesisValidatorsRoot())
		if err != nil {
			return err
		}
		sr, err := signing.ComputeSigningRoot(epoch, domain)
		if err != nil {
			return err
		}
		if err := verifyBLSSig(val.PublicKey(), sr, randaoReveal); err != nil {
			return err
		}
	}
	digest := sha256.Sum256(randaoReveal)
	var mix [32]byte
	for i := range mix {
		mix[i] = prevMix[i] ^ digest[i]
	}
	return st.UpdateRandaoMixesAtIndex(mixIdx, mix)
}

// ProcessValidatorPQRegistrationRequest processes an EIP-8483 0x05 request.
func ProcessValidatorPQRegistrationRequest(st state.BeaconState, req *enginev1.ValidatorPQRegistrationRequestPQDas) error {
	if req == nil {
		return errors.New("nil validator PQ registration request")
	}
	idx, ok := st.ValidatorIndexByPubkey(bytesutil.ToBytes48(req.ValidatorPubkey))
	if !ok {
		return nil
	}
	val, err := st.ValidatorAtIndexReadOnly(idx)
	if err != nil {
		return err
	}
	cfg := params.BeaconConfig()
	if val.PQActivationEpoch() != cfg.FarFutureEpoch {
		return nil
	}
	if val.ExitEpoch() != cfg.FarFutureEpoch {
		return nil
	}
	if !val.HasExecutionWithdrawalCredentials() {
		return nil
	}
	if !bytes.Equal(val.GetWithdrawalCredentials()[12:], req.SourceAddress) {
		return nil
	}
	if len(req.PqData) != fieldparams.ValidatorPQDataLength {
		return fmt.Errorf("invalid validator pq_data length %d", len(req.PqData))
	}
	var xmssPubkey [fieldparams.XMSSPubkeyLength]byte
	var vrfRoot [fieldparams.VRFNodeLength]byte
	copy(xmssPubkey[:], req.PqData[:40])
	copy(vrfRoot[:], req.PqData[40:])
	if xmssPubkey == ([40]byte{}) || vrfRoot == ([40]byte{}) {
		return nil
	}
	dup, err := st.HasValidatorPQPubkey(xmssPubkey)
	if err != nil {
		return err
	}
	if dup {
		return nil
	}
	activationEpoch := time.CurrentEpoch(st) + cfg.PQActivationDelayEpochs
	return st.SetValidatorPQRegistrationPQDas(idx, xmssPubkey, vrfRoot, activationEpoch)
}

// ProcessBuilderPQRegistrationRequest processes an EIP-8483 0x06 request.
func ProcessBuilderPQRegistrationRequest(st state.BeaconState, req *enginev1.BuilderPQRegistrationRequest) error {
	if req == nil {
		return errors.New("nil builder PQ registration request")
	}
	idx, ok := st.BuilderIndexByPubkey(bytesutil.ToBytes48(req.BuilderPubkey))
	if !ok {
		return nil
	}
	builder, err := st.Builder(idx)
	if err != nil {
		return err
	}
	_, pqAct, err := st.BuilderPQData(idx)
	if err != nil {
		return err
	}
	cfg := params.BeaconConfig()
	if pqAct != cfg.FarFutureEpoch {
		return nil
	}
	if builder.WithdrawableEpoch != cfg.FarFutureEpoch {
		return nil
	}
	if !bytes.Equal(builder.ExecutionAddress, req.SourceAddress) {
		return nil
	}
	if len(req.PqData) != fieldparams.BuilderPQDataLength {
		return fmt.Errorf("invalid builder pq_data length %d", len(req.PqData))
	}
	var xmssPubkey [fieldparams.XMSSPubkeyLength]byte
	copy(xmssPubkey[:], req.PqData)
	if xmssPubkey == ([40]byte{}) {
		return nil
	}
	dup, err := st.HasBuilderPQPubkey(xmssPubkey)
	if err != nil {
		return err
	}
	if dup {
		return nil
	}
	activationEpoch := time.CurrentEpoch(st) + cfg.PQActivationDelayEpochs
	return st.SetBuilderPQDataAtIndex(idx, xmssPubkey, activationEpoch)
}

// ApplyPendingDepositPQDas rejects new 0x00 BLS-credential deposits (EIP-8365)
// and accepts direct PQ-native deposits (pubkey[:8] == XMSS_DEPOSIT_PREFIX).
func ApplyPendingDepositPQDas(st state.BeaconState, d *ethpb.PendingDeposit) error {
	cfg := params.BeaconConfig()
	pubkey48 := bytesutil.ToBytes48(d.PublicKey)
	if idx, ok := st.ValidatorIndexByPubkey(pubkey48); ok {
		return helpers.IncreaseBalance(st, idx, d.Amount)
	}
	if len(d.WithdrawalCredentials) == 0 || d.WithdrawalCredentials[0] == cfg.BLSWithdrawalPrefixByte {
		return nil
	}
	if len(d.PublicKey) == fieldparams.BLSPubkeyLength && bytes.Equal(d.PublicKey[:8], params.XMSSDepositPrefix[:]) {
		var xmssPubkey [40]byte
		var vrfRoot [40]byte
		copy(xmssPubkey[:], d.PublicKey[8:])
		if len(d.Signature) >= 40 {
			copy(vrfRoot[:], d.Signature[:40])
		}
		if xmssPubkey == ([40]byte{}) || vrfRoot == ([40]byte{}) {
			return nil
		}
		dup, err := st.HasValidatorPQPubkey(xmssPubkey)
		if err != nil {
			return err
		}
		if dup {
			return nil
		}
		val := &ethpb.Validator{
			PublicKey:                  bytes.Clone(d.PublicKey),
			WithdrawalCredentials:      bytes.Clone(d.WithdrawalCredentials),
			ActivationEligibilityEpoch: cfg.FarFutureEpoch,
			ActivationEpoch:            cfg.FarFutureEpoch,
			ExitEpoch:                  cfg.FarFutureEpoch,
			WithdrawableEpoch:          cfg.FarFutureEpoch,
		}
		maxEff := helpers.ValidatorMaxEffectiveBalance(&ethpbValidatorWrapper{v: val})
		val.EffectiveBalance = min(d.Amount-d.Amount%cfg.EffectiveBalanceIncrement, maxEff)
		if err := st.AppendValidatorPQDas(val, xmssPubkey, vrfRoot, cfg.GenesisEpoch); err != nil {
			return err
		}
		if err := st.AppendBalance(d.Amount); err != nil {
			return err
		}
		if err := st.AppendPreviousParticipationBits(0); err != nil {
			return err
		}
		if err := st.AppendCurrentParticipationBits(0); err != nil {
			return err
		}
		return st.AppendInactivityScore(0)
	}

	// Standard BLS deposit path for new 0x01/0x02 validators.
	msg := &ethpb.DepositMessage{
		PublicKey:             d.PublicKey,
		WithdrawalCredentials: d.WithdrawalCredentials,
		Amount:                d.Amount,
	}
	domain, err := signing.ComputeDomain(cfg.DomainDeposit, cfg.GenesisForkVersion, cfg.ZeroHash[:])
	if err != nil {
		return err
	}
	sr, err := signing.ComputeSigningRoot(msg, domain)
	if err != nil {
		return err
	}
	if err := verifyBLSSig(pubkey48, sr, d.Signature); err != nil {
		return nil
	}
	val := &ethpb.Validator{
		PublicKey:                  bytes.Clone(d.PublicKey),
		WithdrawalCredentials:      bytes.Clone(d.WithdrawalCredentials),
		ActivationEligibilityEpoch: cfg.FarFutureEpoch,
		ActivationEpoch:            cfg.FarFutureEpoch,
		ExitEpoch:                  cfg.FarFutureEpoch,
		WithdrawableEpoch:          cfg.FarFutureEpoch,
	}
	maxEff := helpers.ValidatorMaxEffectiveBalance(&ethpbValidatorWrapper{v: val})
	val.EffectiveBalance = min(d.Amount-d.Amount%cfg.EffectiveBalanceIncrement, maxEff)
	if err := st.AppendValidatorPQDas(val, [40]byte{}, [40]byte{}, cfg.FarFutureEpoch); err != nil {
		return err
	}
	if err := st.AppendBalance(d.Amount); err != nil {
		return err
	}
	if err := st.AppendPreviousParticipationBits(0); err != nil {
		return err
	}
	if err := st.AppendCurrentParticipationBits(0); err != nil {
		return err
	}
	return st.AppendInactivityScore(0)
}

type ethpbValidatorWrapper struct {
	v *ethpb.Validator
}

func (w *ethpbValidatorWrapper) EffectiveBalance() uint64                 { return w.v.EffectiveBalance }
func (w *ethpbValidatorWrapper) MaxEffectiveBalance() uint64              { return 0 }
func (w *ethpbValidatorWrapper) ActivationEligibilityEpoch() primitives.Epoch { return w.v.ActivationEligibilityEpoch }
func (w *ethpbValidatorWrapper) ActivationEpoch() primitives.Epoch        { return w.v.ActivationEpoch }
func (w *ethpbValidatorWrapper) WithdrawableEpoch() primitives.Epoch      { return w.v.WithdrawableEpoch }
func (w *ethpbValidatorWrapper) ExitEpoch() primitives.Epoch              { return w.v.ExitEpoch }
func (w *ethpbValidatorWrapper) PublicKey() [48]byte                      { return bytesutil.ToBytes48(w.v.PublicKey) }
func (w *ethpbValidatorWrapper) GetWithdrawalCredentials() []byte         { return w.v.WithdrawalCredentials }
func (w *ethpbValidatorWrapper) Copy() *ethpb.Validator                   { return w.v.Copy() }
func (w *ethpbValidatorWrapper) Slashed() bool                            { return w.v.Slashed }
func (w *ethpbValidatorWrapper) HasETH1WithdrawalCredentials() bool {
	return len(w.v.WithdrawalCredentials) > 0 && w.v.WithdrawalCredentials[0] == params.BeaconConfig().ETH1AddressWithdrawalPrefixByte
}
func (w *ethpbValidatorWrapper) HasCompoundingWithdrawalCredentials() bool {
	return len(w.v.WithdrawalCredentials) > 0 && w.v.WithdrawalCredentials[0] == params.BeaconConfig().CompoundingWithdrawalPrefixByte
}
func (w *ethpbValidatorWrapper) HasExecutionWithdrawalCredentials() bool {
	return w.HasETH1WithdrawalCredentials() || w.HasCompoundingWithdrawalCredentials()
}
func (w *ethpbValidatorWrapper) PQPubkey() [40]byte                       { return [40]byte{} }
func (w *ethpbValidatorWrapper) VRFRoot() [40]byte                        { return [40]byte{} }
func (w *ethpbValidatorWrapper) PQActivationEpoch() primitives.Epoch      { return params.BeaconConfig().FarFutureEpoch }
func (w *ethpbValidatorWrapper) IsPQ(primitives.Epoch) bool               { return false }

// ProcessPendingDepositsPQDas drains eligible pending deposits using ApplyPendingDepositPQDas.
func ProcessPendingDepositsPQDas(ctx context.Context, st state.BeaconState, totalActiveBalance primitives.Gwei) error {
	cfg := params.BeaconConfig()
	nextEpoch := time.CurrentEpoch(st) + 1
	available, err := st.DepositBalanceToConsume()
	if err != nil {
		return err
	}
	available += helpers.ActivationExitChurnLimit(totalActiveBalance)
	pending, err := st.PendingDeposits()
	if err != nil {
		return err
	}
	processed := 0
	hasChurn := true
	var toPostpone []*ethpb.PendingDeposit
	for _, d := range pending {
		if d.Slot > cfg.GenesisSlot {
			finalizedSlot, err := slots.EpochStart(st.FinalizedCheckpointEpoch())
			if err != nil {
				return err
			}
			if d.Slot >= finalizedSlot {
				break
			}
			if uint64(processed) >= cfg.MaxPendingDepositsPerEpoch {
				break
			}
			isPending := false
			if idx, ok := st.ValidatorIndexByPubkey(bytesutil.ToBytes48(d.PublicKey)); ok {
				val, err := st.ValidatorAtIndexReadOnly(idx)
				if err != nil {
					return err
				}
				if val.ExitEpoch() < cfg.FarFutureEpoch && val.ExitEpoch() > nextEpoch {
					toPostpone = append(toPostpone, d)
					processed++
					continue
				}
				isPending = val.ActivationEpoch() > nextEpoch
			}
			if !isPending && hasChurn {
				if primitives.Gwei(d.Amount) > available {
					hasChurn = false
					break
				}
				available -= primitives.Gwei(d.Amount)
			}
		}
		if err := ApplyPendingDepositPQDas(st, d); err != nil {
			return err
		}
		processed++
	}
	remaining := append(pending[processed:], toPostpone...)
	if err := st.SetPendingDeposits(remaining); err != nil {
		return err
	}
	if hasChurn {
		return st.SetDepositBalanceToConsume(0)
	}
	return st.SetDepositBalanceToConsume(available)
}

// ProcessParentExecutionPayload verifies parent_execution_requests (including
// pre-fork Gloas requests compatibility) and applies all EIP-7685 / EIP-8483 requests.
func ProcessParentExecutionPayload(ctx context.Context, st state.BeaconState, blk interfaces.ReadOnlyBeaconBlock) error {
	body := blk.Body()
	bid, err := body.ExecutionPayloadBid()
	if err != nil {
		return err
	}
	parentBid, err := st.LatestExecutionPayloadBid()
	if err != nil {
		return err
	}
	reqs := body.ParentExecutionRequestsPQDas()
	if reqs == nil {
		reqs = &enginev1.ExecutionRequestsPQDas{}
	}
	if bid.ParentBlockHash() != parentBid.BlockHash() {
		if !reqs.IsEmpty() {
			return errors.New("parent was empty but parent_execution_requests is non-empty")
		}
		return nil
	}

	var reqRoot [32]byte
	if slots.ToEpoch(parentBid.Slot()) < params.BeaconConfig().PQDasForkEpoch {
		if len(reqs.ValidatorPqRegistrations) != 0 || len(reqs.BuilderPqRegistrations) != 0 {
			return errors.New("pre-fork parent cannot carry PQ-DAS registration requests")
		}
		reqRoot, err = reqs.Gloas().HashTreeRoot()
	} else {
		reqRoot, err = reqs.HashTreeRoot()
	}
	if err != nil {
		return err
	}
	if reqRoot != parentBid.ExecutionRequestsRoot() {
		return fmt.Errorf("parent execution requests root mismatch: block=%#x bid=%#x", reqRoot, parentBid.ExecutionRequestsRoot())
	}

	return ApplyParentExecutionPayloadPQDas(ctx, st, reqs)
}

// ApplyParentExecutionPayloadPQDas applies parent execution requests against
// st.LatestExecutionPayloadBid() and marks the parent payload available.
func ApplyParentExecutionPayloadPQDas(ctx context.Context, st state.BeaconState, reqs *enginev1.ExecutionRequestsPQDas) error {
	if reqs == nil {
		reqs = &enginev1.ExecutionRequestsPQDas{}
	}
	parentBid, err := st.LatestExecutionPayloadBid()
	if err != nil {
		return err
	}
	if err := gloas.ValidateExecutionRequestLengths(reqs.Gloas()); err != nil {
		return err
	}
	if uint64(len(reqs.ValidatorPqRegistrations)) > params.BeaconConfig().MaxValidatorPQRegistrationRequestsPerPayload {
		return errors.New("too many validator PQ registration requests")
	}
	if uint64(len(reqs.BuilderPqRegistrations)) > params.BeaconConfig().MaxBuilderPQRegistrationRequestsPerPayload {
		return errors.New("too many builder PQ registration requests")
	}

	if err := st.QueueBuilderPaymentForSlot(parentBid.Slot()); err != nil {
		return err
	}
	if err := gloas.ProcessDepositRequests(ctx, st, reqs.Deposits); err != nil {
		return err
	}
	if _, err := requests.ProcessWithdrawalRequests(ctx, st, reqs.Withdrawals); err != nil {
		return err
	}
	if err := requests.ProcessConsolidationRequests(ctx, st, reqs.Consolidations); err != nil {
		return err
	}
	for _, r := range reqs.BuilderDeposits {
		if err := ProcessBuilderDepositRequestPQDas(ctx, st, r); err != nil {
			return err
		}
	}
	if err := gloas.ProcessBuilderExitRequests(ctx, st, reqs.BuilderExits); err != nil {
		return err
	}
	for _, r := range reqs.ValidatorPqRegistrations {
		if err := ProcessValidatorPQRegistrationRequest(st, r); err != nil {
			return err
		}
	}
	for _, r := range reqs.BuilderPqRegistrations {
		if err := ProcessBuilderPQRegistrationRequest(st, r); err != nil {
			return err
		}
	}
	if err := st.SetExecutionPayloadAvailability(parentBid.Slot(), true); err != nil {
		return err
	}
	return st.SetLatestBlockHash(parentBid.BlockHash())
}

// ProcessBuilderDepositRequestPQDas handles standard and direct PQ-native builder deposits.
func ProcessBuilderDepositRequestPQDas(ctx context.Context, st state.BeaconState, req *enginev1.BuilderDepositRequest) error {
	cfg := params.BeaconConfig()
	if len(req.WithdrawalCredentials) == 0 || req.WithdrawalCredentials[0] != cfg.BuilderWithdrawalPrefixByte {
		return nil
	}
	pk48 := bytesutil.ToBytes48(req.Pubkey)
	if idx, ok := st.BuilderIndexByPubkey(pk48); ok {
		builder, err := st.Builder(idx)
		if err != nil {
			return err
		}
		if builder.WithdrawableEpoch != cfg.FarFutureEpoch && builder.Balance == 0 {
			builder.WithdrawableEpoch = time.CurrentEpoch(st) + cfg.MinBuilderWithdrawabilityDelay
			if err := st.UpdateBuilderAtIndex(idx, builder); err != nil {
				return err
			}
		}
		return st.IncreaseBuilderBalance(idx, req.Amount)
	}
	if len(req.Pubkey) == fieldparams.BLSPubkeyLength && bytes.Equal(req.Pubkey[:8], params.XMSSDepositPrefix[:]) {
		var xmssPubkey [40]byte
		copy(xmssPubkey[:], req.Pubkey[8:])
		if xmssPubkey == ([40]byte{}) {
			return nil
		}
		dup, err := st.HasBuilderPQPubkey(xmssPubkey)
		if err != nil {
			return err
		}
		if dup {
			return nil
		}
		if err := st.AddBuilderFromDeposit(pk48, bytesutil.ToBytes32(req.WithdrawalCredentials), req.Amount); err != nil {
			return err
		}
		idx, ok := st.BuilderIndexByPubkey(pk48)
		if !ok {
			return errors.New("builder not found after add")
		}
		return st.SetBuilderPQDataAtIndex(idx, xmssPubkey, cfg.GenesisEpoch)
	}
	return gloas.ProcessBuilderDepositRequests(ctx, st, []*enginev1.BuilderDepositRequest{req})
}

// ProcessExecutionPayloadBid validates and applies a PQ-DAS builder bid.
func ProcessExecutionPayloadBid(ctx context.Context, st state.BeaconState, signedBid *ethpb.SignedExecutionPayloadBidPQDas, verifySig bool) error {
	if signedBid == nil || signedBid.Message == nil {
		return errors.New("nil signed execution payload bid")
	}
	bid := signedBid.Message
	cfg := params.BeaconConfig()
	if bid.BuilderIndex == cfg.BuilderIndexSelfBuild {
		if bid.Value != 0 {
			return errors.New("self-build bid must have zero value")
		}
		if len(signedBid.Signature) != 0 {
			return errors.New("self-build bid must have empty ConsensusSignature")
		}
	} else {
		builder, err := st.Builder(bid.BuilderIndex)
		if err != nil {
			return err
		}
		if builder.WithdrawableEpoch != cfg.FarFutureEpoch {
			return errors.New("builder is exiting")
		}
		if len(builder.Version) != 1 || builder.Version[0] != cfg.PayloadBuilderVersion {
			return errors.New("builder version mismatch")
		}
		ok, err := st.CanBuilderCoverBid(bid.BuilderIndex, bid.Value)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("builder cannot cover bid")
		}
		if verifySig {
			if err := VerifyExecutionPayloadBidSignature(st, signedBid); err != nil {
				return err
			}
		}
	}
	epoch := time.CurrentEpoch(st)
	if len(bid.BlobKzgCommitments) > cfg.MaxBlobsPerBlockAtEpoch(epoch) {
		return errors.New("too many blob kzg commitments")
	}
	if bid.Slot != st.Slot() || st.Slot() == cfg.GenesisSlot {
		return errors.New("invalid bid slot")
	}
	latestHash, err := st.LatestBlockHash()
	if err != nil {
		return err
	}
	if !bytes.Equal(bid.ParentBlockHash, latestHash[:]) {
		return errors.New("bid parent_block_hash mismatch")
	}
	if bytes.Equal(bid.BlockHash, bid.ParentBlockHash) {
		return errors.New("bid block_hash equals parent_block_hash")
	}
	parentRoot, err := helpers.BlockRootAtSlot(st, st.Slot()-1)
	if err != nil {
		return err
	}
	if !bytes.Equal(bid.ParentBlockRoot, parentRoot) {
		return errors.New("bid parent_block_root mismatch")
	}
	mix, err := st.RandaoMixAtIndex(uint64(epoch % cfg.EpochsPerHistoricalVector))
	if err != nil {
		return err
	}
	if !bytes.Equal(bid.PrevRandao, mix) {
		return errors.New("bid prev_randao mismatch")
	}
	if bid.Value > 0 {
		proposerIdx, err := helpers.BeaconProposerIndex(ctx, st)
		if err != nil {
			return err
		}
		paymentIdx := cfg.SlotsPerEpoch + bid.Slot%cfg.SlotsPerEpoch
		if err := st.SetBuilderPendingPayment(paymentIdx, &ethpb.BuilderPendingPayment{
			Weight: 0,
			Withdrawal: &ethpb.BuilderPendingWithdrawal{
				FeeRecipient: bytes.Clone(bid.FeeRecipient),
				Amount:       bid.Value,
				BuilderIndex: bid.BuilderIndex,
			},
			ProposerIndex: proposerIdx,
		}); err != nil {
			return err
		}
	}
	roBid, err := gloasBidProtoToRO(bid)
	if err != nil {
		return err
	}
	return st.SetExecutionPayloadBid(roBid)
}

type roBidAdapter struct{ b *ethpb.ExecutionPayloadBid }

func gloasBidProtoToRO(b *ethpb.ExecutionPayloadBid) (interfaces.ROExecutionPayloadBid, error) {
	return roBidAdapter{b: b}, nil
}

func (r roBidAdapter) ParentBlockHash() [32]byte           { return bytesutil.ToBytes32(r.b.ParentBlockHash) }
func (r roBidAdapter) ParentBlockRoot() [32]byte           { return bytesutil.ToBytes32(r.b.ParentBlockRoot) }
func (r roBidAdapter) BlockHash() [32]byte                 { return bytesutil.ToBytes32(r.b.BlockHash) }
func (r roBidAdapter) PrevRandao() [32]byte                { return bytesutil.ToBytes32(r.b.PrevRandao) }
func (r roBidAdapter) FeeRecipient() [20]byte              { return bytesutil.ToBytes20(r.b.FeeRecipient) }
func (r roBidAdapter) GasLimit() uint64                    { return r.b.GasLimit }
func (r roBidAdapter) BuilderIndex() primitives.BuilderIndex { return r.b.BuilderIndex }
func (r roBidAdapter) Slot() primitives.Slot               { return r.b.Slot }
func (r roBidAdapter) Value() primitives.Gwei              { return r.b.Value }
func (r roBidAdapter) ExecutionPayment() primitives.Gwei   { return r.b.ExecutionPayment }
func (r roBidAdapter) BlobKzgCommitments() [][]byte        { return r.b.BlobKzgCommitments }
func (r roBidAdapter) BlobKzgCommitmentCount() uint64      { return uint64(len(r.b.BlobKzgCommitments)) }
func (r roBidAdapter) ExecutionRequestsRoot() [32]byte     { return bytesutil.ToBytes32(r.b.ExecutionRequestsRoot) }
func (r roBidAdapter) IsNil() bool                         { return r.b == nil }
func (r roBidAdapter) HashTreeRoot() ([32]byte, error)     { return r.b.HashTreeRoot() }

// ProcessAttestation validates and applies a single PQ-DAS block attestation.
func ProcessAttestation(ctx context.Context, st state.BeaconState, att *ethpb.AttestationPQDas, parentSlot primitives.Slot, verifySig bool) error {
	data := att.Data
	cfg := params.BeaconConfig()
	attEpoch := slots.ToEpoch(data.Slot)
	auditedRange := GetBlockAuditedSlotRange(st.Slot(), parentSlot)
	if !slices.Contains(auditedRange, data.Slot) {
		return fmt.Errorf("attestation slot %d outside audited range %v", data.Slot, auditedRange)
	}
	bufIdx := uint64(data.Slot % cfg.SlotsPerEpoch)
	if attEpoch == time.CurrentEpoch(st) {
		bufIdx += uint64(cfg.SlotsPerEpoch)
	}
	auditEntry, err := st.AuditedSlotAtIndex(bufIdx)
	if err != nil {
		return err
	}
	if !auditEntry.Audited || auditEntry.Slot != data.Slot {
		return errors.New("slot is not marked audited")
	}
	cIndices := att.CommitteeBits.BitIndices()
	if len(cIndices) != 1 || primitives.CommitteeIndex(cIndices[0]) != auditEntry.CommitteeIndex {
		return errors.New("attestation committee does not match secret audited committee")
	}
	committee, err := helpers.BeaconCommitteeFromState(ctx, st, data.Slot, auditEntry.CommitteeIndex)
	if err != nil {
		return err
	}
	if att.AggregationBits.Len() != uint64(len(committee)) {
		return errors.New("aggregation bits length mismatch")
	}
	if att.AggregationBits.Count() == 0 {
		return errors.New("empty aggregation bits")
	}
	if data.CommitteeIndex >= 2 {
		return errors.New("data.index must be 0 or 1")
	}
	flags, err := GetAttestationParticipationFlagIndices(st, data, st.Slot()-data.Slot, parentSlot)
	if err != nil {
		return err
	}
	indexed, err := GetIndexedAttestation(ctx, st, att)
	if err != nil {
		return err
	}
	if verifySig {
		if err := IsValidIndexedAttestation(st, indexed); err != nil {
			return err
		}
	}

	curRoundStart, err := st.CurrentRoundStartEpoch()
	if err != nil {
		return err
	}
	isCurrentRound := attEpoch >= curRoundStart
	isCurrentEpoch := attEpoch == time.CurrentEpoch(st)
	var epochPart []byte
	var paymentSlotIdx primitives.Slot
	if isCurrentEpoch {
		epochPart, err = st.CurrentEpochParticipation()
		paymentSlotIdx = cfg.SlotsPerEpoch + data.Slot%cfg.SlotsPerEpoch
	} else {
		epochPart, err = st.PreviousEpochParticipation()
		paymentSlotIdx = data.Slot % cfg.SlotsPerEpoch
	}
	if err != nil {
		return err
	}
	payments, err := st.BuilderPendingPayments()
	if err != nil {
		return err
	}
	payment := payments[paymentSlotIdx].Copy()
	sameSlot, err := IsAttestationSameSlot(st, data)
	if err != nil {
		return err
	}
	totalActive, err := helpers.TotalActiveBalance(ctx, st)
	if err != nil {
		return err
	}
	weights := cfg.ParticipationFlagWeightsPQDas()
	sMult := auditEntry.CommitteeCount
	var proposerRewardNum uint64
	hasFlagMap := map[uint8]bool{}
	for _, f := range flags {
		hasFlagMap[f] = true
	}

	for _, rawIdx := range indexed.AttestingIndices {
		idx := primitives.ValidatorIndex(rawIdx)
		hadNone := epochPart[idx] == 0
		willSetNew := false
		attesterBase, err := getBaseReward(st, totalActive, idx)
		if err != nil {
			return err
		}
		attesterBase *= sMult
		for fIdx, w := range weights {
			if hasFlagMap[uint8(fIdx)] && !hasFlag(epochPart[idx], uint8(fIdx)) {
				epochPart[idx] |= 1 << fIdx
				proposerRewardNum += attesterBase * w
				willSetNew = true
			}
		}
		if hasFlagMap[cfg.TimelyTargetFlagIndex] {
			if isCurrentRound {
				if err := st.SetCurrentRoundTargetVoteAtIndex(rawIdx, true); err != nil {
					return err
				}
			} else {
				if err := st.SetPreviousRoundTargetVoteAtIndex(rawIdx, true); err != nil {
					return err
				}
			}
		}
		if willSetNew && hadNone && sameSlot && payment != nil && payment.Withdrawal != nil && payment.Withdrawal.Amount > 0 {
			val, err := st.ValidatorAtIndexReadOnly(idx)
			if err != nil {
				return err
			}
			payment.Weight += primitives.Gwei(val.EffectiveBalance())
		}
	}

	if isCurrentEpoch {
		if err := st.SetCurrentParticipationBits(epochPart); err != nil {
			return err
		}
	} else {
		if err := st.SetPreviousParticipationBits(epochPart); err != nil {
			return err
		}
	}
	denom := (cfg.WeightDenominator - cfg.ProposerWeight) * cfg.WeightDenominator / cfg.ProposerWeight
	proposerIdx, err := helpers.BeaconProposerIndex(ctx, st)
	if err != nil {
		return err
	}
	if err := helpers.IncreaseBalance(st, proposerIdx, proposerRewardNum/denom); err != nil {
		return err
	}
	return st.SetBuilderPendingPayment(paymentSlotIdx, payment)
}

// ProcessProposerSlashing verifies and executes a PQ-DAS proposer slashing.
func ProcessProposerSlashing(ctx context.Context, st state.BeaconState, ps *ethpb.ProposerSlashingPQDas, verifySig bool) error {
	h1 := ps.SignedHeader_1.Message
	h2 := ps.SignedHeader_2.Message
	if h1.Slot != h2.Slot || h1.ProposerIndex != h2.ProposerIndex {
		return errors.New("proposer slashing header mismatch")
	}
	r1, err := h1.HashTreeRoot()
	if err != nil {
		return err
	}
	r2, err := h2.HashTreeRoot()
	if err != nil {
		return err
	}
	if r1 == r2 {
		return errors.New("proposer slashing headers are identical")
	}
	proposer, err := st.ValidatorAtIndexReadOnly(h1.ProposerIndex)
	if err != nil {
		return err
	}
	if !helpers.IsSlashableValidator(proposer.ActivationEpoch(), proposer.WithdrawableEpoch(), proposer.Slashed(), time.CurrentEpoch(st)) {
		return errors.New("proposer is not slashable")
	}
	if verifySig {
		if err := VerifyValidatorSignatureForRoot(st, h1.ProposerIndex, slots.ToEpoch(h1.Slot), r1, params.BeaconConfig().DomainBeaconProposer, ps.SignedHeader_1.Signature); err != nil {
			return err
		}
		if err := VerifyValidatorSignatureForRoot(st, h2.ProposerIndex, slots.ToEpoch(h2.Slot), r2, params.BeaconConfig().DomainBeaconProposer, ps.SignedHeader_2.Signature); err != nil {
			return err
		}
	}
	_, err = validators.SlashValidator(ctx, st, h1.ProposerIndex, nil)
	return err
}

// ProcessAttesterSlashing verifies and executes a PQ-DAS 3-clause attester slashing.
func ProcessAttesterSlashing(ctx context.Context, st state.BeaconState, as *ethpb.AttesterSlashingPQDas, verifySig bool) error {
	if as == nil || as.Attestation_1 == nil || as.Attestation_2 == nil {
		return errors.New("nil attester slashing")
	}
	if !IsSlashableAttestationDataPQDas(as.Attestation_1.Data, as.Attestation_2.Data) {
		return errors.New("attestation data is not slashable under 3-clause rules")
	}
	if verifySig {
		if err := IsValidIndexedAttestation(st, as.Attestation_1); err != nil {
			return err
		}
		if err := IsValidIndexedAttestation(st, as.Attestation_2); err != nil {
			return err
		}
	}
	seen := make(map[uint64]struct{}, len(as.Attestation_1.AttestingIndices))
	for _, idx := range as.Attestation_1.AttestingIndices {
		seen[idx] = struct{}{}
	}
	var common []uint64
	for _, idx := range as.Attestation_2.AttestingIndices {
		if _, ok := seen[idx]; ok {
			common = append(common, idx)
		}
	}
	slices.Sort(common)
	currentEpoch := time.CurrentEpoch(st)
	slashedAny := false
	for _, rawIdx := range common {
		idx := primitives.ValidatorIndex(rawIdx)
		val, err := st.ValidatorAtIndexReadOnly(idx)
		if err != nil {
			return err
		}
		if helpers.IsSlashableValidator(val.ActivationEpoch(), val.WithdrawableEpoch(), val.Slashed(), currentEpoch) {
			if _, err := validators.SlashValidator(ctx, st, idx, nil); err != nil {
				return err
			}
			slashedAny = true
		}
	}
	if !slashedAny {
		return errors.New("no slashable validators in intersection")
	}
	return nil
}

// ProcessVoluntaryExit validates and executes a PQ-DAS voluntary exit.
func ProcessVoluntaryExit(st state.BeaconState, signedExit *ethpb.SignedVoluntaryExitPQDas, verifySig bool) error {
	exit := signedExit.Message
	cfg := params.BeaconConfig()
	val, err := st.ValidatorAtIndexReadOnly(exit.ValidatorIndex)
	if err != nil {
		return err
	}
	currentEpoch := time.CurrentEpoch(st)
	if !helpers.IsActiveValidatorUsingTrie(val, currentEpoch) {
		return errors.New("validator is not active")
	}
	if val.ExitEpoch() != cfg.FarFutureEpoch {
		return errors.New("validator already exiting")
	}
	if currentEpoch < exit.Epoch {
		return errors.New("exit epoch is in the future")
	}
	if currentEpoch < val.ActivationEpoch()+cfg.ShardCommitteePeriod {
		return errors.New("validator has not been active long enough")
	}
	pending, err := st.PendingBalanceToWithdraw(exit.ValidatorIndex)
	if err != nil {
		return err
	}
	if pending != 0 {
		return errors.New("validator has pending partial withdrawals")
	}
	if verifySig {
		if err := VerifyVoluntaryExitSignature(st, signedExit); err != nil {
			return err
		}
	}
	_, err = validators.InitiateValidatorExit(ctxBackground(), st, exit.ValidatorIndex, nil)
	return err
}

func ctxBackground() context.Context { return context.Background() }

// ProcessBlock executes the full PQ-DAS process_block transition.
func ProcessBlock(ctx context.Context, st state.BeaconState, signed interfaces.ReadOnlySignedBeaconBlock, verifySigs bool) (state.BeaconState, error) {
	blk := signed.Block()
	pb, err := blk.Proto()
	if err != nil {
		return nil, err
	}
	blkProto, ok := pb.(*ethpb.BeaconBlockPQDas)
	if !ok {
		return nil, errors.New("expected BeaconBlockPQDas")
	}
	body := blkProto.Body
	if err := HasValidSignatureCounts(body); err != nil {
		return nil, err
	}
	parentSlot := st.LatestBlockHeader().Slot
	if err := ProcessParentExecutionPayload(ctx, st, blk); err != nil {
		return nil, errors.Wrap(err, "process parent execution payload")
	}
	bodyRoot, err := body.HashTreeRoot()
	if err != nil {
		return nil, err
	}
	st, err = blocks.ProcessBlockHeaderNoVerify(ctx, st, blkProto.Slot, blkProto.ProposerIndex, blkProto.ParentRoot, bodyRoot[:])
	if err != nil {
		return nil, errors.Wrap(err, "process block header")
	}
	if err := gloas.ProcessWithdrawals(st); err != nil {
		return nil, errors.Wrap(err, "process withdrawals")
	}
	if err := ProcessExecutionPayloadBid(ctx, st, body.SignedExecutionPayloadBid, verifySigs); err != nil {
		return nil, errors.Wrap(err, "process execution payload bid")
	}
	if err := ProcessRandao(ctx, st, body.RandaoReveal, verifySigs); err != nil {
		return nil, errors.Wrap(err, "process randao")
	}
	auditSeed, err := GetProposerAuditSeed(st, blkProto.ProposerIndex, body.RandaoReveal)
	if err != nil {
		return nil, errors.Wrap(err, "get proposer audit seed")
	}
	if err := RecordAuditedSlots(ctx, st, parentSlot, auditSeed); err != nil {
		return nil, errors.Wrap(err, "record audited slots")
	}
	st, err = blocks.ProcessEth1DataInBlock(ctx, st, body.Eth1Data)
	if err != nil {
		return nil, errors.Wrap(err, "process eth1 data")
	}
	if len(body.Deposits) != 0 {
		return nil, errors.New("PQ-DAS block body deposits must be empty")
	}
	for _, ps := range body.ProposerSlashings {
		if err := ProcessProposerSlashing(ctx, st, ps, verifySigs); err != nil {
			return nil, errors.Wrap(err, "process proposer slashing")
		}
	}
	for _, as := range body.AttesterSlashings {
		if err := ProcessAttesterSlashing(ctx, st, as, verifySigs); err != nil {
			return nil, errors.Wrap(err, "process attester slashing")
		}
	}
	for _, att := range body.Attestations {
		if err := ProcessAttestation(ctx, st, att, parentSlot, verifySigs); err != nil {
			return nil, errors.Wrap(err, "process attestation")
		}
	}
	for _, exit := range body.VoluntaryExits {
		if err := ProcessVoluntaryExit(st, exit, verifySigs); err != nil {
			return nil, errors.Wrap(err, "process voluntary exit")
		}
	}
	if _, err := blocks.ProcessBLSToExecutionChanges(st, blk); err != nil {
		return nil, errors.Wrap(err, "process bls to execution changes")
	}
	return st, nil
}

// ComputeBlockAttestations packs valid secret-audited SingleAttestationPQDas
// messages for block production, ranking by descending effective_balance (with
// PQ status as tie-break) per validator.md and EB_CHANGE.md.
func ComputeBlockAttestations(
	ctx context.Context,
	st state.ReadOnlyBeaconState,
	parentSlot primitives.Slot,
	auditSeed [32]byte,
	singles []*ethpb.SingleAttestationPQDas,
	slashings []*ethpb.AttesterSlashingPQDas,
) ([]*ethpb.AttestationPQDas, error) {
	cfg := params.BeaconConfig()
	var slashingSigs uint64
	for _, s := range slashings {
		if s.Attestation_1 != nil {
			slashingSigs += uint64(len(s.Attestation_1.AttestingIndices))
		}
		if s.Attestation_2 != nil {
			slashingSigs += uint64(len(s.Attestation_2.AttestingIndices))
		}
	}
	budget := uint64(0)
	if cfg.MaxAttestationSignaturesPerBlock > slashingSigs {
		budget = cfg.MaxAttestationSignaturesPerBlock - slashingSigs
	}

	numVals := st.NumValidators()
	prioritized := slices.Clone(singles)
	slices.SortFunc(prioritized, func(a, b *ethpb.SingleAttestationPQDas) int {
		var ebA, ebB uint64
		pqRankA, pqRankB := 1, 1
		if int(a.AttesterIndex) < numVals {
			if va, err := st.ValidatorAtIndexReadOnly(a.AttesterIndex); err == nil {
				ebA = va.EffectiveBalance()
				if va.IsPQ(slots.ToEpoch(a.Data.Slot)) {
					pqRankA = 0
				}
			}
		}
		if int(b.AttesterIndex) < numVals {
			if vb, err := st.ValidatorAtIndexReadOnly(b.AttesterIndex); err == nil {
				ebB = vb.EffectiveBalance()
				if vb.IsPQ(slots.ToEpoch(b.Data.Slot)) {
					pqRankB = 0
				}
			}
		}
		return cmp.Or(cmp.Compare(ebB, ebA), cmp.Compare(pqRankA, pqRankB), cmp.Compare(a.AttesterIndex, b.AttesterIndex))
	})

	auditedRange := GetBlockAuditedSlotRange(st.Slot(), parentSlot)
	curRoundStart, err := st.CurrentRoundStartEpoch()
	if err != nil {
		return nil, err
	}
	prevRoundStart, err := st.PreviousRoundStartEpoch()
	if err != nil {
		return nil, err
	}
	round, err := st.CurrentFFGRound()
	if err != nil {
		return nil, err
	}

	var dataRoots [][32]byte
	var groups [][]*ethpb.SingleAttestationPQDas
	var sigCount uint64

	for _, single := range prioritized {
		if sigCount >= budget {
			break
		}
		if single == nil || single.Data == nil || !slices.Contains(auditedRange, single.Data.Slot) {
			continue
		}
		attEpoch := slots.ToEpoch(single.Data.Slot)
		committeeCount, err := GetCommitteeCountPerSlot(st, attEpoch)
		if err != nil {
			continue
		}
		expectedCommittee := ComputeAuditedCommitteeIndex(auditSeed, single.Data.Slot, committeeCount)
		if single.CommitteeIndex != expectedCommittee || single.Data.CommitteeIndex >= 2 {
			continue
		}
		sameSlot, err := IsAttestationSameSlot(st, single.Data)
		if err != nil || (sameSlot && single.Data.CommitteeIndex != 0) {
			continue
		}
		if attEpoch >= curRoundStart {
			cp := st.CurrentJustifiedCheckpoint()
			if single.Data.Target.Epoch != curRoundStart || single.Data.Source.Epoch != cp.Epoch || bytesutil.ToBytes32(single.Data.Source.Root) != bytesutil.ToBytes32(cp.Root) {
				continue
			}
		} else {
			if round <= 1 {
				continue
			}
			cp := st.PreviousJustifiedCheckpoint()
			if single.Data.Target.Epoch != prevRoundStart || single.Data.Source.Epoch != cp.Epoch || bytesutil.ToBytes32(single.Data.Source.Root) != bytesutil.ToBytes32(cp.Root) {
				continue
			}
		}
		committee, err := helpers.BeaconCommitteeFromState(ctx, st, single.Data.Slot, expectedCommittee)
		if err != nil || !slices.Contains(committee, single.AttesterIndex) {
			continue
		}
		if err := VerifySingleAttestationSignature(st, single); err != nil {
			continue
		}

		dr, err := single.Data.HashTreeRoot()
		if err != nil {
			continue
		}
		gIdx := slices.Index(dataRoots, dr)
		if gIdx < 0 {
			if uint64(len(groups)) >= cfg.MaxAttestationsPQDas {
				continue
			}
			dataRoots = append(dataRoots, dr)
			groups = append(groups, nil)
			gIdx = len(groups) - 1
		}
		dup := false
		for _, ex := range groups[gIdx] {
			if ex.AttesterIndex == single.AttesterIndex {
				dup = true
				break
			}
		}
		if !dup {
			groups[gIdx] = append(groups[gIdx], single)
			sigCount++
		}
	}

	out := make([]*ethpb.AttestationPQDas, 0, len(groups))
	for _, group := range groups {
		if len(group) == 0 {
			continue
		}
		att, err := ComputeAttestationFromGroup(ctx, st, group)
		if err != nil {
			return nil, err
		}
		out = append(out, att)
	}
	return out, nil
}

// ComputeAttestationFromGroup packs same-data, same-committee SingleAttestations
// into an unaggregated AttestationPQDas sorted by validator index.
func ComputeAttestationFromGroup(ctx context.Context, st state.ReadOnlyBeaconState, group []*ethpb.SingleAttestationPQDas) (*ethpb.AttestationPQDas, error) {
	data := group[0].Data
	ci := group[0].CommitteeIndex
	committee, err := helpers.BeaconCommitteeFromState(ctx, st, data.Slot, ci)
	if err != nil {
		return nil, err
	}
	attSet := make(map[primitives.ValidatorIndex]struct{}, len(group))
	for _, s := range group {
		attSet[s.AttesterIndex] = struct{}{}
	}
	aggBits := bitfield.NewBitlist(uint64(len(committee)))
	for i, valIdx := range committee {
		if _, ok := attSet[valIdx]; ok {
			aggBits.SetBitAt(uint64(i), true)
		}
	}
	sorted := slices.Clone(group)
	slices.SortFunc(sorted, func(a, b *ethpb.SingleAttestationPQDas) int {
		return cmp.Compare(a.AttesterIndex, b.AttesterIndex)
	})
	sigs := make([][]byte, len(sorted))
	for i, s := range sorted {
		sigs[i] = bytes.Clone(s.Signature)
	}
	cb := ethpb.NewCommitteeBitsPQDas()
	cb.SetBitAt(uint64(ci), true)
	return &ethpb.AttestationPQDas{
		AggregationBits: aggBits,
		Data:            data,
		Signatures:      sigs,
		CommitteeBits:   cb,
	}, nil
}
