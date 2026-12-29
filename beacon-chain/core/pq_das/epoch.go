package pq_das

import (
	"context"

	"github.com/OffchainLabs/go-bitfield"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/altair"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/electra"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/gloas"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/helpers"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/time"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/math"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/time/slots"
)

func hasFlag(flags, flagIdx uint8) bool {
	return (flags & (1 << flagIdx)) != 0
}

func getBaseReward(st state.ReadOnlyBeaconState, totalActiveBalance uint64, idx primitives.ValidatorIndex) (uint64, error) {
	cfg := params.BeaconConfig()
	val, err := st.ValidatorAtIndexReadOnly(idx)
	if err != nil {
		return 0, err
	}
	increments := val.EffectiveBalance() / cfg.EffectiveBalanceIncrement
	sqrtTotal := math.IntegerSquareRoot(totalActiveBalance)
	if sqrtTotal == 0 {
		return 0, nil
	}
	baseRewardPerIncrement := cfg.EffectiveBalanceIncrement * cfg.BaseRewardFactor / sqrtTotal
	return increments * baseRewardPerIncrement, nil
}

// GetRoundTargetBalance returns the combined effective balance of active,
// unslashed validators with a set bit in votes.
func GetRoundTargetBalance(ctx context.Context, st state.ReadOnlyBeaconState, votes bitfield.Bitlist) (uint64, error) {
	epoch := time.CurrentEpoch(st)
	var total uint64
	for idx, val := range st.ValidatorsReadOnlySeq() {
		if uint64(idx) >= votes.Len() || !votes.BitAt(uint64(idx)) {
			continue
		}
		if helpers.IsActiveValidatorUsingTrie(val, epoch) && !val.Slashed() {
			total += val.EffectiveBalance()
		}
	}
	return total, nil
}

// ProcessJustificationAndFinalization closes the current FFG round when
// cumulative audited target votes reach >= 2/3 of active balance or timeout.
func ProcessJustificationAndFinalization(ctx context.Context, st state.BeaconState) error {
	currentEpoch := time.CurrentEpoch(st)
	totalActiveBalance, err := helpers.TotalActiveBalance(ctx, st)
	if err != nil {
		return err
	}
	currentVotes, err := st.CurrentRoundTargetVotes()
	if err != nil {
		return err
	}
	currentTargetBalance, err := GetRoundTargetBalance(ctx, st, currentVotes)
	if err != nil {
		return err
	}
	currentRoundStart, err := st.CurrentRoundStartEpoch()
	if err != nil {
		return err
	}
	epochsElapsed := uint64(currentEpoch-currentRoundStart) + 1
	maxRoundEpochs, err := GetMaxFFGRoundEpochs(st)
	if err != nil {
		return err
	}

	reachedSupermajority := currentTargetBalance*3 >= totalActiveBalance*2
	timedOut := epochsElapsed >= maxRoundEpochs
	if !reachedSupermajority && !timedOut {
		return nil
	}

	currentRound, err := st.CurrentFFGRound()
	if err != nil {
		return err
	}
	prevVotes, err := st.PreviousRoundTargetVotes()
	if err != nil {
		return err
	}
	prevTargetBalance, err := GetRoundTargetBalance(ctx, st, prevVotes)
	if err != nil {
		return err
	}
	prevRoundStart, err := st.PreviousRoundStartEpoch()
	if err != nil {
		return err
	}
	prevTargetRoot, err := st.PreviousRoundTargetRoot()
	if err != nil {
		return err
	}
	currTargetRoot, err := st.CurrentRoundTargetRoot()
	if err != nil {
		return err
	}

	oldPrevCP := st.PreviousJustifiedCheckpoint()
	oldCurrCP := st.CurrentJustifiedCheckpoint()
	oldPrevRound, err := st.PreviousJustifiedRound()
	if err != nil {
		return err
	}
	oldCurrRound, err := st.CurrentJustifiedRound()
	if err != nil {
		return err
	}

	// Shift justification window.
	if err := st.SetPreviousJustifiedCheckpoint(oldCurrCP); err != nil {
		return err
	}
	if err := st.SetPreviousJustifiedRound(oldCurrRound); err != nil {
		return err
	}
	bits := st.JustificationBits()
	bits.Shift(1)

	if currentRound > 1 && prevTargetBalance*3 >= totalActiveBalance*2 {
		cp := &ethpb.Checkpoint{Epoch: prevRoundStart, Root: prevTargetRoot[:]}
		if err := st.SetCurrentJustifiedCheckpoint(cp); err != nil {
			return err
		}
		if err := st.SetCurrentJustifiedRound(currentRound - 1); err != nil {
			return err
		}
		bits.SetBitAt(1, true)
	}

	if reachedSupermajority {
		cp := &ethpb.Checkpoint{Epoch: currentRoundStart, Root: currTargetRoot[:]}
		if err := st.SetCurrentJustifiedCheckpoint(cp); err != nil {
			return err
		}
		if err := st.SetCurrentJustifiedRound(currentRound); err != nil {
			return err
		}
		bits.SetBitAt(0, true)
	}

	if err := st.SetJustificationBits(bits); err != nil {
		return err
	}

	// Standard 4-case Casper FFG finalization on round numbers.
	if bits.BitAt(1) && bits.BitAt(2) && bits.BitAt(3) && oldPrevRound > 0 && oldPrevRound+3 == currentRound {
		if err := st.SetFinalizedCheckpoint(oldPrevCP); err != nil {
			return err
		}
		if err := st.SetFinalizedRound(oldPrevRound); err != nil {
			return err
		}
	}
	if bits.BitAt(1) && bits.BitAt(2) && oldPrevRound > 0 && oldPrevRound+2 == currentRound {
		if err := st.SetFinalizedCheckpoint(oldPrevCP); err != nil {
			return err
		}
		if err := st.SetFinalizedRound(oldPrevRound); err != nil {
			return err
		}
	}
	if bits.BitAt(0) && bits.BitAt(1) && bits.BitAt(2) && oldCurrRound > 0 && oldCurrRound+2 == currentRound {
		if err := st.SetFinalizedCheckpoint(oldCurrCP); err != nil {
			return err
		}
		if err := st.SetFinalizedRound(oldCurrRound); err != nil {
			return err
		}
	}
	if bits.BitAt(0) && bits.BitAt(1) && oldCurrRound > 0 && oldCurrRound+1 == currentRound {
		if err := st.SetFinalizedCheckpoint(oldCurrCP); err != nil {
			return err
		}
		if err := st.SetFinalizedRound(oldCurrRound); err != nil {
			return err
		}
	}

	// Rotate FFG round state for next_epoch = current_epoch + 1.
	if err := st.SetPreviousRoundTargetVotes(currentVotes); err != nil {
		return err
	}
	if err := st.SetCurrentRoundTargetVotes(bitfield.NewBitlist(uint64(st.NumValidators()))); err != nil {
		return err
	}
	if err := st.SetPreviousRoundStartEpoch(currentRoundStart); err != nil {
		return err
	}
	if err := st.SetPreviousRoundTargetRoot(currTargetRoot); err != nil {
		return err
	}
	if err := st.SetCurrentFFGRound(currentRound + 1); err != nil {
		return err
	}
	if err := st.SetCurrentRoundStartEpoch(currentEpoch + 1); err != nil {
		return err
	}
	return st.SetCurrentRoundTargetRoot([32]byte{})
}

// ProcessInactivityUpdates updates inactivity scores ONLY for validators audited in previous_epoch.
func ProcessInactivityUpdates(ctx context.Context, st state.BeaconState) error {
	cfg := params.BeaconConfig()
	prevEpoch := time.PrevEpoch(st)
	if prevEpoch < cfg.PQDasForkEpoch {
		return nil
	}
	auditedSlots, err := st.AuditedSlots()
	if err != nil {
		return err
	}
	prevPart, err := st.PreviousEpochParticipation()
	if err != nil {
		return err
	}
	scores, err := st.InactivityScores()
	if err != nil {
		return err
	}
	inLeak, err := IsInInactivityLeak(st)
	if err != nil {
		return err
	}
	spe := int(cfg.SlotsPerEpoch)
	changed := false
	for _, entry := range auditedSlots[:spe] {
		if entry == nil || !entry.Audited {
			continue
		}
		committee, err := helpers.BeaconCommitteeFromState(ctx, st, entry.Slot, entry.CommitteeIndex)
		if err != nil {
			return err
		}
		for _, idx := range committee {
			val, err := st.ValidatorAtIndexReadOnly(idx)
			if err != nil {
				return err
			}
			if int(idx) < len(prevPart) && hasFlag(prevPart[idx], cfg.TimelyTargetFlagIndex) && !val.Slashed() {
				if scores[idx] > 0 {
					scores[idx]--
				}
			} else {
				scores[idx] += cfg.InactivityScoreBias
			}
			if !inLeak {
				if scores[idx] > cfg.InactivityScoreRecoveryRate {
					scores[idx] -= cfg.InactivityScoreRecoveryRate
				} else {
					scores[idx] = 0
				}
			}
			changed = true
		}
	}
	if changed {
		return st.SetInactivityScores(scores)
	}
	return nil
}

// GetFlagIndexDeltas rewards and penalizes ONLY validators audited in previous_epoch,
// scaled by S (entry.CommitteeCount). Slashed validators pay standard 1x per-epoch
// flag penalties (never S-multiplied).
func GetFlagIndexDeltas(ctx context.Context, st state.ReadOnlyBeaconState, flagIndex int) ([]uint64, []uint64, error) {
	cfg := params.BeaconConfig()
	numVals := st.NumValidators()
	rewards := make([]uint64, numVals)
	penalties := make([]uint64, numVals)
	prevEpoch := time.PrevEpoch(st)
	if prevEpoch < cfg.PQDasForkEpoch {
		return rewards, penalties, nil
	}
	auditedSlots, err := st.AuditedSlots()
	if err != nil {
		return nil, nil, err
	}
	prevPart, err := st.PreviousEpochParticipation()
	if err != nil {
		return nil, nil, err
	}
	totalActiveBalance, err := helpers.TotalActiveBalance(ctx, st)
	if err != nil {
		return nil, nil, err
	}
	inLeak, err := IsInInactivityLeak(st)
	if err != nil {
		return nil, nil, err
	}

	auditedIndices := make(map[primitives.ValidatorIndex]uint64)
	spe := int(cfg.SlotsPerEpoch)
	for _, entry := range auditedSlots[:spe] {
		if entry == nil || !entry.Audited {
			continue
		}
		committee, err := helpers.BeaconCommitteeFromState(ctx, st, entry.Slot, entry.CommitteeIndex)
		if err != nil {
			return nil, nil, err
		}
		for _, idx := range committee {
			auditedIndices[idx] = entry.CommitteeCount
		}
	}

	weights := cfg.ParticipationFlagWeightsPQDas()
	weight := weights[flagIndex]

	if len(auditedIndices) > 0 {
		var auditedBalance, participatingBalance uint64
		unslashedParticipating := make(map[primitives.ValidatorIndex]struct{})
		for idx := range auditedIndices {
			val, err := st.ValidatorAtIndexReadOnly(idx)
			if err != nil {
				return nil, nil, err
			}
			auditedBalance += val.EffectiveBalance()
			if int(idx) < len(prevPart) && hasFlag(prevPart[idx], uint8(flagIndex)) && !val.Slashed() {
				unslashedParticipating[idx] = struct{}{}
				participatingBalance += val.EffectiveBalance()
			}
		}
		auditedIncrements := auditedBalance / cfg.EffectiveBalanceIncrement
		participatingIncrements := participatingBalance / cfg.EffectiveBalanceIncrement
		if auditedIncrements == 0 {
			auditedIncrements = 1
		}

		for idx, sMult := range auditedIndices {
			val, err := st.ValidatorAtIndexReadOnly(idx)
			if err != nil {
				return nil, nil, err
			}
			if val.Slashed() {
				continue
			}
			baseReward, err := getBaseReward(st, totalActiveBalance, idx)
			if err != nil {
				return nil, nil, err
			}
			if _, ok := unslashedParticipating[idx]; ok {
				if !inLeak {
					rewards[idx] += (baseReward * weight * participatingIncrements / auditedIncrements) * sMult / cfg.WeightDenominator
				}
			} else if uint8(flagIndex) != cfg.TimelyHeadFlagIndex {
				penalties[idx] += baseReward * weight * sMult / cfg.WeightDenominator
			}
		}
	}

	if uint8(flagIndex) != cfg.TimelyHeadFlagIndex {
		for idx, val := range st.ValidatorsReadOnlySeq() {
			if val.Slashed() && prevEpoch+1 < val.WithdrawableEpoch() {
				baseReward, err := getBaseReward(st, totalActiveBalance, idx)
				if err != nil {
					return nil, nil, err
				}
				penalties[idx] += baseReward * weight / cfg.WeightDenominator
			}
		}
	}

	return rewards, penalties, nil
}

// GetInactivityPenaltyDeltas applies inactivity penalties ONLY to validators
// audited in previous_epoch that missed TIMELY_TARGET, scaled by entry.CommitteeCount.
func GetInactivityPenaltyDeltas(ctx context.Context, st state.ReadOnlyBeaconState) ([]uint64, []uint64, error) {
	cfg := params.BeaconConfig()
	numVals := st.NumValidators()
	rewards := make([]uint64, numVals)
	penalties := make([]uint64, numVals)
	prevEpoch := time.PrevEpoch(st)
	if prevEpoch < cfg.PQDasForkEpoch {
		return rewards, penalties, nil
	}
	auditedSlots, err := st.AuditedSlots()
	if err != nil {
		return nil, nil, err
	}
	prevPart, err := st.PreviousEpochParticipation()
	if err != nil {
		return nil, nil, err
	}
	scores, err := st.InactivityScores()
	if err != nil {
		return nil, nil, err
	}
	penaltyDenominator := cfg.InactivityScoreBias * cfg.InactivityPenaltyQuotientBellatrix
	spe := int(cfg.SlotsPerEpoch)
	for _, entry := range auditedSlots[:spe] {
		if entry == nil || !entry.Audited {
			continue
		}
		committee, err := helpers.BeaconCommitteeFromState(ctx, st, entry.Slot, entry.CommitteeIndex)
		if err != nil {
			return nil, nil, err
		}
		for _, idx := range committee {
			val, err := st.ValidatorAtIndexReadOnly(idx)
			if err != nil {
				return nil, nil, err
			}
			if int(idx) < len(prevPart) && hasFlag(prevPart[idx], cfg.TimelyTargetFlagIndex) && !val.Slashed() {
				continue
			}
			num := val.EffectiveBalance() * scores[idx] * entry.CommitteeCount
			penalties[idx] += num / penaltyDenominator
		}
	}
	return rewards, penalties, nil
}

// ProcessRewardsAndPenalties applies flag and inactivity deltas.
func ProcessRewardsAndPenalties(ctx context.Context, st state.BeaconState) error {
	cfg := params.BeaconConfig()
	if time.CurrentEpoch(st) == cfg.GenesisEpoch {
		return nil
	}
	bals := st.Balances()
	for flagIdx := 0; flagIdx < 3; flagIdx++ {
		rewards, penalties, err := GetFlagIndexDeltas(ctx, st, flagIdx)
		if err != nil {
			return err
		}
		for i := range bals {
			bals[i] += rewards[i]
			if bals[i] > penalties[i] {
				bals[i] -= penalties[i]
			} else {
				bals[i] = 0
			}
		}
	}
	_, penalties, err := GetInactivityPenaltyDeltas(ctx, st)
	if err != nil {
		return err
	}
	for i := range bals {
		if bals[i] > penalties[i] {
			bals[i] -= penalties[i]
		} else {
			bals[i] = 0
		}
	}
	return st.SetBalances(bals)
}

// ProcessEffectiveBalanceUpdates implements the v1.1 linear legacy BLS
// effective_balance modifier before standard Electra/Gloas hysteresis, with an
// unconditional reset on pq_activation_epoch. process_registry_updates and all
// withdrawal functions remain intentionally unmodified.
func ProcessEffectiveBalanceUpdates(st state.BeaconState) error {
	cfg := params.BeaconConfig()
	nextEpoch := time.CurrentEpoch(st) + 1
	factorBPS := cfg.BLSEffectiveBalanceFactorBPS(nextEpoch)
	effBalanceInc := cfg.EffectiveBalanceIncrement
	hysteresisInc := effBalanceInc / cfg.HysteresisQuotient
	downwardThreshold := hysteresisInc * cfg.HysteresisDownwardMultiplier
	upwardThreshold := hysteresisInc * cfg.HysteresisUpwardMultiplier

	bals := st.Balances()
	return st.ApplyToEveryValidator(func(idx int, val state.ReadOnlyValidator) (*ethpb.Validator, error) {
		balance := bals[idx]
		if !val.IsPQ(nextEpoch) {
			balance = balance * factorBPS / params.BLSHaircutScale
		}
		maxEff := helpers.ValidatorMaxEffectiveBalance(val)

		if balance+downwardThreshold < val.EffectiveBalance() ||
			val.EffectiveBalance()+upwardThreshold < balance ||
			val.PQActivationEpoch() == nextEpoch { // Recompute balance on BLS haircut reset
			effectiveBal := min(balance-balance%effBalanceInc, maxEff)
			if effectiveBal != val.EffectiveBalance() {
				newVal := val.Copy()
				newVal.EffectiveBalance = effectiveBal
				return newVal, nil
			}
		}
		return nil, nil
	})
}

// ProcessAuditedSlotsReset rotates the two-epoch audited_slots ring buffer.
func ProcessAuditedSlotsReset(st state.BeaconState) error {
	return st.RotateAuditedSlots()
}

// ProcessBuilderPendingPayments settles ePBS builder pending payments from
// previous_epoch. Pre-fork Gloas payments use Gloas's per-slot quorum;
// post-fork payments use 60% of the slot's secret-audited committee balance.
func ProcessBuilderPendingPayments(ctx context.Context, st state.BeaconState) error {
	cfg := params.BeaconConfig()
	prevEpoch := time.PrevEpoch(st)
	payments, err := st.BuilderPendingPayments()
	if err != nil {
		return err
	}
	spe := int(cfg.SlotsPerEpoch)
	var withdrawals []*ethpb.BuilderPendingWithdrawal

	if prevEpoch < cfg.PQDasForkEpoch {
		totalActive, err := helpers.TotalActiveBalance(ctx, st)
		if err != nil {
			return err
		}
		perSlotBalance := totalActive / uint64(cfg.SlotsPerEpoch)
		gloasQuorum := primitives.Gwei(perSlotBalance * cfg.BuilderPaymentThresholdNumerator / cfg.BuilderPaymentThresholdDenominator)
		for _, payment := range payments[:spe] {
			if payment != nil && payment.Withdrawal != nil && payment.Withdrawal.Amount > 0 && payment.Weight >= gloasQuorum {
				withdrawals = append(withdrawals, payment.Withdrawal)
			}
		}
	} else {
		auditedSlots, err := st.AuditedSlots()
		if err != nil {
			return err
		}
		for slotOffset := 0; slotOffset < spe; slotOffset++ {
			payment := payments[slotOffset]
			entry := auditedSlots[slotOffset]
			if payment == nil || payment.Withdrawal == nil || payment.Withdrawal.Amount == 0 || entry == nil || !entry.Audited {
				continue
			}
			committee, err := helpers.BeaconCommitteeFromState(ctx, st, entry.Slot, entry.CommitteeIndex)
			if err != nil {
				return err
			}
			committeeBalance := helpers.TotalBalance(st, committee)
			quorum := primitives.Gwei(committeeBalance * cfg.BuilderPaymentThresholdNumerator / cfg.BuilderPaymentThresholdDenominator)
			if payment.Weight >= quorum {
				withdrawals = append(withdrawals, payment.Withdrawal)
			}
		}
	}

	if err := st.AppendBuilderPendingWithdrawals(withdrawals); err != nil {
		return err
	}
	return st.RotateBuilderPendingPayments()
}

// ProcessEpoch executes the PQ-DAS epoch transition in exact spec order.
func ProcessEpoch(ctx context.Context, st state.BeaconState) error {
	if err := ProcessJustificationAndFinalization(ctx, st); err != nil {
		return err
	}
	if err := ProcessInactivityUpdates(ctx, st); err != nil {
		return err
	}
	if err := ProcessRewardsAndPenalties(ctx, st); err != nil {
		return err
	}
	if err := electra.ProcessRegistryUpdates(ctx, st); err != nil {
		return err
	}
	if err := electra.ProcessSlashings(ctx, st); err != nil {
		return err
	}
	if _, err := electra.ProcessEth1DataReset(st); err != nil {
		return err
	}
	totalActive, err := helpers.TotalActiveBalance(ctx, st)
	if err != nil {
		return err
	}
	if err := ProcessPendingDepositsPQDas(ctx, st, primitives.Gwei(totalActive)); err != nil {
		return err
	}
	if err := electra.ProcessPendingConsolidations(ctx, st); err != nil {
		return err
	}
	if err := ProcessBuilderPendingPayments(ctx, st); err != nil {
		return err
	}
	if err := ProcessEffectiveBalanceUpdates(st); err != nil {
		return err
	}
	if _, err := electra.ProcessSlashingsReset(st); err != nil {
		return err
	}
	if _, err := electra.ProcessRandaoMixesReset(st); err != nil {
		return err
	}
	if _, err := electra.ProcessHistoricalDataUpdate(st); err != nil {
		return err
	}
	if _, err := electra.ProcessParticipationFlagUpdates(st); err != nil {
		return err
	}
	if err := ProcessAuditedSlotsReset(st); err != nil {
		return err
	}
	if err := gloas.ProcessProposerLookahead(ctx, st); err != nil {
		return err
	}
	return gloas.ProcessPTCWindow(ctx, st)
}

// Keep altair imported cleanly only if used.
var _ = altair.ProcessParticipationFlagUpdates
var _ = slots.ToEpoch
