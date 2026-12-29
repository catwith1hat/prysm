package state_native

import (
	"fmt"
	"runtime"
	"slices"

	"github.com/OffchainLabs/go-bitfield"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state/fieldtrie"
	customtypes "github.com/OffchainLabs/prysm/v7/beacon-chain/state/state-native/custom-types"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state/state-native/types"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state/stateutil"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
	"github.com/pkg/errors"
)

const pqDasSharedFieldRefCount = 16 // Gloas 13 + AuditedSlots, PreviousRoundTargetVotes, CurrentRoundTargetVotes

func newPQDas(st *ethpb.BeaconStatePQDas) (state.BeaconState, error) {
	if st == nil {
		return nil, errors.New("received nil state")
	}

	hRoots := customtypes.HistoricalRoots(make([][32]byte, len(st.HistoricalRoots)))
	for i, r := range st.HistoricalRoots {
		hRoots[i] = bytesutil.ToBytes32(r)
	}

	proposerLookahead := make([]primitives.ValidatorIndex, len(st.ProposerLookahead))
	for i, v := range st.ProposerLookahead {
		proposerLookahead[i] = primitives.ValidatorIndex(v)
	}

	validators := stateutil.CompactValidatorsFromProtoPQDas(st.Validators)
	builders, builderPQData := stateutil.BuildersFromProtoPQDas(st.Builders)

	fieldCount := params.BeaconConfig().BeaconStatePQDasFieldCount
	b := &BeaconState{
		version:                       version.PQDas,
		genesisTime:                   st.GenesisTime,
		genesisValidatorsRoot:         bytesutil.ToBytes32(st.GenesisValidatorsRoot),
		slot:                          st.Slot,
		fork:                          st.Fork,
		latestBlockHeader:             st.LatestBlockHeader,
		historicalRoots:               hRoots,
		eth1Data:                      st.Eth1Data,
		eth1DataVotes:                 st.Eth1DataVotes,
		eth1DepositIndex:              st.Eth1DepositIndex,
		slashings:                     st.Slashings,
		previousEpochParticipation:    st.PreviousEpochParticipation,
		currentEpochParticipation:     st.CurrentEpochParticipation,
		justificationBits:             st.JustificationBits,
		previousJustifiedCheckpoint:   st.PreviousJustifiedCheckpoint,
		currentJustifiedCheckpoint:    st.CurrentJustifiedCheckpoint,
		finalizedCheckpoint:           st.FinalizedCheckpoint,
		nextWithdrawalIndex:           st.NextWithdrawalIndex,
		nextWithdrawalValidatorIndex:  st.NextWithdrawalValidatorIndex,
		historicalSummaries:           st.HistoricalSummaries,
		depositRequestsStartIndex:     st.DepositRequestsStartIndex,
		depositBalanceToConsume:       st.DepositBalanceToConsume,
		exitBalanceToConsume:          st.ExitBalanceToConsume,
		earliestExitEpoch:             st.EarliestExitEpoch,
		consolidationBalanceToConsume: st.ConsolidationBalanceToConsume,
		earliestConsolidationEpoch:    st.EarliestConsolidationEpoch,
		pendingDeposits:               st.PendingDeposits,
		pendingPartialWithdrawals:     st.PendingPartialWithdrawals,
		pendingConsolidations:         st.PendingConsolidations,
		proposerLookahead:             proposerLookahead,
		latestExecutionPayloadBid:     st.LatestExecutionPayloadBid,
		builders:                      builders,
		builderPQDasData:              builderPQData,
		nextWithdrawalBuilderIndex:    st.NextWithdrawalBuilderIndex,
		executionPayloadAvailability:  st.ExecutionPayloadAvailability,
		builderPendingPayments:        st.BuilderPendingPayments,
		builderPendingWithdrawals:     st.BuilderPendingWithdrawals,
		latestBlockHash:               st.LatestBlockHash,
		payloadExpectedWithdrawals:    st.PayloadExpectedWithdrawals,
		ptcWindow:                     ethpb.PTCWindowFromPQ(st.PtcWindow),
		auditedSlots:                  st.AuditedSlots,
		previousRoundTargetVotes:      st.PreviousRoundTargetVotes,
		currentRoundTargetVotes:       st.CurrentRoundTargetVotes,
		currentFFGRound:               st.CurrentFfgRound,
		previousRoundStartEpoch:       st.PreviousRoundStartEpoch,
		currentRoundStartEpoch:        st.CurrentRoundStartEpoch,
		previousRoundTargetRoot:       bytesutil.ToBytes32(st.PreviousRoundTargetRoot),
		currentRoundTargetRoot:        bytesutil.ToBytes32(st.CurrentRoundTargetRoot),
		previousJustifiedRound:        st.PreviousJustifiedRound,
		currentJustifiedRound:         st.CurrentJustifiedRound,
		finalizedRound:                st.FinalizedRound,
		dirtyFields:                   make(map[types.FieldIndex]bool, fieldCount),
		dirtyIndices:                  make(map[types.FieldIndex][]uint64, fieldCount),
		stateFieldLeaves:              make(map[types.FieldIndex]*fieldtrie.FieldTrie, len(fieldMap)),
		rebuildTrie:                   make(map[types.FieldIndex]bool, fieldCount),
		valMapHandler:                 stateutil.NewValMapHandler(stateutil.CompactValidatorsToProto(validators)),
		builderIdxMap:                 newBuilderIdxMap(builders),
	}

	b.blockRootsMultiValue = NewMultiValueBlockRoots(st.BlockRoots)
	b.stateRootsMultiValue = NewMultiValueStateRoots(st.StateRoots)
	b.randaoMixesMultiValue = NewMultiValueRandaoMixes(st.RandaoMixes)
	b.balancesMultiValue = NewMultiValueBalances(st.Balances)
	b.validatorsMultiValue = newMultiValueCompactValidators(validators)
	b.inactivityScoresMultiValue = NewMultiValueInactivityScores(st.InactivityScores)
	b.sharedFieldReferences = make(map[types.FieldIndex]*stateutil.Reference, pqDasSharedFieldRefCount)

	for _, f := range pqDasFields {
		b.dirtyFields[f] = true
		b.rebuildTrie[f] = true
		b.dirtyIndices[f] = []uint64{}
		dt, ok := fieldMap[f]
		if !ok {
			continue
		}
		trie, err := fieldtrie.NewFieldTrie(f, dt, nil, 0, promotionThresholdByField[f])
		if err != nil {
			return nil, fmt.Errorf("create field trie for %s: %w", f, err)
		}
		b.stateFieldLeaves[f] = trie
	}

	b.sharedFieldReferences[types.HistoricalRoots] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.Eth1DataVotes] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.Slashings] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.PreviousEpochParticipationBits] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.CurrentEpochParticipationBits] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.HistoricalSummaries] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.PendingDeposits] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.PendingPartialWithdrawals] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.PendingConsolidations] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.ProposerLookahead] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.Builders] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.BuilderPendingWithdrawals] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.PTCWindow] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.AuditedSlots] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.PreviousRoundTargetVotes] = stateutil.NewRef(1)
	b.sharedFieldReferences[types.CurrentRoundTargetVotes] = stateutil.NewRef(1)

	state.Count.Inc()
	runtime.SetFinalizer(b, finalizerCleanup)
	return b, nil
}

func (b *BeaconState) AuditedSlots() ([]*ethpb.AuditedSlot, error) {
	if b.version != version.PQDas {
		return nil, errNotSupported("AuditedSlots", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	out := make([]*ethpb.AuditedSlot, len(b.auditedSlots))
	for i, s := range b.auditedSlots {
		out[i] = s.Copy()
	}
	return out, nil
}

func (b *BeaconState) AuditedSlotAtIndex(idx uint64) (*ethpb.AuditedSlot, error) {
	if b.version != version.PQDas {
		return nil, errNotSupported("AuditedSlotAtIndex", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	if idx >= uint64(len(b.auditedSlots)) {
		return nil, fmt.Errorf("audited slot index %d out of bounds (len %d)", idx, len(b.auditedSlots))
	}
	return b.auditedSlots[idx].Copy(), nil
}

func (b *BeaconState) SetAuditedSlotAtIndex(idx uint64, entry *ethpb.AuditedSlot) error {
	if b.version != version.PQDas {
		return errNotSupported("SetAuditedSlotAtIndex", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	if idx >= uint64(len(b.auditedSlots)) {
		return fmt.Errorf("audited slot index %d out of bounds (len %d)", idx, len(b.auditedSlots))
	}
	slots := b.auditedSlots
	if b.sharedFieldReferences[types.AuditedSlots].Refs() > 1 {
		slots = make([]*ethpb.AuditedSlot, len(b.auditedSlots))
		for i, s := range b.auditedSlots {
			slots[i] = s.Copy()
		}
		b.sharedFieldReferences[types.AuditedSlots].MinusRef()
		b.sharedFieldReferences[types.AuditedSlots] = stateutil.NewRef(1)
	}
	slots[idx] = entry.Copy()
	b.auditedSlots = slots
	b.markFieldAsDirty(types.AuditedSlots)
	return nil
}

func (b *BeaconState) RotateAuditedSlots() error {
	if b.version != version.PQDas {
		return errNotSupported("RotateAuditedSlots", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	spe := int(params.BeaconConfig().SlotsPerEpoch)
	if len(b.auditedSlots) != 2*spe {
		return fmt.Errorf("invalid audited_slots length %d, want %d", len(b.auditedSlots), 2*spe)
	}
	next := make([]*ethpb.AuditedSlot, 2*spe)
	for i := range spe {
		next[i] = b.auditedSlots[spe+i].Copy()
		next[spe+i] = &ethpb.AuditedSlot{CommitteeCount: 1}
	}
	b.sharedFieldReferences[types.AuditedSlots].MinusRef()
	b.sharedFieldReferences[types.AuditedSlots] = stateutil.NewRef(1)
	b.auditedSlots = next
	b.markFieldAsDirty(types.AuditedSlots)
	return nil
}

func (b *BeaconState) PreviousRoundTargetVotes() (bitfield.Bitlist, error) {
	if b.version != version.PQDas {
		return nil, errNotSupported("PreviousRoundTargetVotes", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return bytesutil.SafeCopyBytes(b.previousRoundTargetVotes), nil
}

func (b *BeaconState) CurrentRoundTargetVotes() (bitfield.Bitlist, error) {
	if b.version != version.PQDas {
		return nil, errNotSupported("CurrentRoundTargetVotes", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return bytesutil.SafeCopyBytes(b.currentRoundTargetVotes), nil
}

func (b *BeaconState) SetPreviousRoundTargetVotes(votes bitfield.Bitlist) error {
	if b.version != version.PQDas {
		return errNotSupported("SetPreviousRoundTargetVotes", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.sharedFieldReferences[types.PreviousRoundTargetVotes].MinusRef()
	b.sharedFieldReferences[types.PreviousRoundTargetVotes] = stateutil.NewRef(1)
	b.previousRoundTargetVotes = bytesutil.SafeCopyBytes(votes)
	b.markFieldAsDirty(types.PreviousRoundTargetVotes)
	return nil
}

func (b *BeaconState) SetCurrentRoundTargetVotes(votes bitfield.Bitlist) error {
	if b.version != version.PQDas {
		return errNotSupported("SetCurrentRoundTargetVotes", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.sharedFieldReferences[types.CurrentRoundTargetVotes].MinusRef()
	b.sharedFieldReferences[types.CurrentRoundTargetVotes] = stateutil.NewRef(1)
	b.currentRoundTargetVotes = bytesutil.SafeCopyBytes(votes)
	b.markFieldAsDirty(types.CurrentRoundTargetVotes)
	return nil
}

func (b *BeaconState) SetPreviousRoundTargetVoteAtIndex(idx uint64, val bool) error {
	if b.version != version.PQDas {
		return errNotSupported("SetPreviousRoundTargetVoteAtIndex", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	votes := bitfield.Bitlist(b.previousRoundTargetVotes)
	if b.sharedFieldReferences[types.PreviousRoundTargetVotes].Refs() > 1 {
		votes = bitfield.Bitlist(bytesutil.SafeCopyBytes(b.previousRoundTargetVotes))
		b.sharedFieldReferences[types.PreviousRoundTargetVotes].MinusRef()
		b.sharedFieldReferences[types.PreviousRoundTargetVotes] = stateutil.NewRef(1)
	}
	if idx >= votes.Len() {
		next := bitfield.NewBitlist(idx + 1)
		for i := uint64(0); i < votes.Len(); i++ {
			if votes.BitAt(i) {
				next.SetBitAt(i, true)
			}
		}
		votes = next
	}
	votes.SetBitAt(idx, val)
	b.previousRoundTargetVotes = votes
	b.markFieldAsDirty(types.PreviousRoundTargetVotes)
	return nil
}

func (b *BeaconState) SetCurrentRoundTargetVoteAtIndex(idx uint64, val bool) error {
	if b.version != version.PQDas {
		return errNotSupported("SetCurrentRoundTargetVoteAtIndex", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	votes := bitfield.Bitlist(b.currentRoundTargetVotes)
	if b.sharedFieldReferences[types.CurrentRoundTargetVotes].Refs() > 1 {
		votes = bitfield.Bitlist(bytesutil.SafeCopyBytes(b.currentRoundTargetVotes))
		b.sharedFieldReferences[types.CurrentRoundTargetVotes].MinusRef()
		b.sharedFieldReferences[types.CurrentRoundTargetVotes] = stateutil.NewRef(1)
	}
	if idx >= votes.Len() {
		next := bitfield.NewBitlist(idx + 1)
		for i := uint64(0); i < votes.Len(); i++ {
			if votes.BitAt(i) {
				next.SetBitAt(i, true)
			}
		}
		votes = next
	}
	votes.SetBitAt(idx, val)
	b.currentRoundTargetVotes = votes
	b.markFieldAsDirty(types.CurrentRoundTargetVotes)
	return nil
}

func (b *BeaconState) CurrentFFGRound() (uint64, error) {
	if b.version != version.PQDas {
		return 0, errNotSupported("CurrentFFGRound", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return b.currentFFGRound, nil
}

func (b *BeaconState) SetCurrentFFGRound(round uint64) error {
	if b.version != version.PQDas {
		return errNotSupported("SetCurrentFFGRound", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.currentFFGRound = round
	b.markFieldAsDirty(types.CurrentFFGRound)
	return nil
}

func (b *BeaconState) PreviousRoundStartEpoch() (primitives.Epoch, error) {
	if b.version != version.PQDas {
		return 0, errNotSupported("PreviousRoundStartEpoch", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return b.previousRoundStartEpoch, nil
}

func (b *BeaconState) SetPreviousRoundStartEpoch(epoch primitives.Epoch) error {
	if b.version != version.PQDas {
		return errNotSupported("SetPreviousRoundStartEpoch", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.previousRoundStartEpoch = epoch
	b.markFieldAsDirty(types.PreviousRoundStartEpoch)
	return nil
}

func (b *BeaconState) CurrentRoundStartEpoch() (primitives.Epoch, error) {
	if b.version != version.PQDas {
		return 0, errNotSupported("CurrentRoundStartEpoch", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return b.currentRoundStartEpoch, nil
}

func (b *BeaconState) SetCurrentRoundStartEpoch(epoch primitives.Epoch) error {
	if b.version != version.PQDas {
		return errNotSupported("SetCurrentRoundStartEpoch", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.currentRoundStartEpoch = epoch
	b.markFieldAsDirty(types.CurrentRoundStartEpoch)
	return nil
}

func (b *BeaconState) PreviousRoundTargetRoot() ([32]byte, error) {
	if b.version != version.PQDas {
		return [32]byte{}, errNotSupported("PreviousRoundTargetRoot", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return b.previousRoundTargetRoot, nil
}

func (b *BeaconState) SetPreviousRoundTargetRoot(root [32]byte) error {
	if b.version != version.PQDas {
		return errNotSupported("SetPreviousRoundTargetRoot", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.previousRoundTargetRoot = root
	b.markFieldAsDirty(types.PreviousRoundTargetRoot)
	return nil
}

func (b *BeaconState) CurrentRoundTargetRoot() ([32]byte, error) {
	if b.version != version.PQDas {
		return [32]byte{}, errNotSupported("CurrentRoundTargetRoot", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return b.currentRoundTargetRoot, nil
}

func (b *BeaconState) SetCurrentRoundTargetRoot(root [32]byte) error {
	if b.version != version.PQDas {
		return errNotSupported("SetCurrentRoundTargetRoot", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.currentRoundTargetRoot = root
	b.markFieldAsDirty(types.CurrentRoundTargetRoot)
	return nil
}

func (b *BeaconState) PreviousJustifiedRound() (uint64, error) {
	if b.version != version.PQDas {
		return 0, errNotSupported("PreviousJustifiedRound", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return b.previousJustifiedRound, nil
}

func (b *BeaconState) SetPreviousJustifiedRound(round uint64) error {
	if b.version != version.PQDas {
		return errNotSupported("SetPreviousJustifiedRound", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.previousJustifiedRound = round
	b.markFieldAsDirty(types.PreviousJustifiedRound)
	return nil
}

func (b *BeaconState) CurrentJustifiedRound() (uint64, error) {
	if b.version != version.PQDas {
		return 0, errNotSupported("CurrentJustifiedRound", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return b.currentJustifiedRound, nil
}

func (b *BeaconState) SetCurrentJustifiedRound(round uint64) error {
	if b.version != version.PQDas {
		return errNotSupported("SetCurrentJustifiedRound", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.currentJustifiedRound = round
	b.markFieldAsDirty(types.CurrentJustifiedRound)
	return nil
}

func (b *BeaconState) FinalizedRound() (uint64, error) {
	if b.version != version.PQDas {
		return 0, errNotSupported("FinalizedRound", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	return b.finalizedRound, nil
}

func (b *BeaconState) SetFinalizedRound(round uint64) error {
	if b.version != version.PQDas {
		return errNotSupported("SetFinalizedRound", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.finalizedRound = round
	b.markFieldAsDirty(types.FinalizedRound)
	return nil
}

func (b *BeaconState) PQPubkeyAtIndex(idx primitives.ValidatorIndex) ([fieldparams.XMSSPubkeyLength]byte, error) {
	if b.version != version.PQDas {
		return [fieldparams.XMSSPubkeyLength]byte{}, errNotSupported("PQPubkeyAtIndex", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	v, err := b.validatorsMultiValue.At(b, uint64(idx))
	if err != nil {
		return [fieldparams.XMSSPubkeyLength]byte{}, err
	}
	return v.PQPubkey, nil
}

func (b *BeaconState) PQActivationEpochAtIndex(idx primitives.ValidatorIndex) (primitives.Epoch, error) {
	if b.version != version.PQDas {
		return 0, errNotSupported("PQActivationEpochAtIndex", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	v, err := b.validatorsMultiValue.At(b, uint64(idx))
	if err != nil {
		return 0, err
	}
	return v.PQActivationEpoch, nil
}

func (b *BeaconState) IsPQValidator(idx primitives.ValidatorIndex, epoch primitives.Epoch) (bool, error) {
	if b.version != version.PQDas {
		return false, nil
	}
	act, err := b.PQActivationEpochAtIndex(idx)
	if err != nil {
		return false, err
	}
	return act <= epoch, nil
}

func (b *BeaconState) HasValidatorPQPubkey(pqPubkey [fieldparams.XMSSPubkeyLength]byte) (bool, error) {
	if b.version != version.PQDas {
		return false, errNotSupported("HasValidatorPQPubkey", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	n := b.validatorsMultiValue.Len(b)
	for i := range n {
		v, err := b.validatorsMultiValue.At(b, uint64(i))
		if err != nil {
			return false, err
		}
		if v.PQPubkey == pqPubkey {
			return true, nil
		}
	}
	return false, nil
}

func (b *BeaconState) SetValidatorPQRegistrationPQDas(
	idx primitives.ValidatorIndex,
	pqPubkey [fieldparams.XMSSPubkeyLength]byte,
	vrfRoot [fieldparams.VRFNodeLength]byte,
	activationEpoch primitives.Epoch,
) error {
	if b.version != version.PQDas {
		return errNotSupported("SetValidatorPQRegistrationPQDas", b.version)
	}
	current, err := b.validatorsMultiValue.At(b, uint64(idx))
	if err != nil {
		return errors.Wrap(err, "could not read validator")
	}
	current.PQDas = true
	current.PQPubkey = pqPubkey
	current.VrfRoot = vrfRoot
	current.PQActivationEpoch = activationEpoch
	if err := b.validatorsMultiValue.UpdateAt(b, uint64(idx), current); err != nil {
		return errors.Wrap(err, "could not update validator")
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	b.markFieldAsDirty(types.Validators)
	b.addDirtyIndices(types.Validators, []uint64{uint64(idx)})
	return nil
}

func (b *BeaconState) AppendValidatorPQDas(
	val *ethpb.Validator,
	pqPubkey [fieldparams.XMSSPubkeyLength]byte,
	vrfRoot [fieldparams.VRFNodeLength]byte,
	activationEpoch primitives.Epoch,
) error {
	if b.version != version.PQDas {
		return errNotSupported("AppendValidatorPQDas", b.version)
	}
	compactValidator := stateutil.CompactValidatorFromProto(val)
	compactValidator.PQDas = true
	compactValidator.PQPubkey = pqPubkey
	compactValidator.VrfRoot = vrfRoot
	compactValidator.PQActivationEpoch = activationEpoch
	b.validatorsMultiValue.Append(b, compactValidator)
	valIdx := primitives.ValidatorIndex(b.validatorsMultiValue.Len(b) - 1)

	b.lock.Lock()
	defer b.lock.Unlock()
	b.valMapHandler.Set(bytesutil.ToBytes48(val.PublicKey), valIdx)
	b.markFieldAsDirty(types.Validators)
	b.addDirtyIndices(types.Validators, []uint64{uint64(valIdx)})
	return nil
}

func (b *BeaconState) BuilderPQData(idx primitives.BuilderIndex) ([fieldparams.XMSSPubkeyLength]byte, primitives.Epoch, error) {
	if b.version != version.PQDas {
		return [fieldparams.XMSSPubkeyLength]byte{}, 0, errNotSupported("BuilderPQData", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	if int(idx) >= len(b.builders) {
		return [fieldparams.XMSSPubkeyLength]byte{}, 0, fmt.Errorf("builder index %d out of range", idx)
	}
	if int(idx) >= len(b.builderPQDasData) {
		return [fieldparams.XMSSPubkeyLength]byte{}, params.BeaconConfig().FarFutureEpoch, nil
	}
	d := b.builderPQDasData[idx]
	return d.PQPubkey, d.PQActivationEpoch, nil
}

func (b *BeaconState) IsPQBuilder(idx primitives.BuilderIndex, epoch primitives.Epoch) (bool, error) {
	if b.version != version.PQDas {
		return false, nil
	}
	_, act, err := b.BuilderPQData(idx)
	if err != nil {
		return false, err
	}
	return act <= epoch, nil
}

func (b *BeaconState) HasBuilderPQPubkey(pqPubkey [fieldparams.XMSSPubkeyLength]byte) (bool, error) {
	if b.version != version.PQDas {
		return false, errNotSupported("HasBuilderPQPubkey", b.version)
	}
	b.lock.RLock()
	defer b.lock.RUnlock()
	for _, d := range b.builderPQDasData {
		if d.PQPubkey == pqPubkey {
			return true, nil
		}
	}
	return false, nil
}

func (b *BeaconState) SetBuilderPQDataAtIndex(
	idx primitives.BuilderIndex,
	pqPubkey [fieldparams.XMSSPubkeyLength]byte,
	activationEpoch primitives.Epoch,
) error {
	if b.version != version.PQDas {
		return errNotSupported("SetBuilderPQDataAtIndex", b.version)
	}
	b.lock.Lock()
	defer b.lock.Unlock()
	data := b.builderPQDasData
	if b.sharedFieldReferences[types.Builders].Refs() > 1 || len(data) <= int(idx) {
		nextLen := max(len(data), len(b.builders), int(idx)+1)
		next := make([]stateutil.BuilderPQDasData, nextLen)
		for i := range next {
			next[i].PQActivationEpoch = params.BeaconConfig().FarFutureEpoch
		}
		copy(next, data)
		if b.sharedFieldReferences[types.Builders].Refs() > 1 {
			b.sharedFieldReferences[types.Builders].MinusRef()
			b.sharedFieldReferences[types.Builders] = stateutil.NewRef(1)
		}
		data = next
	} else {
		data = slices.Clone(data)
	}
	data[idx] = stateutil.BuilderPQDasData{
		PQPubkey:          pqPubkey,
		PQActivationEpoch: activationEpoch,
	}
	b.builderPQDasData = data
	b.markFieldAsDirty(types.Builders)
	return nil
}

func (b *BeaconState) copyBuilderPQDasData() []stateutil.BuilderPQDasData {
	return slices.Clone(b.builderPQDasData)
}
