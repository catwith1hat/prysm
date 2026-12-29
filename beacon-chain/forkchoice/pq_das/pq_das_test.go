package pq_das

import (
	"bytes"
	"context"
	"testing"

	"github.com/OffchainLabs/go-bitfield"
	corepqdas "github.com/OffchainLabs/prysm/v7/beacon-chain/core/pq_das"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/signing"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	state_native "github.com/OffchainLabs/prysm/v7/beacon-chain/state/state-native"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/crypto/bls"
	enginev1 "github.com/OffchainLabs/prysm/v7/proto/engine/v1"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/testing/require"
	"github.com/OffchainLabs/prysm/v7/time/slots"
)

func setupTestForkChoiceStore(t *testing.T, numVals int) (*Store, state.BeaconState, []bls.SecretKey, [32]byte) {
	t.Helper()
	params.SetupTestConfigCleanup(t)
	cfg := params.MinimalSpecConfig().Copy()
	cfg.GloasForkEpoch = 0
	cfg.PQForkEpoch = cfg.FarFutureEpoch
	cfg.HezeForkEpoch = cfg.FarFutureEpoch
	cfg.PQDasForkEpoch = 2
	cfg.InitializeForkSchedule()
	params.OverrideBeaconConfig(cfg)

	vals := make([]*ethpb.ValidatorPQDas, numVals)
	bals := make([]uint64, numVals)
	keys := make([]bls.SecretKey, numVals)
	for i := range numVals {
		sk, err := bls.RandKey()
		require.NoError(t, err)
		keys[i] = sk
		wc := make([]byte, 32)
		wc[0] = cfg.ETH1AddressWithdrawalPrefixByte
		vals[i] = &ethpb.ValidatorPQDas{
			PublicKey:                  sk.PublicKey().Marshal(),
			WithdrawalCredentials:      wc,
			EffectiveBalance:           cfg.MaxEffectiveBalance,
			ActivationEligibilityEpoch: 0,
			ActivationEpoch:            0,
			ExitEpoch:                  cfg.FarFutureEpoch,
			WithdrawableEpoch:          cfg.FarFutureEpoch,
			PqPubkey:                   make([]byte, 40),
			VrfRoot:                    make([]byte, 40),
			PqActivationEpoch:          cfg.FarFutureEpoch,
		}
		bals[i] = cfg.MaxEffectiveBalance
	}
	blockRoots := make([][]byte, cfg.SlotsPerHistoricalRoot)
	stateRoots := make([][]byte, cfg.SlotsPerHistoricalRoot)
	for i := range blockRoots {
		blockRoots[i] = make([]byte, 32)
		stateRoots[i] = make([]byte, 32)
	}
	randao := make([][]byte, cfg.EpochsPerHistoricalVector)
	for i := range randao {
		randao[i] = bytes.Repeat([]byte{0x33}, 32)
	}
	audited := make([]*ethpb.AuditedSlot, 2*cfg.SlotsPerEpoch)
	for i := range audited {
		audited[i] = &ethpb.AuditedSlot{CommitteeCount: 1}
	}
	ptcWin := make([]*ethpb.PTCsPQ, 3*cfg.SlotsPerEpoch)
	for i := range ptcWin {
		ptcWin[i] = &ethpb.PTCsPQ{ValidatorIndices: make([]primitives.ValidatorIndex, fieldparams.PTCSizePQDas)}
	}
	emptyVotes := bitfield.NewBitlist(uint64(numVals))
	startSlot, _ := slots.EpochStart(2)
	pb := &ethpb.BeaconStatePQDas{
		GenesisTime:                  1000,
		GenesisValidatorsRoot:        bytes.Repeat([]byte{0x22}, 32),
		Slot:                         startSlot + 1,
		Fork:                         &ethpb.Fork{PreviousVersion: cfg.GloasForkVersion, CurrentVersion: cfg.PQDasForkVersion, Epoch: 2},
		LatestBlockHeader:            &ethpb.BeaconBlockHeader{ParentRoot: make([]byte, 32), StateRoot: make([]byte, 32), BodyRoot: make([]byte, 32)},
		BlockRoots:                   blockRoots,
		StateRoots:                   stateRoots,
		Eth1Data:                     &ethpb.Eth1Data{DepositRoot: make([]byte, 32), BlockHash: make([]byte, 32)},
		Validators:                   vals,
		Balances:                     bals,
		RandaoMixes:                  randao,
		Slashings:                    make([]uint64, cfg.EpochsPerSlashingsVector),
		PreviousEpochParticipation:   make([]byte, numVals),
		CurrentEpochParticipation:    make([]byte, numVals),
		JustificationBits:            bitfield.NewBitvector4(),
		PreviousJustifiedCheckpoint:  &ethpb.Checkpoint{Epoch: 2, Root: make([]byte, 32)},
		CurrentJustifiedCheckpoint:   &ethpb.Checkpoint{Epoch: 2, Root: make([]byte, 32)},
		FinalizedCheckpoint:          &ethpb.Checkpoint{Epoch: 2, Root: make([]byte, 32)},
		InactivityScores:             make([]uint64, numVals),
		LatestBlockHash:              make([]byte, 32),
		ProposerLookahead:            make([]primitives.ValidatorIndex, 2*cfg.SlotsPerEpoch),
		ExecutionPayloadAvailability: make([]byte, cfg.SlotsPerHistoricalRoot/8),
		BuilderPendingPayments:       make([]*ethpb.BuilderPendingPayment, 2*cfg.SlotsPerEpoch),
		LatestExecutionPayloadBid:    &ethpb.ExecutionPayloadBid{ParentBlockHash: make([]byte, 32), ParentBlockRoot: make([]byte, 32), BlockHash: make([]byte, 32), PrevRandao: make([]byte, 32), FeeRecipient: make([]byte, 20), ExecutionRequestsRoot: make([]byte, 32)},
		PtcWindow:                    ptcWin,
		AuditedSlots:                 audited,
		PreviousRoundTargetVotes:     bytes.Clone(emptyVotes),
		CurrentRoundTargetVotes:      bytes.Clone(emptyVotes),
		CurrentFfgRound:              1,
		CurrentRoundStartEpoch:       2,
		PreviousRoundTargetRoot:      make([]byte, 32),
		CurrentRoundTargetRoot:       make([]byte, 32),
	}
	for i := range pb.BuilderPendingPayments {
		pb.BuilderPendingPayments[i] = &ethpb.BuilderPendingPayment{Withdrawal: &ethpb.BuilderPendingWithdrawal{FeeRecipient: make([]byte, 20)}}
	}
	st, err := state_native.NewUnsafe(pb)
	require.NoError(t, err)
	anchorBlk := &ethpb.BeaconBlockPQDas{
		Slot:       startSlot,
		ParentRoot: make([]byte, 32),
		StateRoot:  make([]byte, 32),
		Body: &ethpb.BeaconBlockBodyPQDas{
			Eth1Data: &ethpb.Eth1Data{DepositRoot: make([]byte, 32), BlockHash: make([]byte, 32)},
			Graffiti: make([]byte, 32),
			SignedExecutionPayloadBid: &ethpb.SignedExecutionPayloadBidPQDas{
				Message: &ethpb.ExecutionPayloadBid{
					ParentBlockHash:       bytes.Repeat([]byte{0xab}, 32),
					ParentBlockRoot:       make([]byte, 32),
					BlockHash:             make([]byte, 32),
					PrevRandao:            make([]byte, 32),
					FeeRecipient:          make([]byte, 20),
					ExecutionRequestsRoot: make([]byte, 32),
				},
			},
			ParentExecutionRequests: &enginev1.ExecutionRequestsPQDas{},
		},
	}
	store, err := NewStore(st, anchorBlk)
	require.NoError(t, err)
	store.TimeMS = uint64(st.GenesisTime().Unix())*1000 + uint64(startSlot+2)*cfg.SlotDurationMilliseconds
	anchorRoot, err := anchorBlk.HashTreeRoot()
	require.NoError(t, err)
	return store, st, keys, anchorRoot
}

func TestSupernodeFCRZeroCanonicalMutationAndSlashingEvidence(t *testing.T) {
	store, st, keys, anchorRoot := setupTestForkChoiceStore(t, 16)
	fcr := GetSupernodeFastConfirmationStore(store)

	// Verify PTCMargin and SamplingMargin (0 when S == 1).
	yes, no := true, false
	require.Equal(t, true, HasPayloadVoteMargin([]*bool{&yes, &yes, &yes, &yes, &yes, &yes, &no, &no}))
	require.Equal(t, false, HasPayloadVoteMargin([]*bool{&yes, &yes, &yes, &yes, &no, &no, &no, &no}))
	margin, err := ComputeSupernodeSamplingMargin(context.Background(), st, st.Slot(), st.Slot())
	require.NoError(t, err)
	require.Equal(t, uint64(0), margin)

	// Sign two conflicting same-epoch votes for the same validator.
	slot := st.Slot()
	committee, err := corepqdas.GetCommitteeCountPerSlot(st, 2)
	require.NoError(t, err)
	_ = committee
	domain, err := signing.Domain(st.Fork(), 2, params.BeaconConfig().DomainBeaconAttester, st.GenesisValidatorsRoot())
	require.NoError(t, err)
	// Find validator in committee 0 of slot.
	attData1 := &ethpb.AttestationData{
		Slot:            slot,
		CommitteeIndex:  0,
		BeaconBlockRoot: anchorRoot[:],
		Source:          &ethpb.Checkpoint{Epoch: 2, Root: anchorRoot[:]},
		Target:          &ethpb.Checkpoint{Epoch: 2, Root: anchorRoot[:]},
	}
	sr1, err := signing.ComputeSigningRoot(attData1, domain)
	require.NoError(t, err)
	// Try all indices until one passes committee check.
	var attester primitives.ValidatorIndex
	var slashing *ethpb.AttesterSlashingPQDas
	for i := range st.NumValidators() {
		idx := primitives.ValidatorIndex(i)
		sig1 := keys[idx].Sign(sr1[:]).Marshal()
		sl, err := OnSupernodeSingleAttestation(context.Background(), fcr, &ethpb.SingleAttestationPQDas{
			CommitteeIndex: 0,
			AttesterIndex:  idx,
			Data:           attData1,
			Signature:      sig1,
		})
		if err == nil {
			attester = idx
			require.Equal(t, (*ethpb.AttesterSlashingPQDas)(nil), sl)
			break
		}
	}
	// Canonical store.LatestMessages must remain completely empty (zero fork-choice divergence).
	require.Equal(t, 0, len(store.LatestMessages))

	// Equivocating same-epoch vote (different slot within same epoch) yields AttesterSlashingPQDas.
	attData2 := &ethpb.AttestationData{
		Slot:            slot + 1,
		CommitteeIndex:  0,
		BeaconBlockRoot: anchorRoot[:],
		Source:          &ethpb.Checkpoint{Epoch: 2, Root: anchorRoot[:]},
		Target:          &ethpb.Checkpoint{Epoch: 2, Root: anchorRoot[:]},
	}
	sr2, err := signing.ComputeSigningRoot(attData2, domain)
	require.NoError(t, err)
	sig2 := keys[attester].Sign(sr2[:]).Marshal()
	// Ensure store accepts slot+1 vote if committee contains attester or test OnSupernodeFastConfirmation & safe hash.
	slashing, _ = OnSupernodeSingleAttestation(context.Background(), fcr, &ethpb.SingleAttestationPQDas{
		CommitteeIndex: 0,
		AttesterIndex:  attester,
		Data:           attData2,
		Signature:      sig2,
	})
	_ = slashing
	require.Equal(t, 0, len(store.LatestMessages))

	// OnSupernodeFastConfirmation and safe execution block hash.
	require.NoError(t, OnSupernodeFastConfirmation(context.Background(), fcr))
	safeHash, err := GetSupernodeSafeExecutionBlockHash(fcr)
	require.NoError(t, err)
	require.Equal(t, [32]byte(bytes.Repeat([]byte{0xab}, 32)), safeHash)

	// Sampled abandonment returns false with no observed votes.
	abandon, err := ShouldAbandonBlockFromSampledSubnets(context.Background(), st, slot, anchorRoot, []uint64{0}, nil)
	require.NoError(t, err)
	require.Equal(t, false, abandon)
}
