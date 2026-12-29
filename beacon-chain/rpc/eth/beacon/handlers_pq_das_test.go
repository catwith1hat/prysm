package beacon

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/OffchainLabs/go-bitfield"
	"github.com/OffchainLabs/prysm/v7/api"
	"github.com/OffchainLabs/prysm/v7/api/server/structs"
	chainmock "github.com/OffchainLabs/prysm/v7/beacon-chain/blockchain/testing"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/helpers"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/pq_das"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/signing"
	state_native "github.com/OffchainLabs/prysm/v7/beacon-chain/state/state-native"
	mockSync "github.com/OffchainLabs/prysm/v7/beacon-chain/sync/initial-sync/testing"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/crypto/bls"
	eth "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/testing/require"
	"github.com/OffchainLabs/prysm/v7/time/slots"
	"github.com/ethereum/go-ethereum/common/hexutil"
	leanpq "leanvm.org/go"
)

func TestSubmitAndListAttestationsPQDasDualSig(t *testing.T) {
	params.SetupTestConfigCleanup(t)
	cfg := params.MinimalSpecConfig().Copy()
	cfg.GloasForkEpoch = 0
	cfg.PQForkEpoch = cfg.FarFutureEpoch
	cfg.HezeForkEpoch = cfg.FarFutureEpoch
	cfg.PQDasForkEpoch = 2
	cfg.InitializeForkSchedule()
	params.OverrideBeaconConfig(cfg)

	const numVals = 8
	vals := make([]*eth.ValidatorPQDas, numVals)
	bals := make([]uint64, numVals)
	blsKeys := make([]bls.SecretKey, numVals)
	for i := range numVals {
		sk, err := bls.RandKey()
		require.NoError(t, err)
		blsKeys[i] = sk
		wc := make([]byte, 32)
		wc[0] = cfg.ETH1AddressWithdrawalPrefixByte
		vals[i] = &eth.ValidatorPQDas{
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

	xmssKey, err := leanpq.XmssSecretKeyFromSeedPruned([32]byte{0x31}, 0, 63)
	require.NoError(t, err)
	defer xmssKey.Close()
	xmssPK, err := xmssKey.PublicKey()
	require.NoError(t, err)

	startSlot, _ := slots.EpochStart(2)
	blockRoots := make([][]byte, cfg.SlotsPerHistoricalRoot)
	stateRoots := make([][]byte, cfg.SlotsPerHistoricalRoot)
	for i := range blockRoots {
		blockRoots[i] = make([]byte, 32)
		stateRoots[i] = make([]byte, 32)
	}
	randao := make([][]byte, cfg.EpochsPerHistoricalVector)
	for i := range randao {
		randao[i] = make([]byte, 32)
	}
	audited := make([]*eth.AuditedSlot, 2*cfg.SlotsPerEpoch)
	for i := range audited {
		audited[i] = &eth.AuditedSlot{CommitteeCount: 1}
	}
	ptcWin := make([]*eth.PTCsPQ, 3*cfg.SlotsPerEpoch)
	for i := range ptcWin {
		ptcWin[i] = &eth.PTCsPQ{ValidatorIndices: make([]primitives.ValidatorIndex, fieldparams.PTCSizePQDas)}
	}
	emptyVotes := bitfield.NewBitlist(numVals)
	// Multi-epoch round: round started at epoch 2, head is in epoch 3 -> att_epoch=3 determines PQ!
	headSlot, _ := slots.EpochStart(3)
	pb := &eth.BeaconStatePQDas{
		GenesisTime:                  1000,
		GenesisValidatorsRoot:        bytes.Repeat([]byte{0x44}, 32),
		Slot:                         headSlot + 1,
		Fork:                         &eth.Fork{PreviousVersion: cfg.GloasForkVersion, CurrentVersion: cfg.PQDasForkVersion, Epoch: 2},
		LatestBlockHeader:            &eth.BeaconBlockHeader{ParentRoot: make([]byte, 32), StateRoot: make([]byte, 32), BodyRoot: make([]byte, 32)},
		BlockRoots:                   blockRoots,
		StateRoots:                   stateRoots,
		Eth1Data:                     &eth.Eth1Data{DepositRoot: make([]byte, 32), BlockHash: make([]byte, 32)},
		Validators:                   vals,
		Balances:                     bals,
		RandaoMixes:                  randao,
		Slashings:                    make([]uint64, cfg.EpochsPerSlashingsVector),
		PreviousEpochParticipation:   make([]byte, numVals),
		CurrentEpochParticipation:    make([]byte, numVals),
		JustificationBits:            bitfield.NewBitvector4(),
		PreviousJustifiedCheckpoint:  &eth.Checkpoint{Epoch: 2, Root: make([]byte, 32)},
		CurrentJustifiedCheckpoint:   &eth.Checkpoint{Epoch: 2, Root: make([]byte, 32)},
		FinalizedCheckpoint:          &eth.Checkpoint{Epoch: 2, Root: make([]byte, 32)},
		InactivityScores:             make([]uint64, numVals),
		LatestBlockHash:              make([]byte, 32),
		ProposerLookahead:            make([]primitives.ValidatorIndex, 2*cfg.SlotsPerEpoch),
		ExecutionPayloadAvailability: make([]byte, cfg.SlotsPerHistoricalRoot/8),
		BuilderPendingPayments:       make([]*eth.BuilderPendingPayment, 2*cfg.SlotsPerEpoch),
		LatestExecutionPayloadBid:    &eth.ExecutionPayloadBid{ParentBlockHash: make([]byte, 32), ParentBlockRoot: make([]byte, 32), BlockHash: make([]byte, 32), PrevRandao: make([]byte, 32), FeeRecipient: make([]byte, 20), ExecutionRequestsRoot: make([]byte, 32)},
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
		pb.BuilderPendingPayments[i] = &eth.BuilderPendingPayment{Withdrawal: &eth.BuilderPendingWithdrawal{FeeRecipient: make([]byte, 20)}}
	}
	st, err := state_native.NewUnsafe(pb)
	require.NoError(t, err)
	committee, err := helpers.BeaconCommitteeFromState(context.Background(), st, headSlot, 0)
	require.NoError(t, err)
	require.Equal(t, true, len(committee) > 0)
	pqIdx := committee[0]
	// Activate pqIdx at epoch 3 (so target.epoch=2 is BLS, att_epoch=3 is PQ!).
	require.NoError(t, st.SetValidatorPQRegistrationPQDas(pqIdx, xmssPK, [40]byte{5}, 3))

	data := &eth.AttestationData{
		Slot:            headSlot,
		CommitteeIndex:  0,
		BeaconBlockRoot: make([]byte, 32),
		Source:          &eth.Checkpoint{Epoch: 2, Root: make([]byte, 32)},
		Target:          &eth.Checkpoint{Epoch: 2, Root: make([]byte, 32)},
	}
	domain, err := signing.Domain(st.Fork(), 3, cfg.DomainBeaconAttester, st.GenesisValidatorsRoot())
	require.NoError(t, err)
	sr, err := signing.ComputeSigningRoot(data, domain)
	require.NoError(t, err)
	var padded [40]byte
	copy(padded[:32], sr[:])
	xmssSig, err := xmssKey.Sign(padded, 5)
	require.NoError(t, err)
	blsSig := blsKeys[pqIdx].Sign(sr[:]).Marshal()

	// Both empty rejected.
	_, err = SelectSingleAttestationPQDas(st, &eth.SingleAttestationSubmissionPQDas{CommitteeIndex: 0, AttesterIndex: pqIdx, Data: data})
	require.ErrorContains(t, "at least one", err)
	// Invalid length rejected.
	_, err = SelectSingleAttestationPQDas(st, &eth.SingleAttestationSubmissionPQDas{CommitteeIndex: 0, AttesterIndex: pqIdx, Data: data, BlsSignature: []byte{1, 2}})
	require.ErrorContains(t, "invalid bls_signature length", err)
	// Missing required xmss_signature for PQ-active validator at att_epoch=3 (despite target.epoch=2!) rejected.
	_, err = SelectSingleAttestationPQDas(st, &eth.SingleAttestationSubmissionPQDas{CommitteeIndex: 0, AttesterIndex: pqIdx, Data: data, BlsSignature: blsSig})
	require.ErrorContains(t, "missing required xmss_signature", err)
	// Dual submission picks XMSS signature and ignores BLS signature.
	selected, err := SelectSingleAttestationPQDas(st, &eth.SingleAttestationSubmissionPQDas{
		CommitteeIndex: 0,
		AttesterIndex:  pqIdx,
		Data:           data,
		BlsSignature:   blsSig,
		XmssSignature:  xmssSig[:],
	})
	require.NoError(t, err)
	require.Equal(t, fieldparams.XMSSSignatureLength, len(selected.Signature))
	require.NoError(t, pq_das.VerifySingleAttestationSignature(st, selected))

	// HTTP POST JSON + GET /eth/v2/beacon/pool/attestations.
	srv := &Server{
		SyncChecker:           &mockSync.Sync{IsSyncing: false},
		OptimisticModeFetcher: &chainmock.ChainService{},
		HeadFetcher:           &chainmock.ChainService{State: st},
		TimeFetcher:           &chainmock.ChainService{Genesis: st.GenesisTime()},
	}
	payload := []*structs.SingleAttestationSubmissionPQDas{{
		CommitteeIndex: "0",
		AttesterIndex:  strconv.Itoa(int(pqIdx)),
		Data:           structs.AttDataFromConsensus(data),
		BlsSignature:   hexutil.Encode(blsSig),
		XmssSignature:  hexutil.Encode(xmssSig[:]),
	}}
	bodyBytes, err := json.Marshal(payload)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/eth/v2/beacon/pool/attestations", bytes.NewReader(bodyBytes))
	req.Header.Set(api.VersionHeader, "pq_das")
	rec := httptest.NewRecorder()
	srv.SubmitAttestationsV2(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	getReq := httptest.NewRequest(http.MethodGet, "/eth/v2/beacon/pool/attestations?slot="+strconv.FormatUint(uint64(headSlot), 10), nil)
	getRec := httptest.NewRecorder()
	srv.ListAttestationsV2(getRec, getReq)
	require.Equal(t, http.StatusOK, getRec.Code)
	require.Equal(t, "pq_das", getRec.Header().Get(api.VersionHeader))

	// SSZ POST with omitted bls_signature (0 bytes) and valid xmss_signature.
	sszSub := &eth.SingleAttestationSubmissionPQDas{
		CommitteeIndex: 0,
		AttesterIndex:  pqIdx,
		Data:           data,
		XmssSignature:  xmssSig[:],
	}
	rawSub, err := sszSub.MarshalSSZ()
	require.NoError(t, err)
	sszList := make([]byte, 4+len(rawSub))
	sszList[0] = 4 // offset of item 0 in SSZ List
	copy(sszList[4:], rawSub)
	sszReq := httptest.NewRequest(http.MethodPost, "/eth/v2/beacon/pool/attestations", bytes.NewReader(sszList))
	sszReq.Header.Set(api.VersionHeader, "pq_das")
	sszReq.Header.Set("Content-Type", api.OctetStreamMediaType)
	sszRec := httptest.NewRecorder()
	srv.SubmitAttestationsV2(sszRec, sszReq)
	require.Equal(t, http.StatusOK, sszRec.Code, sszRec.Body.String())
	_ = startSlot
}
