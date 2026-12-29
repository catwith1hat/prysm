package pq_das

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/OffchainLabs/go-bitfield"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/electra"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/helpers"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/signing"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	state_native "github.com/OffchainLabs/prysm/v7/beacon-chain/state/state-native"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/crypto/bls"
	"github.com/OffchainLabs/prysm/v7/crypto/hash"
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	enginev1 "github.com/OffchainLabs/prysm/v7/proto/engine/v1"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
	"github.com/OffchainLabs/prysm/v7/testing/require"
	"github.com/OffchainLabs/prysm/v7/time/slots"
	leanpq "leanvm.org/go"
)

func setupPQDasConfig(t *testing.T, forkEpoch primitives.Epoch) *params.BeaconChainConfig {
	t.Helper()
	params.SetupTestConfigCleanup(t)
	cfg := params.MinimalSpecConfig().Copy()
	cfg.GloasForkEpoch = 0
	cfg.PQForkEpoch = cfg.FarFutureEpoch
	cfg.HezeForkEpoch = cfg.FarFutureEpoch
	cfg.PQDasForkEpoch = forkEpoch
	cfg.InitializeForkSchedule()
	params.OverrideBeaconConfig(cfg)
	return cfg
}

func makeTestGloasState(t *testing.T, numVals int, forkEpoch primitives.Epoch) (state.BeaconState, []bls.SecretKey) {
	t.Helper()
	helpers.ClearCache()
	cfg := params.BeaconConfig()
	vals := make([]*ethpb.Validator, numVals)
	bals := make([]uint64, numVals)
	blsKeys := make([]bls.SecretKey, numVals)
	prevPart := make([]byte, numVals)
	currPart := make([]byte, numVals)
	scores := make([]uint64, numVals)
	for i := range numVals {
		sk, err := bls.RandKey()
		require.NoError(t, err)
		blsKeys[i] = sk
		wc := make([]byte, 32)
		wc[0] = cfg.ETH1AddressWithdrawalPrefixByte
		wc[31] = byte(i + 1)
		vals[i] = &ethpb.Validator{
			PublicKey:                  sk.PublicKey().Marshal(),
			WithdrawalCredentials:      wc,
			EffectiveBalance:           cfg.MaxEffectiveBalance,
			ActivationEligibilityEpoch: 0,
			ActivationEpoch:            0,
			ExitEpoch:                  cfg.FarFutureEpoch,
			WithdrawableEpoch:          cfg.FarFutureEpoch,
		}
		bals[i] = cfg.MaxEffectiveBalance
	}
	blockRoots := make([][]byte, cfg.SlotsPerHistoricalRoot)
	stateRoots := make([][]byte, cfg.SlotsPerHistoricalRoot)
	for i := range blockRoots {
		blockRoots[i] = make([]byte, 32)
		stateRoots[i] = make([]byte, 32)
	}
	randaoMixes := make([][]byte, cfg.EpochsPerHistoricalVector)
	for i := range randaoMixes {
		r := make([]byte, 32)
		r[0] = 0x42
		randaoMixes[i] = r
	}
	lookahead := make([]primitives.ValidatorIndex, 2*cfg.SlotsPerEpoch)
	for i := range lookahead {
		lookahead[i] = primitives.ValidatorIndex(i % numVals)
	}
	ptcWindow := make([]*ethpb.PTCs, 3*cfg.SlotsPerEpoch)
	for i := range ptcWindow {
		ptcWindow[i] = &ethpb.PTCs{ValidatorIndices: make([]primitives.ValidatorIndex, fieldparams.PTCSize)}
	}
	payments := make([]*ethpb.BuilderPendingPayment, 2*cfg.SlotsPerEpoch)
	for i := range payments {
		payments[i] = &ethpb.BuilderPendingPayment{Withdrawal: &ethpb.BuilderPendingWithdrawal{FeeRecipient: make([]byte, 20)}}
	}
	startSlot, err := slots.EpochStart(forkEpoch)
	require.NoError(t, err)
	pb := &ethpb.BeaconStateGloas{
		GenesisTime:                   1000,
		GenesisValidatorsRoot:         bytes.Repeat([]byte{0x11}, 32),
		Slot:                          startSlot,
		Fork:                          &ethpb.Fork{PreviousVersion: cfg.FuluForkVersion, CurrentVersion: cfg.GloasForkVersion, Epoch: 0},
		LatestBlockHeader:             &ethpb.BeaconBlockHeader{ParentRoot: make([]byte, 32), StateRoot: make([]byte, 32), BodyRoot: make([]byte, 32)},
		BlockRoots:                    blockRoots,
		StateRoots:                    stateRoots,
		Eth1Data:                      &ethpb.Eth1Data{DepositRoot: make([]byte, 32), BlockHash: make([]byte, 32)},
		Validators:                    vals,
		Balances:                      bals,
		RandaoMixes:                   randaoMixes,
		Slashings:                     make([]uint64, cfg.EpochsPerSlashingsVector),
		PreviousEpochParticipation:    prevPart,
		CurrentEpochParticipation:     currPart,
		JustificationBits:             bitfield.NewBitvector4(),
		PreviousJustifiedCheckpoint:   &ethpb.Checkpoint{Root: make([]byte, 32)},
		CurrentJustifiedCheckpoint:    &ethpb.Checkpoint{Root: make([]byte, 32)},
		FinalizedCheckpoint:           &ethpb.Checkpoint{Root: make([]byte, 32)},
		InactivityScores:              scores,
		LatestBlockHash:               make([]byte, 32),
		ProposerLookahead:             lookahead,
		ExecutionPayloadAvailability:  make([]byte, cfg.SlotsPerHistoricalRoot/8),
		BuilderPendingPayments:        payments,
		LatestExecutionPayloadBid:     &ethpb.ExecutionPayloadBid{ParentBlockHash: make([]byte, 32), ParentBlockRoot: make([]byte, 32), BlockHash: make([]byte, 32), PrevRandao: make([]byte, 32), FeeRecipient: make([]byte, 20), ExecutionRequestsRoot: make([]byte, 32)},
		PtcWindow:                     ptcWindow,
		DepositRequestsStartIndex:     uint64(cfg.FarFutureEpoch),
		EarliestExitEpoch:             forkEpoch,
		EarliestConsolidationEpoch:    forkEpoch,
	}
	st, err := state_native.NewUnsafe(pb)
	require.NoError(t, err)
	return st, blsKeys
}

func makeTestPQDasState(t *testing.T, numVals int, forkEpoch primitives.Epoch) (state.BeaconState, []bls.SecretKey) {
	t.Helper()
	gloasSt, blsKeys := makeTestGloasState(t, numVals, forkEpoch)
	pqSt, err := UpgradeToPQDas(context.Background(), gloasSt)
	require.NoError(t, err)
	return pqSt, blsKeys
}

func TestUpgradeToPQDasAndSSZRoundTrip(t *testing.T) {
	cfg := setupPQDasConfig(t, 2)
	gloasSt, _ := makeTestGloasState(t, 16, 2)
	origLookahead, err := gloasSt.ProposerLookahead()
	require.NoError(t, err)

	post, err := UpgradeToPQDas(context.Background(), gloasSt)
	require.NoError(t, err)
	require.Equal(t, version.PQDas, post.Version())

	// Zero forced exits, proposer lookahead preserved.
	for _, v := range post.ValidatorsReadOnlySeq() {
		require.Equal(t, cfg.FarFutureEpoch, v.ExitEpoch())
		require.Equal(t, cfg.FarFutureEpoch, v.PQActivationEpoch())
		require.Equal(t, false, v.IsPQ(2))
	}
	postLookahead, err := post.ProposerLookahead()
	require.NoError(t, err)
	require.DeepEqual(t, origLookahead, postLookahead)

	// 11 new state fields initialized.
	curRound, err := post.CurrentFFGRound()
	require.NoError(t, err)
	require.Equal(t, uint64(1), curRound)
	curStart, err := post.CurrentRoundStartEpoch()
	require.NoError(t, err)
	require.Equal(t, primitives.Epoch(2), curStart)
	audited, err := post.AuditedSlots()
	require.NoError(t, err)
	require.Equal(t, int(2*cfg.SlotsPerEpoch), len(audited))

	// SSZ round-trip & HashTreeRoot parity.
	raw, err := post.MarshalSSZ()
	require.NoError(t, err)
	decoded := &ethpb.BeaconStatePQDas{}
	require.NoError(t, decoded.UnmarshalSSZ(raw))
	post2, err := state_native.NewUnsafe(decoded)
	require.NoError(t, err)
	r1, err := post.HashTreeRoot(context.Background())
	require.NoError(t, err)
	r2, err := post2.HashTreeRoot(context.Background())
	require.NoError(t, err)
	require.Equal(t, r1, r2)
}

func TestEIP8483RegistrationsAndPQNativeDeposits(t *testing.T) {
	cfg := setupPQDasConfig(t, 2)
	st, _ := makeTestPQDasState(t, 8, 2)

	val0, err := st.ValidatorAtIndexReadOnly(0)
	require.NoError(t, err)
	pk0 := val0.PublicKey()
	src0 := bytes.Clone(val0.GetWithdrawalCredentials()[12:])
	xmss0 := bytes.Repeat([]byte{0xaa}, 40)
	vrf0 := bytes.Repeat([]byte{0xbb}, 40)
	pqData0 := append(bytes.Clone(xmss0), vrf0...)

	// Wrong source address is ignored.
	badSrc := bytes.Repeat([]byte{0x99}, 20)
	require.NoError(t, ProcessValidatorPQRegistrationRequest(st, &enginev1.ValidatorPQRegistrationRequestPQDas{
		SourceAddress:   badSrc,
		ValidatorPubkey: pk0[:],
		PqData:          pqData0,
	}))
	val0, _ = st.ValidatorAtIndexReadOnly(0)
	require.Equal(t, cfg.FarFutureEpoch, val0.PQActivationEpoch())

	// Valid 0x05 registration sets activation to epoch + PQ_ACTIVATION_DELAY_EPOCHS (2 + 2 = 4).
	require.NoError(t, ProcessValidatorPQRegistrationRequest(st, &enginev1.ValidatorPQRegistrationRequestPQDas{
		SourceAddress:   src0,
		ValidatorPubkey: pk0[:],
		PqData:          pqData0,
	}))
	val0, _ = st.ValidatorAtIndexReadOnly(0)
	require.Equal(t, primitives.Epoch(4), val0.PQActivationEpoch())
	require.Equal(t, false, val0.IsPQ(3))
	require.Equal(t, true, val0.IsPQ(4))

	// Duplicate xmss pubkey for validator 1 is ignored.
	val1, _ := st.ValidatorAtIndexReadOnly(1)
	pk1 := val1.PublicKey()
	src1 := bytes.Clone(val1.GetWithdrawalCredentials()[12:])
	require.NoError(t, ProcessValidatorPQRegistrationRequest(st, &enginev1.ValidatorPQRegistrationRequestPQDas{
		SourceAddress:   src1,
		ValidatorPubkey: pk1[:],
		PqData:          pqData0,
	}))
	val1, _ = st.ValidatorAtIndexReadOnly(1)
	require.Equal(t, cfg.FarFutureEpoch, val1.PQActivationEpoch())

	// 0x00 BLS deposit is rejected (EIP-8365).
	numBefore := st.NumValidators()
	blsWC := make([]byte, 32)
	blsWC[0] = cfg.BLSWithdrawalPrefixByte
	sk, err := bls.RandKey()
	require.NoError(t, err)
	require.NoError(t, ApplyPendingDepositPQDas(st, &ethpb.PendingDeposit{
		PublicKey:             sk.PublicKey().Marshal(),
		WithdrawalCredentials: blsWC,
		Amount:                cfg.MinActivationBalance,
		Signature:             make([]byte, 96),
	}))
	require.Equal(t, numBefore, st.NumValidators())

	// Direct PQ-native deposit succeeds immediately at GENESIS_EPOCH PQ activation.
	pqNativePK := make([]byte, 48)
	copy(pqNativePK[:8], params.XMSSDepositPrefix[:])
	copy(pqNativePK[8:], bytes.Repeat([]byte{0x77}, 40))
	execWC := make([]byte, 32)
	execWC[0] = cfg.ETH1AddressWithdrawalPrefixByte
	sigWithVRF := make([]byte, 96)
	copy(sigWithVRF[:40], bytes.Repeat([]byte{0x88}, 40))
	require.NoError(t, ApplyPendingDepositPQDas(st, &ethpb.PendingDeposit{
		PublicKey:             pqNativePK,
		WithdrawalCredentials: execWC,
		Amount:                cfg.MinActivationBalance,
		Signature:             sigWithVRF,
	}))
	require.Equal(t, numBefore+1, st.NumValidators())
	newVal, _ := st.ValidatorAtIndexReadOnly(primitives.ValidatorIndex(numBefore))
	require.Equal(t, cfg.GenesisEpoch, newVal.PQActivationEpoch())

	// Direct PQ-native builder deposit + 0x06 registration + reused slot clears stale PQ data.
	bPK := make([]byte, 48)
	copy(bPK[:8], params.XMSSDepositPrefix[:])
	copy(bPK[8:], bytes.Repeat([]byte{0x55}, 40))
	bWC := make([]byte, 32)
	bWC[0] = cfg.BuilderWithdrawalPrefixByte
	bWC[31] = 0xab
	require.NoError(t, ProcessBuilderDepositRequestPQDas(context.Background(), st, &enginev1.BuilderDepositRequest{
		Pubkey:                bPK,
		WithdrawalCredentials: bWC,
		Amount:                10_000_000_000,
		Signature:             make([]byte, 96),
	}))
	bIdx, ok := st.BuilderIndexByPubkey(bytesutil.ToBytes48(bPK))
	require.Equal(t, true, ok)
	bXMSS, bAct, err := st.BuilderPQData(bIdx)
	require.NoError(t, err)
	require.Equal(t, cfg.GenesisEpoch, bAct)
	require.Equal(t, byte(0x55), bXMSS[0])

	// Reusing builder slot clears stale PQ data.
	require.NoError(t, st.SetBuilderPQDataAtIndex(bIdx, [40]byte{}, cfg.FarFutureEpoch))
	bXMSS2, bAct2, err := st.BuilderPQData(bIdx)
	require.NoError(t, err)
	require.Equal(t, [40]byte{}, bXMSS2)
	require.Equal(t, cfg.FarFutureEpoch, bAct2)

	// Valid 0x06 builder PQ registration.
	b2, err := bls.RandKey()
	require.NoError(t, err)
	b2WC := make([]byte, 32)
	b2WC[0] = cfg.BuilderWithdrawalPrefixByte
	copy(b2WC[12:], bytes.Repeat([]byte{0xcd}, 20))
	require.NoError(t, st.AddBuilderFromDeposit(bytesutil.ToBytes48(b2.PublicKey().Marshal()), bytesutil.ToBytes32(b2WC), 5_000_000_000))
	b2Idx, ok := st.BuilderIndexByPubkey(bytesutil.ToBytes48(b2.PublicKey().Marshal()))
	require.Equal(t, true, ok)
	require.NoError(t, ProcessBuilderPQRegistrationRequest(st, &enginev1.BuilderPQRegistrationRequest{
		SourceAddress: bytes.Repeat([]byte{0xcd}, 20),
		BuilderPubkey: b2.PublicKey().Marshal(),
		PqData:        bytes.Repeat([]byte{0xef}, 40),
	}))
	_, b2Act, err := st.BuilderPQData(b2Idx)
	require.NoError(t, err)
	require.Equal(t, primitives.Epoch(4), b2Act)
}

func TestDualCryptoVRFAndVoluntaryExitSeparation(t *testing.T) {
	cfg := setupPQDasConfig(t, 2)
	st, blsKeys := makeTestPQDasState(t, 8, 2)

	xmssKey, err := leanpq.XmssSecretKeyFromSeedPruned([32]byte{0x07}, 0, 63)
	require.NoError(t, err)
	defer xmssKey.Close()
	xmssPK, err := xmssKey.PublicKey()
	require.NoError(t, err)

	// Build a minimal depth-32 VRF proof for slot st.Slot().
	targetSlot := uint64(st.Slot())
	secret := ComputeVRFSecret([32]byte{0x99}, targetSlot)
	node := ComputeVRFLeaf(secret, targetSlot)
	proof := make([]byte, VRFProofSize)
	copy(proof[:40], secret[:])
	idx := targetSlot
	var buf [80]byte
	for h := 0; h < VRFTreeDepth; h++ {
		var sib [40]byte
		sib[0] = byte(h + 1)
		copy(proof[40*(h+1):40*(h+2)], sib[:])
		if idx&1 == 1 {
			copy(buf[:40], sib[:])
			copy(buf[40:], node[:])
		} else {
			copy(buf[:40], node[:])
			copy(buf[40:], sib[:])
		}
		node = hash.Shake256(buf[:])
		idx >>= 1
	}

	// Activate validator 0 as PQ at epoch 2.
	require.NoError(t, st.SetValidatorPQRegistrationPQDas(0, xmssPK, node, 2))
	require.NoError(t, IsValidVRFProof(st, 0, st.Slot(), proof))

	// Forged VRF proof fails.
	badProof := bytes.Clone(proof)
	badProof[0] ^= 0xff
	require.ErrorIs(t, IsValidVRFProof(st, 0, st.Slot(), badProof), ErrInvalidVRFProof)

	// PQ voluntary exit must be signed under PQ_DAS_FORK_VERSION with leanXMSS.
	exit := &ethpb.VoluntaryExit{Epoch: 2, ValidatorIndex: 0}
	pqDomain, err := signing.ComputeDomain(cfg.DomainVoluntaryExit, cfg.PQDasForkVersion, st.GenesisValidatorsRoot())
	require.NoError(t, err)
	sr, err := signing.ComputeSigningRoot(exit, pqDomain)
	require.NoError(t, err)
	var padded [40]byte
	copy(padded[:32], sr[:])
	xmssSig, err := xmssKey.Sign(padded, 10)
	require.NoError(t, err)
	require.NoError(t, VerifyVoluntaryExitSignature(st, &ethpb.SignedVoluntaryExitPQDas{Message: exit, Signature: xmssSig[:]}))

	// BLS downgrade for PQ-active validator is rejected.
	blsSig := blsKeys[0].Sign(sr[:]).Marshal()
	require.ErrorIs(t, VerifyVoluntaryExitSignature(st, &ethpb.SignedVoluntaryExitPQDas{Message: exit, Signature: blsSig}), ErrInvalidSignature)

	// Legacy BLS validator 1 retains CAPELLA_FORK_VERSION compatibility.
	exit1 := &ethpb.VoluntaryExit{Epoch: 2, ValidatorIndex: 1}
	capDomain, err := signing.ComputeDomain(cfg.DomainVoluntaryExit, cfg.CapellaForkVersion, st.GenesisValidatorsRoot())
	require.NoError(t, err)
	sr1, err := signing.ComputeSigningRoot(exit1, capDomain)
	require.NoError(t, err)
	blsSig1 := blsKeys[1].Sign(sr1[:]).Marshal()
	require.NoError(t, VerifyVoluntaryExitSignature(st, &ethpb.SignedVoluntaryExitPQDas{Message: exit1, Signature: blsSig1}))
}

func TestSecretAuditNoRolloverAndThreeClauseSlashing(t *testing.T) {
	setupPQDasConfig(t, 2)
	st, _ := makeTestPQDasState(t, 16, 2)
	// Advance to slot 18 (forkSlot=16, parentSlot=16 -> audited slot strictly [17], no rollover).
	require.NoError(t, st.SetSlot(18))
	r := GetBlockAuditedSlotRange(18, 16)
	require.DeepEqual(t, []primitives.Slot{17}, r)

	// Record audited slot 17.
	var seed [32]byte
	seed[0] = 0x5a
	require.NoError(t, RecordAuditedSlots(context.Background(), st, 16, seed))
	bufIdx := uint64(17%params.BeaconConfig().SlotsPerEpoch) + uint64(params.BeaconConfig().SlotsPerEpoch)
	entry, err := st.AuditedSlotAtIndex(bufIdx)
	require.NoError(t, err)
	require.Equal(t, true, entry.Audited)
	require.Equal(t, primitives.Slot(17), entry.Slot)

	// 3-clause slashing checks.
	mkData := func(slot primitives.Slot, b byte, srcEp, tgtEp primitives.Epoch, tByte byte) *ethpb.AttestationData {
		br := make([]byte, 32)
		br[0] = b
		sr := make([]byte, 32)
		sr[0] = byte(srcEp)
		tr := make([]byte, 32)
		tr[0] = tByte
		return &ethpb.AttestationData{
			Slot:            slot,
			BeaconBlockRoot: br,
			Source:          &ethpb.Checkpoint{Epoch: srcEp, Root: sr},
			Target:          &ethpb.Checkpoint{Epoch: tgtEp, Root: tr},
		}
	}
	spe := params.BeaconConfig().SlotsPerEpoch
	d1 := mkData(spe*10+1, 0xaa, 9, 10, 0xbb)
	// Honest multi-epoch re-vote of identical (source, target) across round epochs is NOT slashable.
	require.Equal(t, false, IsSlashableAttestationDataPQDas(d1, mkData(spe*11+2, 0xcc, 9, 10, 0xbb)))
	// Same-epoch equivocation IS slashable.
	require.Equal(t, true, IsSlashableAttestationDataPQDas(d1, mkData(spe*10+2, 0xdd, 9, 10, 0xbb)))
	// FFG double vote IS slashable.
	require.Equal(t, true, IsSlashableAttestationDataPQDas(d1, mkData(spe*11+2, 0xcc, 9, 10, 0xee)))
	// FFG surround vote IS slashable.
	require.Equal(t, true, IsSlashableAttestationDataPQDas(mkData(spe*12+1, 0x11, 8, 12, 0x22), d1))
}

func TestV11BLSHaircutAndInstantResetAndNoEjection(t *testing.T) {
	cfg := setupPQDasConfig(t, 2)

	// Overflow-safe FAR_FUTURE_EPOCH check.
	cfg.PQDasForkEpoch = cfg.FarFutureEpoch
	require.Equal(t, uint64(params.BLSHaircutScale), cfg.BLSEffectiveBalanceFactorBPS(100))

	// Linear ramp endpoints on minimal preset (duration = 16, floor = 6000 bps).
	cfg.PQDasForkEpoch = 2
	require.Equal(t, uint64(10000), cfg.BLSEffectiveBalanceFactorBPS(2))
	require.Equal(t, uint64(8000), cfg.BLSEffectiveBalanceFactorBPS(10))
	require.Equal(t, uint64(6000), cfg.BLSEffectiveBalanceFactorBPS(18))
	require.Equal(t, uint64(6000), cfg.BLSEffectiveBalanceFactorBPS(100))

	// Verify pre-scaled hysteresis down to 19 ETH (60% of 32 ETH = 19.2 ETH -> floor 19 ETH)
	// and anti-flapping, plus instant reset on pq_activation_epoch (including 1-ETH trap: 31 -> 32 at 32.05 ETH).
	st, _ := makeTestPQDasState(t, 8, 2)
	// Set validator 0 = BLS with 32 ETH, validator 1 = BLS activating PQ at epoch 19 with 32.05 ETH (eb=31 ETH).
	require.NoError(t, st.UpdateBalancesAtIndex(0, 32_000_000_000))
	require.NoError(t, st.UpdateBalancesAtIndex(1, 32_050_000_000))
	v1, err := st.ValidatorAtIndex(1)
	require.NoError(t, err)
	v1.EffectiveBalance = 31_000_000_000
	require.NoError(t, st.UpdateValidatorAtIndex(1, v1))
	require.NoError(t, st.SetValidatorPQRegistrationPQDas(1, [40]byte{1}, [40]byte{2}, 19))

	// At epoch 18 (nextEpoch = 19, factor = 6000 bps):
	// validator 0 (BLS): scaled = 19.2 ETH -> effective_balance = 19 ETH.
	// validator 1 (activates PQ at nextEpoch = 19): unscaled = 32.05 ETH -> instant reset to 32 ETH!
	slot18End, _ := slots.EpochStart(19)
	require.NoError(t, st.SetSlot(slot18End-1))
	require.NoError(t, ProcessEffectiveBalanceUpdates(st))
	val0, _ := st.ValidatorAtIndexReadOnly(0)
	val1, _ := st.ValidatorAtIndexReadOnly(1)
	require.Equal(t, uint64(19_000_000_000), val0.EffectiveBalance())
	require.Equal(t, uint64(32_000_000_000), val1.EffectiveBalance())

	// Healthy 32-ETH BLS validator with eb = 19 ETH stays active (process_registry_updates unmodified).
	require.NoError(t, electra.ProcessRegistryUpdates(context.Background(), st))
	val0, _ = st.ValidatorAtIndexReadOnly(0)
	require.Equal(t, cfg.FarFutureEpoch, val0.ExitEpoch())
}

func TestComputeBlockAttestationsRanking(t *testing.T) {
	setupPQDasConfig(t, 2)
	st, blsKeys := makeTestPQDasState(t, 8, 2)
	// Activate validator 0 as PQ with 32 ETH; validator 1 as BLS with 19 ETH.
	xmssKey, err := leanpq.XmssSecretKeyFromSeedPruned([32]byte{0x12}, 0, 63)
	require.NoError(t, err)
	defer xmssKey.Close()
	xmssPK, err := xmssKey.PublicKey()
	require.NoError(t, err)
	require.NoError(t, st.SetValidatorPQRegistrationPQDas(0, xmssPK, [40]byte{3}, 2))
	v1, _ := st.ValidatorAtIndex(1)
	v1.EffectiveBalance = 19_000_000_000
	require.NoError(t, st.UpdateValidatorAtIndex(1, v1))

	// Advance to slot 18 auditing slot 17.
	require.NoError(t, st.SetSlot(18))
	var seed [32]byte
	sCount, err := GetCommitteeCountPerSlot(st, 2)
	require.NoError(t, err)
	ci := ComputeAuditedCommitteeIndex(seed, 17, sCount)
	committee, err := helpers.BeaconCommitteeFromState(context.Background(), st, 17, ci)
	require.NoError(t, err)
	require.Equal(t, true, len(committee) > 0)

	// Sign for the first committee member (BLS or PQ).
	idx := committee[0]
	blockRoot, err := helpers.BlockRootAtSlot(st, 17)
	require.NoError(t, err)
	data := &ethpb.AttestationData{
		Slot:            17,
		CommitteeIndex:  0,
		BeaconBlockRoot: blockRoot,
		Source:          st.CurrentJustifiedCheckpoint(),
		Target:          &ethpb.Checkpoint{Epoch: 2, Root: make([]byte, 32)},
	}
	domain, err := signing.Domain(st.Fork(), 2, params.BeaconConfig().DomainBeaconAttester, st.GenesisValidatorsRoot())
	require.NoError(t, err)
	sr, err := signing.ComputeSigningRoot(data, domain)
	require.NoError(t, err)
	var sig []byte
	if idx == 0 {
		var p [40]byte
		copy(p[:32], sr[:])
		s, err := xmssKey.Sign(p, 1)
		require.NoError(t, err)
		sig = s[:]
	} else {
		sig = blsKeys[idx].Sign(sr[:]).Marshal()
	}
	packed, err := ComputeBlockAttestations(context.Background(), st, 16, seed, []*ethpb.SingleAttestationPQDas{{
		CommitteeIndex: ci,
		AttesterIndex:  idx,
		Data:           data,
		Signature:      sig,
	}}, nil)
	require.NoError(t, err)
	require.Equal(t, 1, len(packed))
	require.Equal(t, uint64(1), packed[0].AggregationBits.Count())
	_ = binary.LittleEndian
}

func TestBuilderPendingPaymentsPreAndPostFork(t *testing.T) {
	setupPQDasConfig(t, 2)
	st, _ := makeTestPQDasState(t, 8, 2)
	// Pre-fork epoch (prevEpoch = 1 < 2): Gloas per-slot quorum branch runs cleanly.
	slot2Start, _ := slots.EpochStart(2)
	require.NoError(t, st.SetSlot(slot2Start))
	require.NoError(t, ProcessBuilderPendingPayments(context.Background(), st))

	// Post-fork epoch (prevEpoch = 2 >= 2): audited committee quorum branch runs cleanly.
	slot3Start, _ := slots.EpochStart(3)
	require.NoError(t, st.SetSlot(slot3Start))
	require.NoError(t, ProcessBuilderPendingPayments(context.Background(), st))
}

func TestInactivityLeakUsesFFGRounds(t *testing.T) {
	setupPQDasConfig(t, 2)
	st, _ := makeTestPQDasState(t, 8, 2)
	// MIN_ROUNDS_TO_INACTIVITY_PENALTY == 4 -> round 5 finalized 0 => (5-1-0)=4 NOT > 4; round 6 => (6-1-0)=5 > 4.
	require.NoError(t, st.SetCurrentFFGRound(5))
	inLeak, err := IsInInactivityLeak(st)
	require.NoError(t, err)
	require.Equal(t, false, inLeak)
	require.NoError(t, st.SetCurrentFFGRound(6))
	inLeak, err = IsInInactivityLeak(st)
	require.NoError(t, err)
	require.Equal(t, true, inLeak)
}
