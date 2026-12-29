package pq_das

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/OffchainLabs/methodical-ssz/ssz"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/helpers"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/signing"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	lruwrpr "github.com/OffchainLabs/prysm/v7/cache/lru"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/interfaces"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/crypto/bls"
	"github.com/OffchainLabs/prysm/v7/crypto/hash"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/time/slots"
	"github.com/pkg/errors"
	"golang.org/x/crypto/sha3"
	leanpq "leanvm.org/go"
)

const (
	XMSSSignatureSize = fieldparams.XMSSSignatureLength // 2264
	BLSSignatureSize  = fieldparams.BLSSignatureLength  // 96
	XMSSPubkeySize    = fieldparams.XMSSPubkeyLength    // 40
	VRFNodeSize       = fieldparams.VRFNodeLength       // 40
	VRFTreeDepth      = fieldparams.VRFProofLength - 1  // 32
	VRFProofSize      = fieldparams.VRFProofSize        // 1320
)

var (
	ErrInvalidSignature = errors.New("invalid consensus signature")
	ErrInvalidVRFProof  = errors.New("invalid VRF proof")
	vrfLeafDomain       = []byte("VRF_LEAF")
	verifiedAttCache    = lruwrpr.New(1 << 17)
)

// Shake256 returns the first 40 bytes of SHAKE256(data).
func Shake256(data []byte) [40]byte {
	return hash.Shake256(data)
}

// XMSSVerify verifies a 2,264-byte leanXMSS signature over a 40-byte message.
func XMSSVerify(pubkey [40]byte, message [40]byte, sig []byte) error {
	if len(sig) != XMSSSignatureSize {
		return fmt.Errorf("%w: XMSS signature length %d, want %d", ErrInvalidSignature, len(sig), XMSSSignatureSize)
	}
	if err := leanpq.XmssVerify(pubkey, message, leanpq.XmssSignature(sig)); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	return nil
}

// ComputeXMSSSigningRoot pads the 32-byte SSZ signing root with 8 zero bytes.
func ComputeXMSSSigningRoot(obj ssz.HashRoot, domain []byte) ([40]byte, error) {
	sr, err := signing.ComputeSigningRoot(obj, domain)
	if err != nil {
		return [40]byte{}, err
	}
	var out [40]byte
	copy(out[:32], sr[:])
	return out, nil
}

// ComputeXMSSSigningRootForRoot pads a precomputed 32-byte signing root with 8 zero bytes.
func ComputeXMSSSigningRootForRoot(root [32]byte, domain []byte) ([40]byte, error) {
	sr, err := signing.ComputeSigningRootForRoot(root, domain)
	if err != nil {
		return [40]byte{}, err
	}
	var out [40]byte
	copy(out[:32], sr[:])
	return out, nil
}

// ComputeVRFLeaf computes the leaf digest at index committing to secret.
func ComputeVRFLeaf(secret [40]byte, index uint64) [40]byte {
	buf := make([]byte, 0, len(vrfLeafDomain)+len(secret)+8)
	buf = append(buf, vrfLeafDomain...)
	buf = append(buf, secret[:]...)
	buf = binary.LittleEndian.AppendUint64(buf, index)
	return hash.Shake256(buf)
}

// ComputeVRFSecret derives the 40-byte slot secret from vrfSeed and leaf index.
func ComputeVRFSecret(vrfSeed [32]byte, index uint64) [40]byte {
	batch := index / params.VRFSecretBatchSize
	offset := 40 * (index % params.VRFSecretBatchSize)
	h := sha3.NewShake256()
	_, _ = h.Write([]byte(params.VRFSecretDomain))
	_, _ = h.Write(vrfSeed[:])
	var batchBytes [8]byte
	binary.LittleEndian.PutUint64(batchBytes[:], batch)
	_, _ = h.Write(batchBytes[:])
	buf := make([]byte, offset+40)
	_, _ = h.Read(buf)
	var out [40]byte
	copy(out[:], buf[offset:])
	return out
}

// IsValidVRFProof verifies that proof reveals the secret committed to by the
// leaf at index slot under state.validators[validatorIndex].vrf_root.
func IsValidVRFProof(st state.ReadOnlyBeaconState, validatorIndex primitives.ValidatorIndex, slot primitives.Slot, proof []byte) error {
	if len(proof) != VRFProofSize {
		return fmt.Errorf("%w: length %d, want %d", ErrInvalidVRFProof, len(proof), VRFProofSize)
	}
	root, err := st.VrfRootAtIndex(validatorIndex)
	if err != nil {
		return err
	}
	var secret [40]byte
	copy(secret[:], proof[:VRFNodeSize])
	node := ComputeVRFLeaf(secret, uint64(slot))
	idx := uint64(slot)
	var buf [2 * VRFNodeSize]byte
	for height := 0; height < VRFTreeDepth; height++ {
		sibling := proof[VRFNodeSize*(height+1) : VRFNodeSize*(height+2)]
		if idx&1 == 1 {
			copy(buf[:VRFNodeSize], sibling)
			copy(buf[VRFNodeSize:], node[:])
		} else {
			copy(buf[:VRFNodeSize], node[:])
			copy(buf[VRFNodeSize:], sibling)
		}
		node = hash.Shake256(buf[:])
		idx >>= 1
	}
	if node != root {
		return ErrInvalidVRFProof
	}
	return nil
}

// IsPQValidator reports whether validatorIndex operates in PQ mode at epoch.
func IsPQValidator(st state.ReadOnlyBeaconState, validatorIndex primitives.ValidatorIndex, epoch primitives.Epoch) (bool, error) {
	return st.IsPQValidator(validatorIndex, epoch)
}

// IsPQBuilder reports whether builderIndex operates in PQ mode at epoch.
func IsPQBuilder(st state.ReadOnlyBeaconState, builderIndex primitives.BuilderIndex, epoch primitives.Epoch) (bool, error) {
	return st.IsPQBuilder(builderIndex, epoch)
}

func verifyBLSSig(pubkey [48]byte, signingRoot [32]byte, sig []byte) error {
	if len(sig) != BLSSignatureSize {
		return fmt.Errorf("%w: BLS signature length %d, want %d", ErrInvalidSignature, len(sig), BLSSignatureSize)
	}
	pk, err := bls.PublicKeyFromBytes(pubkey[:])
	if err != nil {
		return fmt.Errorf("%w: invalid BLS pubkey: %w", ErrInvalidSignature, err)
	}
	s, err := bls.SignatureFromBytes(sig)
	if err != nil {
		return fmt.Errorf("%w: invalid BLS signature: %w", ErrInvalidSignature, err)
	}
	if !s.Verify(pk, signingRoot[:]) {
		return fmt.Errorf("%w: BLS verification failed", ErrInvalidSignature)
	}
	return nil
}

func verifyXMSSCached(pubkey [40]byte, message [40]byte, sig []byte) error {
	if len(sig) != XMSSSignatureSize {
		return fmt.Errorf("%w: XMSS signature length %d, want %d", ErrInvalidSignature, len(sig), XMSSSignatureSize)
	}
	h := sha256.New()
	h.Write(pubkey[:])
	h.Write(message[:])
	h.Write(sig)
	key := [32]byte(h.Sum(nil))
	if verifiedAttCache.Contains(key) {
		return nil
	}
	if err := XMSSVerify(pubkey, message, sig); err != nil {
		return err
	}
	verifiedAttCache.Add(key, struct{}{})
	return nil
}

// VerifyValidatorSignature verifies signature for validatorIndex at epoch
// using leanXMSS if PQ-active or BLS otherwise, strictly enforcing byte length.
func VerifyValidatorSignature(
	st state.ReadOnlyBeaconState,
	validatorIndex primitives.ValidatorIndex,
	epoch primitives.Epoch,
	obj ssz.HashRoot,
	domainType [4]byte,
	sig []byte,
) error {
	root, err := obj.HashTreeRoot()
	if err != nil {
		return err
	}
	return VerifyValidatorSignatureForRoot(st, validatorIndex, epoch, root, domainType, sig)
}

// VerifyValidatorSignatureForRoot verifies signature over an SSZ object root.
func VerifyValidatorSignatureForRoot(
	st state.ReadOnlyBeaconState,
	validatorIndex primitives.ValidatorIndex,
	epoch primitives.Epoch,
	root [32]byte,
	domainType [4]byte,
	sig []byte,
) error {
	if int(validatorIndex) >= st.NumValidators() {
		return fmt.Errorf("%w: validator index %d out of range", ErrInvalidSignature, validatorIndex)
	}
	val, err := st.ValidatorAtIndexReadOnly(validatorIndex)
	if err != nil {
		return err
	}
	domain, err := signing.Domain(st.Fork(), epoch, domainType, st.GenesisValidatorsRoot())
	if err != nil {
		return err
	}
	return VerifyValidatorSignatureWithDomain(val, epoch, root, domain, sig, false)
}

// VerifyValidatorSignatureWithDomain verifies signature using an explicit domain.
func VerifyValidatorSignatureWithDomain(
	val state.ReadOnlyValidator,
	epoch primitives.Epoch,
	root [32]byte,
	domain []byte,
	sig []byte,
	useCache bool,
) error {
	sr, err := signing.ComputeSigningRootForRoot(root, domain)
	if err != nil {
		return err
	}
	if val.IsPQ(epoch) {
		var padded [40]byte
		copy(padded[:32], sr[:])
		if useCache {
			return verifyXMSSCached(val.PQPubkey(), padded, sig)
		}
		return XMSSVerify(val.PQPubkey(), padded, sig)
	}
	return verifyBLSSig(val.PublicKey(), sr, sig)
}

// VerifyBuilderSignature verifies signature for builderIndex at epoch using
// leanXMSS if PQ-active or BLS otherwise, strictly enforcing byte length.
func VerifyBuilderSignature(
	st state.ReadOnlyBeaconState,
	builderIndex primitives.BuilderIndex,
	epoch primitives.Epoch,
	obj ssz.HashRoot,
	domainType [4]byte,
	sig []byte,
) error {
	builder, err := st.Builder(builderIndex)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	pqPubkey, pqAct, err := st.BuilderPQData(builderIndex)
	if err != nil {
		return err
	}
	domain, err := signing.Domain(st.Fork(), epoch, domainType, st.GenesisValidatorsRoot())
	if err != nil {
		return err
	}
	sr, err := signing.ComputeSigningRoot(obj, domain)
	if err != nil {
		return err
	}
	if pqAct <= epoch {
		var padded [40]byte
		copy(padded[:32], sr[:])
		return XMSSVerify(pqPubkey, padded, sig)
	}
	var pk [48]byte
	copy(pk[:], builder.Pubkey)
	return verifyBLSSig(pk, sr, sig)
}

// VerifyVoluntaryExitSignature verifies a voluntary exit signature. PQ-active
// validators sign with leanXMSS under PQ_DAS_FORK_VERSION; legacy BLS
// validators retain EIP-7044 CAPELLA_FORK_VERSION compatibility.
func VerifyVoluntaryExitSignature(st state.ReadOnlyBeaconState, signed *ethpb.SignedVoluntaryExitPQDas) error {
	if signed == nil || signed.Message == nil {
		return fmt.Errorf("%w: nil voluntary exit", ErrInvalidSignature)
	}
	exit := signed.Message
	if int(exit.ValidatorIndex) >= st.NumValidators() {
		return fmt.Errorf("%w: validator index %d out of range", ErrInvalidSignature, exit.ValidatorIndex)
	}
	val, err := st.ValidatorAtIndexReadOnly(exit.ValidatorIndex)
	if err != nil {
		return err
	}
	cfg := params.BeaconConfig()
	currentEpoch := slots.ToEpoch(st.Slot())
	if val.IsPQ(currentEpoch) {
		domain, err := signing.ComputeDomain(cfg.DomainVoluntaryExit, cfg.PQDasForkVersion, st.GenesisValidatorsRoot())
		if err != nil {
			return err
		}
		sr, err := signing.ComputeSigningRoot(exit, domain)
		if err != nil {
			return err
		}
		var padded [40]byte
		copy(padded[:32], sr[:])
		return XMSSVerify(val.PQPubkey(), padded, signed.Signature)
	}
	domain, err := signing.ComputeDomain(cfg.DomainVoluntaryExit, cfg.CapellaForkVersion, st.GenesisValidatorsRoot())
	if err != nil {
		return err
	}
	sr, err := signing.ComputeSigningRoot(exit, domain)
	if err != nil {
		return err
	}
	return verifyBLSSig(val.PublicKey(), sr, signed.Signature)
}

// VerifyBlockSignature verifies a PQ-DAS signed beacon block signature.
func VerifyBlockSignature(st state.ReadOnlyBeaconState, signed interfaces.ReadOnlySignedBeaconBlock) error {
	blk := signed.Block()
	root, err := blk.HashTreeRoot()
	if err != nil {
		return err
	}
	return VerifyValidatorSignatureForRoot(
		st,
		blk.ProposerIndex(),
		slots.ToEpoch(blk.Slot()),
		root,
		params.BeaconConfig().DomainBeaconProposer,
		signed.XMSSSignature(),
	)
}

// VerifyExecutionPayloadBidSignature verifies a PQ-DAS builder bid signature.
func VerifyExecutionPayloadBidSignature(st state.ReadOnlyBeaconState, signedBid *ethpb.SignedExecutionPayloadBidPQDas) error {
	if signedBid == nil || signedBid.Message == nil {
		return fmt.Errorf("%w: nil bid", ErrInvalidSignature)
	}
	return VerifyBuilderSignature(
		st,
		signedBid.Message.BuilderIndex,
		slots.ToEpoch(st.Slot()),
		signedBid.Message,
		params.BeaconConfig().DomainBeaconBuilder,
		signedBid.Signature,
	)
}

// VerifyExecutionPayloadEnvelopeSignature verifies a PQ-DAS payload envelope signature.
func VerifyExecutionPayloadEnvelopeSignature(st state.ReadOnlyBeaconState, signedEnv *ethpb.SignedExecutionPayloadEnvelopePQDas) error {
	if signedEnv == nil || signedEnv.Message == nil {
		return fmt.Errorf("%w: nil envelope", ErrInvalidSignature)
	}
	epoch := slots.ToEpoch(st.Slot())
	builderIndex := signedEnv.Message.BuilderIndex
	if builderIndex == params.BeaconConfig().BuilderIndexSelfBuild {
		proposerIdx := st.LatestBlockHeader().ProposerIndex
		return VerifyValidatorSignature(st, proposerIdx, epoch, signedEnv.Message, params.BeaconConfig().DomainBeaconBuilder, signedEnv.Signature)
	}
	return VerifyBuilderSignature(st, builderIndex, epoch, signedEnv.Message, params.BeaconConfig().DomainBeaconBuilder, signedEnv.Signature)
}

// VerifyBackfilledExecutionPayloadEnvelopeSignature verifies a backfilled envelope at block.slot's epoch.
func VerifyBackfilledExecutionPayloadEnvelopeSignature(st state.ReadOnlyBeaconState, blk interfaces.ReadOnlyBeaconBlock, signedEnv *ethpb.SignedExecutionPayloadEnvelopePQDas) error {
	if signedEnv == nil || signedEnv.Message == nil {
		return fmt.Errorf("%w: nil envelope", ErrInvalidSignature)
	}
	blockEpoch := slots.ToEpoch(blk.Slot())
	fork, err := params.Fork(blockEpoch)
	if err != nil {
		return err
	}
	domain, err := signing.ComputeDomain(params.BeaconConfig().DomainBeaconBuilder, fork.CurrentVersion, st.GenesisValidatorsRoot())
	if err != nil {
		return err
	}
	sr, err := signing.ComputeSigningRoot(signedEnv.Message, domain)
	if err != nil {
		return err
	}
	builderIndex := signedEnv.Message.BuilderIndex
	if builderIndex == params.BeaconConfig().BuilderIndexSelfBuild {
		val, err := st.ValidatorAtIndexReadOnly(blk.ProposerIndex())
		if err != nil {
			return err
		}
		if val.IsPQ(blockEpoch) {
			var padded [40]byte
			copy(padded[:32], sr[:])
			return XMSSVerify(val.PQPubkey(), padded, signedEnv.Signature)
		}
		return verifyBLSSig(val.PublicKey(), sr, signedEnv.Signature)
	}
	builder, err := st.Builder(builderIndex)
	if err != nil {
		return err
	}
	pqPubkey, pqAct, err := st.BuilderPQData(builderIndex)
	if err != nil {
		return err
	}
	if pqAct <= blockEpoch {
		var padded [40]byte
		copy(padded[:32], sr[:])
		return XMSSVerify(pqPubkey, padded, signedEnv.Signature)
	}
	var pk [48]byte
	copy(pk[:], builder.Pubkey)
	return verifyBLSSig(pk, sr, signedEnv.Signature)
}

// VerifyProposerPreferencesSignature verifies a PQ-DAS signed proposer preferences message.
func VerifyProposerPreferencesSignature(st state.ReadOnlyBeaconState, signed *ethpb.SignedProposerPreferencesPQDas) error {
	if signed == nil || signed.Message == nil {
		return fmt.Errorf("%w: nil proposer preferences", ErrInvalidSignature)
	}
	proposalEpoch := slots.ToEpoch(signed.Message.ProposalSlot)
	fork, err := params.Fork(proposalEpoch)
	if err != nil {
		return err
	}
	domain, err := signing.ComputeDomain(params.BeaconConfig().DomainProposerPreferences, fork.CurrentVersion, st.GenesisValidatorsRoot())
	if err != nil {
		return err
	}
	sr, err := signing.ComputeSigningRoot(signed.Message, domain)
	if err != nil {
		return err
	}
	if int(signed.Message.ValidatorIndex) >= st.NumValidators() {
		return fmt.Errorf("%w: validator index %d out of range", ErrInvalidSignature, signed.Message.ValidatorIndex)
	}
	val, err := st.ValidatorAtIndexReadOnly(signed.Message.ValidatorIndex)
	if err != nil {
		return err
	}
	if val.IsPQ(proposalEpoch) {
		var padded [40]byte
		copy(padded[:32], sr[:])
		return XMSSVerify(val.PQPubkey(), padded, signed.Signature)
	}
	return verifyBLSSig(val.PublicKey(), sr, signed.Signature)
}

// IsValidIndexedAttestation verifies sorted unique indices, bounds, 1:1
// unaggregated signatures, and per-validator BLS or leanXMSS verification
// dispatched at compute_epoch_at_slot(data.slot).
func IsValidIndexedAttestation(st state.ReadOnlyBeaconState, att *ethpb.IndexedAttestationPQDas) error {
	if att == nil || att.Data == nil {
		return fmt.Errorf("%w: nil indexed attestation", ErrInvalidSignature)
	}
	indices := att.AttestingIndices
	if len(indices) == 0 {
		return fmt.Errorf("%w: empty attesting indices", ErrInvalidSignature)
	}
	numVals := uint64(st.NumValidators())
	for i, idx := range indices {
		if idx >= numVals {
			return fmt.Errorf("%w: validator index %d out of range (%d)", ErrInvalidSignature, idx, numVals)
		}
		if i > 0 && idx <= indices[i-1] {
			return fmt.Errorf("%w: attesting indices not strictly sorted and unique", ErrInvalidSignature)
		}
	}
	if len(att.Signatures) != len(indices) {
		return fmt.Errorf("%w: %d signatures for %d indices", ErrInvalidSignature, len(att.Signatures), len(indices))
	}
	attEpoch := slots.ToEpoch(att.Data.Slot)
	domain, err := signing.Domain(st.Fork(), attEpoch, params.BeaconConfig().DomainBeaconAttester, st.GenesisValidatorsRoot())
	if err != nil {
		return err
	}
	root, err := att.Data.HashTreeRoot()
	if err != nil {
		return err
	}
	for i, idx := range indices {
		val, err := st.ValidatorAtIndexReadOnly(primitives.ValidatorIndex(idx))
		if err != nil {
			return err
		}
		if err := VerifyValidatorSignatureWithDomain(val, attEpoch, root, domain, att.Signatures[i], true); err != nil {
			return fmt.Errorf("%w: validator %d: %w", ErrInvalidSignature, idx, err)
		}
	}
	return nil
}

// GetIndexedAttestation builds an IndexedAttestationPQDas from an AttestationPQDas.
func GetIndexedAttestation(ctx context.Context, st state.ReadOnlyBeaconState, att *ethpb.AttestationPQDas) (*ethpb.IndexedAttestationPQDas, error) {
	if att == nil || att.Data == nil {
		return nil, errors.New("nil attestation")
	}
	cIndices := att.CommitteeBits.BitIndices()
	if len(cIndices) != 1 {
		return nil, fmt.Errorf("expected exactly 1 committee bit, got %d", len(cIndices))
	}
	committee, err := helpers.BeaconCommitteeFromState(ctx, st, att.Data.Slot, primitives.CommitteeIndex(cIndices[0]))
	if err != nil {
		return nil, err
	}
	if att.AggregationBits.Len() != uint64(len(committee)) {
		return nil, fmt.Errorf("aggregation bits length %d != committee length %d", att.AggregationBits.Len(), len(committee))
	}
	indices := make([]uint64, 0, att.AggregationBits.Count())
	for i, valIdx := range committee {
		if att.AggregationBits.BitAt(uint64(i)) {
			indices = append(indices, uint64(valIdx))
		}
	}
	slices.Sort(indices)
	return &ethpb.IndexedAttestationPQDas{
		AttestingIndices: indices,
		Data:             att.Data,
		Signatures:       att.Signatures,
	}, nil
}

// VerifySingleAttestationSignature verifies a single attestation gossip message.
func VerifySingleAttestationSignature(st state.ReadOnlyBeaconState, att *ethpb.SingleAttestationPQDas) error {
	if att == nil || att.Data == nil {
		return fmt.Errorf("%w: nil single attestation", ErrInvalidSignature)
	}
	return VerifyValidatorSignature(
		st,
		att.AttesterIndex,
		slots.ToEpoch(att.Data.Slot),
		att.Data,
		params.BeaconConfig().DomainBeaconAttester,
		att.Signature,
	)
}
