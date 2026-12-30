package blocks

import (
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/signing"
	field_params "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	consensus_types "github.com/OffchainLabs/prysm/v7/consensus-types"
	"github.com/OffchainLabs/prysm/v7/consensus-types/interfaces"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	enginev1 "github.com/OffchainLabs/prysm/v7/proto/engine/v1"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
	"google.golang.org/protobuf/proto"
)

type signedExecutionPayloadEnvelopePQDas struct {
	s *ethpb.SignedExecutionPayloadEnvelopePQDas
}

type executionPayloadEnvelopePQDas struct {
	p *ethpb.ExecutionPayloadEnvelopePQDas
}

func WrappedROSignedExecutionPayloadEnvelopePQDas(s *ethpb.SignedExecutionPayloadEnvelopePQDas) (interfaces.ROSignedExecutionPayloadEnvelope, error) {
	w := signedExecutionPayloadEnvelopePQDas{s: s}
	if w.IsNil() {
		return nil, consensus_types.ErrNilObjectWrapped
	}
	return w, nil
}

func (s signedExecutionPayloadEnvelopePQDas) Envelope() (interfaces.ROExecutionPayloadEnvelope, error) {
	w := &executionPayloadEnvelopePQDas{p: s.s.Message}
	if w.IsNil() {
		return nil, consensus_types.ErrNilObjectWrapped
	}
	return w, nil
}

func (s signedExecutionPayloadEnvelopePQDas) Signature() [field_params.BLSSignatureLength]byte {
	var sig [field_params.BLSSignatureLength]byte
	if len(s.s.Signature) == field_params.BLSSignatureLength {
		copy(sig[:], s.s.Signature)
	}
	return sig
}

func (s signedExecutionPayloadEnvelopePQDas) XMSSSignature() []byte {
	if len(s.s.Signature) == xmssSignatureLength {
		return s.s.Signature
	}
	return nil
}

func (s signedExecutionPayloadEnvelopePQDas) IsNil() bool {
	if s.s == nil || s.s.Message == nil || s.s.Message.ExecutionRequests == nil {
		return true
	}
	if len(s.s.Signature) != field_params.BLSSignatureLength && len(s.s.Signature) != xmssSignatureLength {
		return true
	}
	w := executionPayloadEnvelopePQDas{p: s.s.Message}
	return w.IsNil()
}

func (s signedExecutionPayloadEnvelopePQDas) SigningRoot(domain []byte) ([32]byte, error) {
	return signing.ComputeSigningRoot(s.s.Message, domain)
}

func (s signedExecutionPayloadEnvelopePQDas) Proto() proto.Message {
	return s.s
}

func (p *executionPayloadEnvelopePQDas) IsNil() bool {
	return p.p == nil || p.p.Payload == nil ||
		len(p.p.BeaconBlockRoot) != field_params.RootLength ||
		len(p.p.ParentBeaconBlockRoot) != field_params.RootLength
}

func (*executionPayloadEnvelopePQDas) IsBlinded() bool {
	return false
}

func (p *executionPayloadEnvelopePQDas) Execution() (interfaces.ExecutionData, error) {
	return WrappedExecutionPayloadGloas(p.p.Payload)
}

func (*executionPayloadEnvelopePQDas) ExecutionRequests() *enginev1.ExecutionRequestsGloas {
	return nil
}

func (*executionPayloadEnvelopePQDas) ExecutionRequestsPQ() *enginev1.ExecutionRequestsPQ {
	return nil
}

func (p *executionPayloadEnvelopePQDas) ExecutionRequestsPQDas() *enginev1.ExecutionRequestsPQDas {
	return ethpb.CopyExecutionRequestsPQDas(p.p.ExecutionRequests)
}

func (*executionPayloadEnvelopePQDas) ExecutionRequestsHeze() *enginev1.ExecutionRequestsHeze {
	return nil
}

func (p *executionPayloadEnvelopePQDas) ExecutionRequestsRoot() ([32]byte, error) {
	return p.p.ExecutionRequests.HashTreeRoot()
}

func (p *executionPayloadEnvelopePQDas) ExecutionRequester() enginev1.ExecutionRequester {
	return p.p.ExecutionRequests
}

func (*executionPayloadEnvelopePQDas) Version() int {
	return version.PQDas
}

func (p *executionPayloadEnvelopePQDas) BuilderIndex() primitives.BuilderIndex {
	return p.p.BuilderIndex
}

func (p *executionPayloadEnvelopePQDas) BeaconBlockRoot() [field_params.RootLength]byte {
	return [field_params.RootLength]byte(p.p.BeaconBlockRoot)
}

func (p *executionPayloadEnvelopePQDas) ParentBeaconBlockRoot() [field_params.RootLength]byte {
	return [field_params.RootLength]byte(p.p.ParentBeaconBlockRoot)
}

func (p *executionPayloadEnvelopePQDas) Slot() primitives.Slot {
	return primitives.Slot(p.p.Payload.SlotNumber)
}

func (p *executionPayloadEnvelopePQDas) BlockHash() [field_params.RootLength]byte {
	return [field_params.RootLength]byte(p.p.Payload.BlockHash)
}

func (*executionPayloadEnvelope) ExecutionRequestsPQDas() *enginev1.ExecutionRequestsPQDas {
	return nil
}

func (*blindedExecutionPayloadEnvelope) ExecutionRequestsPQDas() *enginev1.ExecutionRequestsPQDas {
	return nil
}

func (*executionPayloadEnvelopePQ) ExecutionRequestsPQDas() *enginev1.ExecutionRequestsPQDas {
	return nil
}
