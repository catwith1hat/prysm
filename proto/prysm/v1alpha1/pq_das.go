package eth

import (
	"slices"

	"github.com/OffchainLabs/go-bitfield"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	enginev1 "github.com/OffchainLabs/prysm/v7/proto/engine/v1"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
)

func (a *AuditedSlot) Copy() *AuditedSlot {
	if a == nil {
		return nil
	}
	return &AuditedSlot{
		Slot:           a.Slot,
		CommitteeIndex: a.CommitteeIndex,
		CommitteeCount: a.CommitteeCount,
		Audited:        a.Audited,
	}
}

func (v *ValidatorPQDas) Copy() *ValidatorPQDas {
	if v == nil {
		return nil
	}
	return &ValidatorPQDas{
		PublicKey:                  bytesutil.SafeCopyBytes(v.PublicKey),
		WithdrawalCredentials:      bytesutil.SafeCopyBytes(v.WithdrawalCredentials),
		EffectiveBalance:           v.EffectiveBalance,
		Slashed:                    v.Slashed,
		ActivationEligibilityEpoch: v.ActivationEligibilityEpoch,
		ActivationEpoch:            v.ActivationEpoch,
		ExitEpoch:                  v.ExitEpoch,
		WithdrawableEpoch:          v.WithdrawableEpoch,
		PqPubkey:                   bytesutil.SafeCopyBytes(v.PqPubkey),
		VrfRoot:                    bytesutil.SafeCopyBytes(v.VrfRoot),
		PqActivationEpoch:          v.PqActivationEpoch,
	}
}

func (b *BuilderPQDas) Copy() *BuilderPQDas {
	if b == nil {
		return nil
	}
	return &BuilderPQDas{
		Pubkey:            bytesutil.SafeCopyBytes(b.Pubkey),
		Version:           bytesutil.SafeCopyBytes(b.Version),
		ExecutionAddress:  bytesutil.SafeCopyBytes(b.ExecutionAddress),
		Balance:           b.Balance,
		DepositEpoch:      b.DepositEpoch,
		WithdrawableEpoch: b.WithdrawableEpoch,
		PqPubkey:          bytesutil.SafeCopyBytes(b.PqPubkey),
		PqActivationEpoch: b.PqActivationEpoch,
	}
}

func (a *AttestationPQDas) Version() int {
	return version.PQDas
}

func (a *AttestationPQDas) IsNil() bool {
	return a == nil || a.Data == nil
}

func (*AttestationPQDas) IsSingle() bool {
	return false
}

func (*AttestationPQDas) IsAggregated() bool {
	return false
}

func (a *AttestationPQDas) Clone() Att {
	return a.Copy()
}

func (a *AttestationPQDas) Copy() *AttestationPQDas {
	if a == nil {
		return nil
	}
	return &AttestationPQDas{
		AggregationBits: bytesutil.SafeCopyBytes(a.AggregationBits),
		Data:            a.Data.Copy(),
		Signatures:      bytesutil.SafeCopy2dBytes(a.Signatures),
		CommitteeBits:   bytesutil.SafeCopyBytes(a.CommitteeBits),
	}
}

func (*AttestationPQDas) GetAttestingIndex() primitives.ValidatorIndex {
	return 0
}

func (a *AttestationPQDas) CommitteeBitsVal() bitfield.Bitfield {
	return a.CommitteeBits
}

func (a *AttestationPQDas) GetSignature() []byte {
	if a == nil {
		return nil
	}
	return slices.Concat(a.Signatures...)
}

func (a *AttestationPQDas) SetSignature(sig []byte) {
	if len(sig) == 0 {
		a.Signatures = nil
		return
	}
	a.Signatures = [][]byte{bytesutil.SafeCopyBytes(sig)}
}

func (a *AttestationPQDas) GetCommitteeIndex() primitives.CommitteeIndex {
	indices := a.CommitteeBits.BitIndices()
	if len(indices) == 0 {
		return 0
	}
	return primitives.CommitteeIndex(uint64(indices[0]))
}

func (a *SingleAttestationPQDas) Version() int {
	return version.PQDas
}

func (a *SingleAttestationPQDas) IsNil() bool {
	return a == nil || a.Data == nil
}

func (*SingleAttestationPQDas) IsSingle() bool {
	return true
}

func (*SingleAttestationPQDas) IsAggregated() bool {
	return false
}

func (a *SingleAttestationPQDas) Clone() Att {
	return a.Copy()
}

func (a *SingleAttestationPQDas) Copy() *SingleAttestationPQDas {
	if a == nil {
		return nil
	}
	return &SingleAttestationPQDas{
		CommitteeIndex: a.CommitteeIndex,
		AttesterIndex:  a.AttesterIndex,
		Data:           a.Data.Copy(),
		Signature:      bytesutil.SafeCopyBytes(a.Signature),
	}
}

func (a *SingleAttestationPQDas) GetAttestingIndex() primitives.ValidatorIndex {
	return a.AttesterIndex
}

func (a *SingleAttestationPQDas) CommitteeBitsVal() bitfield.Bitfield {
	cb := primitives.NewAttestationCommitteeBitsPQDas()
	cb.SetBitAt(uint64(a.CommitteeIndex), true)
	return cb
}

func (*SingleAttestationPQDas) GetAggregationBits() bitfield.Bitlist {
	return nil
}

func (a *SingleAttestationPQDas) SetSignature(sig []byte) {
	a.Signature = sig
}

func (a *IndexedAttestationPQDas) Version() int {
	return version.PQDas
}

func (a *IndexedAttestationPQDas) IsNil() bool {
	return a == nil || a.Data == nil
}

func (a *IndexedAttestationPQDas) GetSignature() []byte {
	if a == nil {
		return nil
	}
	return slices.Concat(a.Signatures...)
}

func (a *IndexedAttestationPQDas) Copy() *IndexedAttestationPQDas {
	if a == nil {
		return nil
	}
	return &IndexedAttestationPQDas{
		AttestingIndices: slices.Clone(a.AttestingIndices),
		Data:             a.Data.Copy(),
		Signatures:       bytesutil.SafeCopy2dBytes(a.Signatures),
	}
}

func (a *AttesterSlashingPQDas) Version() int {
	return version.PQDas
}

func (a *AttesterSlashingPQDas) IsNil() bool {
	return a == nil || a.Attestation_1.IsNil() || a.Attestation_2.IsNil()
}

func (a *AttesterSlashingPQDas) FirstAttestation() IndexedAtt {
	return a.Attestation_1
}

func (a *AttesterSlashingPQDas) SecondAttestation() IndexedAtt {
	return a.Attestation_2
}

func (a *AttesterSlashingPQDas) Copy() *AttesterSlashingPQDas {
	if a == nil {
		return nil
	}
	return &AttesterSlashingPQDas{
		Attestation_1: a.Attestation_1.Copy(),
		Attestation_2: a.Attestation_2.Copy(),
	}
}

func (h *SignedBeaconBlockHeaderPQDas) Copy() *SignedBeaconBlockHeaderPQDas {
	if h == nil {
		return nil
	}
	return &SignedBeaconBlockHeaderPQDas{
		Message:   h.Message.Copy(),
		Signature: bytesutil.SafeCopyBytes(h.Signature),
	}
}

func (s *ProposerSlashingPQDas) Copy() *ProposerSlashingPQDas {
	if s == nil {
		return nil
	}
	return &ProposerSlashingPQDas{
		SignedHeader_1: s.SignedHeader_1.Copy(),
		SignedHeader_2: s.SignedHeader_2.Copy(),
	}
}

func (e *SignedVoluntaryExitPQDas) Copy() *SignedVoluntaryExitPQDas {
	if e == nil {
		return nil
	}
	return &SignedVoluntaryExitPQDas{
		Message:   e.Message.Copy(),
		Signature: bytesutil.SafeCopyBytes(e.Signature),
	}
}

func (sb *SignedExecutionPayloadBidPQDas) Copy() *SignedExecutionPayloadBidPQDas {
	if sb == nil {
		return nil
	}
	return &SignedExecutionPayloadBidPQDas{
		Message:   sb.Message.Copy(),
		Signature: bytesutil.SafeCopyBytes(sb.Signature),
	}
}

func CopyExecutionRequestsPQDas(e *enginev1.ExecutionRequestsPQDas) *enginev1.ExecutionRequestsPQDas {
	if e == nil {
		return nil
	}
	gloas := CopyExecutionRequestsGloas(e.Gloas())
	out := &enginev1.ExecutionRequestsPQDas{
		Deposits:                 gloas.Deposits,
		Withdrawals:              gloas.Withdrawals,
		Consolidations:           gloas.Consolidations,
		BuilderDeposits:          gloas.BuilderDeposits,
		BuilderExits:             gloas.BuilderExits,
		ValidatorPqRegistrations: make([]*enginev1.ValidatorPQRegistrationRequestPQDas, len(e.ValidatorPqRegistrations)),
		BuilderPqRegistrations:   make([]*enginev1.BuilderPQRegistrationRequest, len(e.BuilderPqRegistrations)),
	}
	for i, r := range e.ValidatorPqRegistrations {
		if r == nil {
			continue
		}
		out.ValidatorPqRegistrations[i] = &enginev1.ValidatorPQRegistrationRequestPQDas{
			SourceAddress:   bytesutil.SafeCopyBytes(r.SourceAddress),
			ValidatorPubkey: bytesutil.SafeCopyBytes(r.ValidatorPubkey),
			PqData:          bytesutil.SafeCopyBytes(r.PqData),
		}
	}
	for i, r := range e.BuilderPqRegistrations {
		if r == nil {
			continue
		}
		out.BuilderPqRegistrations[i] = &enginev1.BuilderPQRegistrationRequest{
			SourceAddress: bytesutil.SafeCopyBytes(r.SourceAddress),
			BuilderPubkey: bytesutil.SafeCopyBytes(r.BuilderPubkey),
			PqData:        bytesutil.SafeCopyBytes(r.PqData),
		}
	}
	return out
}

func CopySignedBeaconBlockPQDas(sb *SignedBeaconBlockPQDas) *SignedBeaconBlockPQDas {
	if sb == nil {
		return nil
	}
	return &SignedBeaconBlockPQDas{
		Message:   CopyBeaconBlockPQDas(sb.Message),
		Signature: bytesutil.SafeCopyBytes(sb.Signature),
	}
}

func CopyBeaconBlockPQDas(b *BeaconBlockPQDas) *BeaconBlockPQDas {
	if b == nil {
		return nil
	}
	return &BeaconBlockPQDas{
		Slot:          b.Slot,
		ProposerIndex: b.ProposerIndex,
		ParentRoot:    bytesutil.SafeCopyBytes(b.ParentRoot),
		StateRoot:     bytesutil.SafeCopyBytes(b.StateRoot),
		Body:          CopyBeaconBlockBodyPQDas(b.Body),
	}
}

func CopyBeaconBlockBodyPQDas(body *BeaconBlockBodyPQDas) *BeaconBlockBodyPQDas {
	if body == nil {
		return nil
	}
	return &BeaconBlockBodyPQDas{
		RandaoReveal:              bytesutil.SafeCopyBytes(body.RandaoReveal),
		Eth1Data:                  body.Eth1Data.Copy(),
		Graffiti:                  bytesutil.SafeCopyBytes(body.Graffiti),
		ProposerSlashings:         CopySlice(body.ProposerSlashings),
		AttesterSlashings:         CopySlice(body.AttesterSlashings),
		Attestations:              CopySlice(body.Attestations),
		Deposits:                  CopySlice(body.Deposits),
		VoluntaryExits:            CopySlice(body.VoluntaryExits),
		BlsToExecutionChanges:     CopySlice(body.BlsToExecutionChanges),
		SignedExecutionPayloadBid: body.SignedExecutionPayloadBid.Copy(),
		ParentExecutionRequests:   CopyExecutionRequestsPQDas(body.ParentExecutionRequests),
	}
}
