package state

import (
	"github.com/OffchainLabs/go-bitfield"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
)

type writeOnlyPQDasFields interface {
	SetAuditedSlotAtIndex(idx uint64, entry *ethpb.AuditedSlot) error
	RotateAuditedSlots() error
	SetPreviousRoundTargetVotes(votes bitfield.Bitlist) error
	SetCurrentRoundTargetVotes(votes bitfield.Bitlist) error
	SetPreviousRoundTargetVoteAtIndex(idx uint64, val bool) error
	SetCurrentRoundTargetVoteAtIndex(idx uint64, val bool) error
	SetCurrentFFGRound(round uint64) error
	SetPreviousRoundStartEpoch(epoch primitives.Epoch) error
	SetCurrentRoundStartEpoch(epoch primitives.Epoch) error
	SetPreviousRoundTargetRoot(root [32]byte) error
	SetCurrentRoundTargetRoot(root [32]byte) error
	SetPreviousJustifiedRound(round uint64) error
	SetCurrentJustifiedRound(round uint64) error
	SetFinalizedRound(round uint64) error
	SetValidatorPQRegistrationPQDas(idx primitives.ValidatorIndex, pqPubkey [fieldparams.XMSSPubkeyLength]byte, vrfRoot [fieldparams.VRFNodeLength]byte, activationEpoch primitives.Epoch) error
	AppendValidatorPQDas(val *ethpb.Validator, pqPubkey [fieldparams.XMSSPubkeyLength]byte, vrfRoot [fieldparams.VRFNodeLength]byte, activationEpoch primitives.Epoch) error
	SetBuilderPQDataAtIndex(idx primitives.BuilderIndex, pqPubkey [fieldparams.XMSSPubkeyLength]byte, activationEpoch primitives.Epoch) error
}

type readOnlyPQDasFields interface {
	AuditedSlots() ([]*ethpb.AuditedSlot, error)
	AuditedSlotAtIndex(idx uint64) (*ethpb.AuditedSlot, error)
	PreviousRoundTargetVotes() (bitfield.Bitlist, error)
	CurrentRoundTargetVotes() (bitfield.Bitlist, error)
	CurrentFFGRound() (uint64, error)
	PreviousRoundStartEpoch() (primitives.Epoch, error)
	CurrentRoundStartEpoch() (primitives.Epoch, error)
	PreviousRoundTargetRoot() ([32]byte, error)
	CurrentRoundTargetRoot() ([32]byte, error)
	PreviousJustifiedRound() (uint64, error)
	CurrentJustifiedRound() (uint64, error)
	FinalizedRound() (uint64, error)
	PQPubkeyAtIndex(idx primitives.ValidatorIndex) ([fieldparams.XMSSPubkeyLength]byte, error)
	PQActivationEpochAtIndex(idx primitives.ValidatorIndex) (primitives.Epoch, error)
	IsPQValidator(idx primitives.ValidatorIndex, epoch primitives.Epoch) (bool, error)
	HasValidatorPQPubkey(pqPubkey [fieldparams.XMSSPubkeyLength]byte) (bool, error)
	BuilderPQData(idx primitives.BuilderIndex) ([fieldparams.XMSSPubkeyLength]byte, primitives.Epoch, error)
	IsPQBuilder(idx primitives.BuilderIndex, epoch primitives.Epoch) (bool, error)
	HasBuilderPQPubkey(pqPubkey [fieldparams.XMSSPubkeyLength]byte) (bool, error)
}
