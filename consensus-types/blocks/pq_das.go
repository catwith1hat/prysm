package blocks

import (
	"bytes"
	"fmt"

	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	enginev1 "github.com/OffchainLabs/prysm/v7/proto/engine/v1"
	eth "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
)

func initSignedBlockFromProtoPQDas(pb *eth.SignedBeaconBlockPQDas) (*SignedBeaconBlock, error) {
	if pb == nil {
		return nil, errNilBlock
	}
	block, err := initBlockFromProtoPQDas(pb.Message)
	if err != nil {
		return nil, fmt.Errorf("initialize PQ-DAS block: %w", err)
	}
	var sig [fieldparams.BLSSignatureLength]byte
	if len(pb.Signature) == len(sig) {
		copy(sig[:], pb.Signature)
	}
	return &SignedBeaconBlock{
		version:       version.PQDas,
		block:         block,
		signature:     sig,
		xmssSignature: bytes.Clone(pb.Signature),
	}, nil
}

func initBlockFromProtoPQDas(pb *eth.BeaconBlockPQDas) (*BeaconBlock, error) {
	if pb == nil {
		return nil, errNilBlock
	}
	body, err := initBlockBodyFromProtoPQDas(pb.Body)
	if err != nil {
		return nil, fmt.Errorf("initialize PQ-DAS block body: %w", err)
	}
	return &BeaconBlock{
		version:       version.PQDas,
		slot:          pb.Slot,
		proposerIndex: pb.ProposerIndex,
		parentRoot:    bytesutil.ToBytes32(pb.ParentRoot),
		stateRoot:     bytesutil.ToBytes32(pb.StateRoot),
		body:          body,
	}, nil
}

func initBlockBodyFromProtoPQDas(pb *eth.BeaconBlockBodyPQDas) (*BeaconBlockBody, error) {
	if pb == nil {
		return nil, errNilBlockBody
	}
	per := pb.ParentExecutionRequests
	if per == nil {
		per = &enginev1.ExecutionRequestsPQDas{}
	}
	var randao [96]byte
	if len(pb.RandaoReveal) == len(randao) {
		copy(randao[:], pb.RandaoReveal)
	}
	return &BeaconBlockBody{
		version:                        version.PQDas,
		randaoReveal:                   randao,
		vrfProof:                       bytes.Clone(pb.RandaoReveal),
		eth1Data:                       pb.Eth1Data,
		graffiti:                       bytesutil.ToBytes32(pb.Graffiti),
		proposerSlashingsPQDas:         pb.ProposerSlashings,
		attesterSlashingsPQDas:         pb.AttesterSlashings,
		attestationsPQDas:              pb.Attestations,
		deposits:                       pb.Deposits,
		voluntaryExitsPQDas:            pb.VoluntaryExits,
		blsToExecutionChanges:          pb.BlsToExecutionChanges,
		signedExecutionPayloadBidPQDas: pb.SignedExecutionPayloadBid,
		parentExecutionRequestsPQDas:   per,
	}, nil
}

func (b *BeaconBlockBody) ProposerSlashingsPQDas() []*eth.ProposerSlashingPQDas {
	return b.proposerSlashingsPQDas
}

func (b *BeaconBlockBody) VoluntaryExitsPQDas() []*eth.SignedVoluntaryExitPQDas {
	return b.voluntaryExitsPQDas
}

func (b *BeaconBlockBody) ParentExecutionRequestsPQDas() *enginev1.ExecutionRequestsPQDas {
	return b.parentExecutionRequestsPQDas
}

func (b *SignedBeaconBlock) SetProposerSlashingsPQDas(p []*eth.ProposerSlashingPQDas) {
	b.block.body.proposerSlashingsPQDas = p
}

func (b *SignedBeaconBlock) SetVoluntaryExitsPQDas(v []*eth.SignedVoluntaryExitPQDas) {
	b.block.body.voluntaryExitsPQDas = v
}

func (b *SignedBeaconBlock) SetParentExecutionRequestsPQDas(r *enginev1.ExecutionRequestsPQDas) {
	b.block.body.parentExecutionRequestsPQDas = r
}

func (b *SignedBeaconBlock) SetSignedExecutionPayloadBidPQDas(bid *eth.SignedExecutionPayloadBidPQDas) {
	b.block.body.signedExecutionPayloadBidPQDas = bid
}
