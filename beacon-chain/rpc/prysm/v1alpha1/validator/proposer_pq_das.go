package validator

import (
	"context"

	pqdas "github.com/OffchainLabs/prysm/v7/beacon-chain/core/pq_das"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/interfaces"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	enginev1 "github.com/OffchainLabs/prysm/v7/proto/engine/v1"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/time/slots"
	"github.com/pkg/errors"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func executionRequestsPQDasFromGloas(r *enginev1.ExecutionRequestsGloas) *enginev1.ExecutionRequestsPQDas {
	if r == nil {
		return &enginev1.ExecutionRequestsPQDas{}
	}
	return &enginev1.ExecutionRequestsPQDas{
		Deposits:        r.Deposits,
		Withdrawals:     r.Withdrawals,
		Consolidations:  r.Consolidations,
		BuilderDeposits: r.BuilderDeposits,
		BuilderExits:    r.BuilderExits,
	}
}

func (vs *Server) parentExecutionRequestsPQDas(ctx context.Context, parentRoot [32]byte, parentFull bool) (*enginev1.ExecutionRequestsPQDas, error) {
	if !parentFull {
		return &enginev1.ExecutionRequestsPQDas{}, nil
	}
	parentSlot, err := vs.ForkchoiceFetcher.RecentBlockSlot(parentRoot)
	if err == nil && slots.ToEpoch(parentSlot) < params.BeaconConfig().GloasForkEpoch {
		return &enginev1.ExecutionRequestsPQDas{}, nil
	}
	if reader, ok := vs.BeaconDB.(interface {
		ExecutionPayloadEnvelopePQDas(context.Context, [32]byte) (*ethpb.SignedBlindedExecutionPayloadEnvelopePQDas, error)
	}); ok {
		signedEnvelope, err := reader.ExecutionPayloadEnvelopePQDas(ctx, parentRoot)
		if err == nil && signedEnvelope != nil && signedEnvelope.Message != nil {
			if signedEnvelope.Message.ExecutionRequests == nil {
				return &enginev1.ExecutionRequestsPQDas{}, nil
			}
			return signedEnvelope.Message.ExecutionRequests, nil
		}
	}
	gloasEnv, gloasErr := vs.BeaconDB.ExecutionPayloadEnvelope(ctx, parentRoot)
	if gloasErr != nil {
		return nil, errors.Wrap(gloasErr, "could not get parent execution payload envelope")
	}
	if gloasEnv == nil || gloasEnv.Message == nil {
		return &enginev1.ExecutionRequestsPQDas{}, nil
	}
	return executionRequestsPQDasFromGloas(gloasEnv.Message.ExecutionRequests), nil
}

// buildBlockPQDas builds a PQ-DAS block directly on top of Gloas with dual
// BLS/leanXMSS support.
func (vs *Server) buildBlockPQDas(ctx context.Context, sBlk interfaces.SignedBeaconBlock, head state.BeaconState, parentFull bool) (*ethpb.GenericBeaconBlock, error) {
	parentRoot := sBlk.Block().ParentRoot()
	parentSlot := head.LatestBlockHeader().Slot
	parentRequests, err := vs.parentExecutionRequestsPQDas(ctx, parentRoot, parentFull)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not get parent execution requests: %v", err)
	}
	sBlk.SetParentExecutionRequestsPQDas(parentRequests)

	if parentFull {
		if err := vs.applyParentExecutionPayloadToHead(ctx, head, parentRoot); err != nil {
			return nil, status.Errorf(codes.Internal, "Could not apply parent execution payload: %v", err)
		}
	}

	eth1Data, err := vs.eth1DataMajorityVote(ctx, head)
	if err != nil {
		eth1Data = &ethpb.Eth1Data{DepositRoot: params.BeaconConfig().ZeroHash[:], BlockHash: params.BeaconConfig().ZeroHash[:]}
		log.WithError(err).Error("Could not get eth1data")
	}
	sBlk.SetEth1Data(eth1Data)
	sBlk.SetDeposits([]*ethpb.Deposit{})
	sBlk.SetProposerSlashingsPQDas(nil)
	sBlk.SetVoluntaryExitsPQDas(nil)
	if err := sBlk.SetAttesterSlashings(nil); err != nil {
		return nil, status.Errorf(codes.Internal, "Could not set attester slashings: %v", err)
	}
	var packedAtts []ethpb.Att
	randaoReveal := sBlk.Block().Body().VRFProof()
	if len(randaoReveal) == 0 {
		r := sBlk.Block().Body().RandaoReveal()
		randaoReveal = r[:]
	}
	if auditSeed, seedErr := pqdas.GetProposerAuditSeed(head, sBlk.Block().ProposerIndex(), randaoReveal); seedErr != nil {
		log.WithError(seedErr).Warn("Could not derive PQ-DAS proposer audit seed")
	} else {
		auditedSlots := pqdas.GetBlockAuditedSlotRange(sBlk.Block().Slot(), parentSlot)
		singles := pqdas.SingleAttestationsForSlots(auditedSlots)
		if packed, packErr := pqdas.ComputeBlockAttestations(ctx, head, parentSlot, auditSeed, singles, nil); packErr != nil {
			log.WithError(packErr).Warn("Could not pack PQ-DAS block attestations")
		} else {
			packedAtts = make([]ethpb.Att, 0, len(packed))
			for _, a := range packed {
				packedAtts = append(packedAtts, a)
			}
		}
	}
	if err := sBlk.SetAttestations(packedAtts); err != nil {
		return nil, status.Errorf(codes.Internal, "Could not set attestations: %v", err)
	}
	vs.setBlsToExecData(sBlk, head)

	local, err := vs.getLocalPayload(ctx, sBlk.Block(), head, parentFull)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not get local payload: %v", err)
	}
	bid, err := vs.createSelfBuildExecutionPayloadBid(local, sBlk.Block())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not create execution payload bid: %v", err)
	}
	reqsPQDas := executionRequestsPQDasFromGloas(local.ExecutionRequestsGloas)
	requestsRoot, err := reqsPQDas.HashTreeRoot()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not hash PQ-DAS execution requests: %v", err)
	}
	bid.ExecutionRequestsRoot = requestsRoot[:]
	sBlk.SetSignedExecutionPayloadBidPQDas(&ethpb.SignedExecutionPayloadBidPQDas{
		Message:   bid,
		Signature: []byte{},
	})

	sr, _, err := vs.computePostBlockStateAndRoot(ctx, sBlk)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "Could not compute state root: %v", err)
	}
	sBlk.SetStateRoot(sr)

	if _, err := vs.storeExecutionPayloadEnvelope(sBlk, local); err != nil {
		return nil, status.Errorf(codes.Internal, "Could not build execution payload envelope: %v", err)
	}

	return vs.constructGenericBeaconBlock(sBlk, nil, primitives.ZeroWei())
}
