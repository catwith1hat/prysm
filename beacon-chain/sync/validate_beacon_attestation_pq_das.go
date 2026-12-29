package sync

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"

	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/helpers"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/pq_das"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/transition"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/p2p"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	eth "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
	"github.com/OffchainLabs/prysm/v7/time/slots"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
)

// pqDasAttCacheKey deduplicates by (attestation_epoch, attester_index) so
// multi-epoch FFG rounds propagate fresh votes every epoch.
func pqDasAttCacheKey(att *eth.SingleAttestationPQDas) string {
	var b [20]byte
	copy(b[:4], "pqd!")
	binary.LittleEndian.PutUint64(b[4:12], uint64(slots.ToEpoch(att.Data.Slot)))
	binary.LittleEndian.PutUint64(b[12:20], uint64(att.AttesterIndex))
	return string(b[:])
}

func (s *Service) validateSingleAttestationPQDas(
	ctx context.Context,
	msg *pubsub.Message,
	att *eth.SingleAttestationPQDas,
) (pubsub.ValidationResult, error) {
	if att == nil || att.Data == nil || att.Data.Source == nil || att.Data.Target == nil {
		return pubsub.ValidationReject, errors.New("nil PQ-DAS attestation fields")
	}
	data := att.Data
	cfg := params.BeaconConfig()
	attEpoch := slots.ToEpoch(data.Slot)

	key := pqDasAttCacheKey(att)
	if !s.slasherEnabled && s.hasSeenUnaggregatedAtt(key) {
		return pubsub.ValidationIgnore, nil
	}
	if data.CommitteeIndex > 1 {
		return pubsub.ValidationReject, errors.New("attestation data.index must be 0 or 1")
	}
	blockRoot := bytesutil.ToBytes32(data.BeaconBlockRoot)
	if !s.hasBlockAndState(ctx, blockRoot) {
		return pubsub.ValidationIgnore, nil
	}
	if s.hasBadBlock(blockRoot) || s.hasBadBlock(bytesutil.ToBytes32(data.Target.Root)) {
		return pubsub.ValidationReject, errors.New("attestation references bad block")
	}
	if data.Slot > s.cfg.clock.CurrentSlot() {
		return pubsub.ValidationIgnore, errors.New("attestation slot is in the future")
	}
	currentEpoch := slots.ToEpoch(s.cfg.clock.CurrentSlot())
	if attEpoch != currentEpoch && attEpoch+1 != currentEpoch {
		return pubsub.ValidationIgnore, errors.New("attestation epoch is not current or previous epoch")
	}
	if attEpoch < cfg.PQDasForkEpoch {
		return pubsub.ValidationIgnore, errors.New("attestation predates pq_das fork")
	}

	st, err := s.cfg.chain.HeadStateReadOnly(ctx)
	if err != nil {
		return pubsub.ValidationIgnore, err
	}
	if st.Version() != version.PQDas {
		headState, err := s.cfg.chain.HeadState(ctx)
		if err != nil {
			return pubsub.ValidationIgnore, err
		}
		headRoot, err := s.cfg.chain.HeadRoot(ctx)
		if err != nil {
			return pubsub.ValidationIgnore, err
		}
		startSlot, err := slots.EpochStart(attEpoch)
		if err != nil {
			return pubsub.ValidationIgnore, err
		}
		st, err = transition.ProcessSlotsUsingNextSlotCache(ctx, headState, headRoot, startSlot)
		if err != nil {
			return pubsub.ValidationIgnore, err
		}
	} else if stEpoch := slots.ToEpoch(st.Slot()); attEpoch+1 < stEpoch {
		return pubsub.ValidationIgnore, errors.New("attestation epoch older than head previous epoch")
	} else if stEpoch < attEpoch {
		startSlot, err := slots.EpochStart(attEpoch)
		if err != nil {
			return pubsub.ValidationIgnore, err
		}
		headRoot, err := s.cfg.chain.HeadRoot(ctx)
		if err != nil {
			return pubsub.ValidationIgnore, err
		}
		st, err = transition.ProcessSlotsUsingNextSlotCache(ctx, st.Copy(), headRoot, startSlot)
		if err != nil {
			return pubsub.ValidationIgnore, err
		}
	}

	curRoundStart, err := st.CurrentRoundStartEpoch()
	if err != nil {
		return pubsub.ValidationIgnore, err
	}
	expectedTarget := curRoundStart
	if attEpoch < curRoundStart {
		expectedTarget, err = st.PreviousRoundStartEpoch()
		if err != nil {
			return pubsub.ValidationIgnore, err
		}
	}
	if data.Target.Epoch != expectedTarget {
		return pubsub.ValidationReject, fmt.Errorf("target epoch %d != FFG round start epoch %d", data.Target.Epoch, expectedTarget)
	}

	committeesPerSlot, err := pq_das.GetCommitteeCountPerSlot(st, attEpoch)
	if err != nil {
		return pubsub.ValidationIgnore, err
	}
	if uint64(att.CommitteeIndex) >= committeesPerSlot {
		return pubsub.ValidationReject, errors.New("committee index out of range")
	}
	expectedSubnet := pq_das.ComputeSubnetForAttestation(committeesPerSlot, data.Slot, att.CommitteeIndex)
	format := p2p.GossipTypeMapping[reflect.TypeFor[*eth.Attestation]()]
	digest := s.currentForkDigest()
	expectedTopic := fmt.Sprintf(format, digest, expectedSubnet) + s.cfg.p2p.Encoding().ProtocolSuffix()
	if msg.Topic == nil || *msg.Topic != expectedTopic {
		return pubsub.ValidationReject, errors.New("attestation subnet mismatch")
	}

	committee, err := helpers.BeaconCommitteeFromState(ctx, st, data.Slot, att.CommitteeIndex)
	if err != nil {
		return pubsub.ValidationIgnore, err
	}
	inCommittee := false
	for _, idx := range committee {
		if idx == att.AttesterIndex {
			inCommittee = true
			break
		}
	}
	if !inCommittee {
		return pubsub.ValidationReject, errors.New("attester is not a member of the committee")
	}

	if err := pq_das.VerifySingleAttestationSignature(st, att); err != nil {
		attBadSignatureBatchCount.Inc()
		return pubsub.ValidationReject, err
	}

	if !s.cfg.chain.InForkchoice(blockRoot) {
		return pubsub.ValidationIgnore, errors.New("block not in forkchoice")
	}
	if first := s.setSeenUnaggregatedAtt(key); !first {
		return pubsub.ValidationIgnore, nil
	}
	msg.ValidatorData = att
	return pubsub.ValidationAccept, nil
}
