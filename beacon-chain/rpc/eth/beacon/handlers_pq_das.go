package beacon

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"

	"github.com/OffchainLabs/prysm/v7/api"
	"github.com/OffchainLabs/prysm/v7/api/server"
	"github.com/OffchainLabs/prysm/v7/api/server/structs"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/feed"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/feed/operation"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/helpers"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/pq_das"
	"github.com/OffchainLabs/prysm/v7/beacon-chain/state"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	"github.com/OffchainLabs/prysm/v7/network/httputil"
	eth "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
	"github.com/OffchainLabs/prysm/v7/time/slots"
	"github.com/pkg/errors"
)

type pqDasAttPoolKey struct {
	attEpoch      primitives.Epoch
	attesterIndex primitives.ValidatorIndex
}

type pqDasAttPool struct {
	mu   sync.RWMutex
	atts map[pqDasAttPoolKey]*eth.SingleAttestationPQDas
}

func (p *pqDasAttPool) add(att *eth.SingleAttestationPQDas) bool {
	if p == nil || att == nil || att.Data == nil {
		return false
	}
	k := pqDasAttPoolKey{attEpoch: slots.ToEpoch(att.Data.Slot), attesterIndex: att.AttesterIndex}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.atts == nil {
		p.atts = make(map[pqDasAttPoolKey]*eth.SingleAttestationPQDas)
	}
	if _, exists := p.atts[k]; exists {
		return false
	}
	p.atts[k] = att
	return true
}

func (p *pqDasAttPool) list(rawSlot string, slot uint64, rawCI string, ci uint64) []*eth.SingleAttestationPQDas {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []*eth.SingleAttestationPQDas
	for _, a := range p.atts {
		if rawSlot != "" && a.Data.Slot != primitives.Slot(slot) {
			continue
		}
		if rawCI != "" && a.CommitteeIndex != primitives.CommitteeIndex(ci) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// SelectSingleAttestationPQDas validates presence/length rules on sub and selects
// the single consensus-active signature (BLS or leanXMSS) from st at
// att_epoch = compute_epoch_at_slot(data.slot). The non-selected signature is ignored.
func SelectSingleAttestationPQDas(
	st state.ReadOnlyBeaconState,
	sub *eth.SingleAttestationSubmissionPQDas,
) (*eth.SingleAttestationPQDas, error) {
	if sub == nil || sub.Data == nil || sub.Data.Source == nil || sub.Data.Target == nil {
		return nil, errors.New("nil attestation submission or data")
	}
	// Step 1: enforce presence and exact byte lengths (0 allowed for omitted field, not both empty).
	blsLen := len(sub.BlsSignature)
	xmssLen := len(sub.XmssSignature)
	if blsLen != 0 && blsLen != fieldparams.BLSSignatureLength {
		return nil, fmt.Errorf("invalid bls_signature length %d, want 0 or %d", blsLen, fieldparams.BLSSignatureLength)
	}
	if xmssLen != 0 && xmssLen != fieldparams.XMSSSignatureLength {
		return nil, fmt.Errorf("invalid xmss_signature length %d, want 0 or %d", xmssLen, fieldparams.XMSSSignatureLength)
	}
	if blsLen == 0 && xmssLen == 0 {
		return nil, errors.New("at least one of bls_signature or xmss_signature must be present")
	}

	// Step 2: evaluate scheme at att_epoch = compute_epoch_at_slot(data.slot), never data.target.epoch.
	attEpoch := slots.ToEpoch(sub.Data.Slot)
	if int(sub.AttesterIndex) >= st.NumValidators() {
		return nil, fmt.Errorf("attester_index %d out of range", sub.AttesterIndex)
	}
	val, err := st.ValidatorAtIndexReadOnly(sub.AttesterIndex)
	if err != nil {
		return nil, err
	}

	// Step 3 & 4: select active signature and ignore non-selected signature.
	var selected []byte
	if val.IsPQ(attEpoch) {
		if xmssLen == 0 {
			return nil, errors.New("missing required xmss_signature for PQ-active validator")
		}
		selected = bytes.Clone(sub.XmssSignature)
	} else {
		if blsLen == 0 {
			return nil, errors.New("missing required bls_signature for BLS-active validator")
		}
		selected = bytes.Clone(sub.BlsSignature)
	}

	return &eth.SingleAttestationPQDas{
		CommitteeIndex: sub.CommitteeIndex,
		AttesterIndex:  sub.AttesterIndex,
		Data:           sub.Data,
		Signature:      selected,
	}, nil
}

func (s *Server) listAttestationsPQDas(w http.ResponseWriter, rawSlot string, slot uint64, rawCI string, ci uint64) {
	atts := s.pqDasAttPool.list(rawSlot, slot, rawCI, ci)
	out := make([]*structs.SingleAttestationPQDas, 0, len(atts))
	for _, a := range atts {
		out = append(out, structs.SingleAttestationPQDasFromConsensus(a))
	}
	attsData, err := json.Marshal(out)
	if err != nil {
		httputil.HandleError(w, "Could not marshal attestations: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set(api.VersionHeader, version.String(version.PQDas))
	httputil.WriteJson(w, &structs.ListAttestationsResponse{
		Version: version.String(version.PQDas),
		Data:    attsData,
	})
}

func decodeSSZSingleAttestationSubmissionPQDasList(r io.Reader) ([]*eth.SingleAttestationSubmissionPQDas, []*server.IndexedError, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) == 0 {
		return nil, nil, nil
	}
	if len(raw) < 4 {
		return nil, nil, errors.New("invalid SSZ list offsets")
	}
	firstOff := binary.LittleEndian.Uint32(raw[:4])
	if firstOff == 0 || firstOff%4 != 0 || int(firstOff) > len(raw) {
		return nil, nil, errors.New("invalid SSZ list first offset")
	}
	count := int(firstOff / 4)
	if uint64(count) > params.BeaconConfig().MaxValidatorsPerCommittee*fieldparams.MaxCommitteesPerSlotPQDas {
		return nil, nil, errors.New("SSZ list exceeds max length")
	}
	offsets := make([]uint32, count)
	for i := range count {
		off := binary.LittleEndian.Uint32(raw[i*4 : i*4+4])
		if int(off) > len(raw) || (i > 0 && off < offsets[i-1]) {
			return nil, nil, errors.New("invalid SSZ list element offset")
		}
		offsets[i] = off
	}
	var subs []*eth.SingleAttestationSubmissionPQDas
	var failures []*server.IndexedError
	for i := range count {
		start := int(offsets[i])
		end := len(raw)
		if i+1 < count {
			end = int(offsets[i+1])
		}
		sub := &eth.SingleAttestationSubmissionPQDas{}
		if err := sub.UnmarshalSSZ(raw[start:end]); err != nil {
			failures = append(failures, &server.IndexedError{Index: i, Message: err.Error()})
			continue
		}
		subs = append(subs, sub)
	}
	return subs, failures, nil
}

func (s *Server) submitAttestationsPQDas(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	var (
		subs     []*eth.SingleAttestationSubmissionPQDas
		failures []*server.IndexedError
		err      error
	)
	if httputil.IsRequestSsz(r) {
		subs, failures, err = decodeSSZSingleAttestationSubmissionPQDasList(r.Body)
	} else {
		subs, failures, err = server.DecodeJSONList(r.Body, (*structs.SingleAttestationSubmissionPQDas).ToConsensus)
	}
	if err != nil {
		writeDecodeError(w, err)
		return
	}
	if len(subs) == 0 && len(failures) == 0 {
		httputil.HandleError(w, "no data submitted", http.StatusBadRequest)
		return
	}

	st, err := s.HeadFetcher.HeadStateReadOnly(ctx)
	if err != nil {
		httputil.HandleError(w, "Could not get head state: "+err.Error(), http.StatusInternalServerError)
		return
	}

	for i, sub := range subs {
		canonical, err := SelectSingleAttestationPQDas(st, sub)
		if err != nil {
			failures = append(failures, &server.IndexedError{Index: i, Message: err.Error()})
			continue
		}
		if err := s.validateAndPublishSingleAttestationPQDas(ctx, st, canonical); err != nil {
			failures = append(failures, &server.IndexedError{Index: i, Message: err.Error()})
		}
	}

	if len(failures) > 0 {
		httputil.WriteError(w, &server.IndexedErrorContainer{
			Code:     http.StatusBadRequest,
			Message:  server.ErrIndexedValidationFail,
			Failures: failures,
		})
	}
}

func (s *Server) validateAndPublishSingleAttestationPQDas(
	ctx context.Context,
	st state.ReadOnlyBeaconState,
	att *eth.SingleAttestationPQDas,
) error {
	data := att.Data
	if data.CommitteeIndex > 1 {
		return errors.New("attestation data.index must be 0 or 1")
	}
	attEpoch := slots.ToEpoch(data.Slot)
	curRoundStart, err := st.CurrentRoundStartEpoch()
	if err != nil {
		return err
	}
	expectedTarget := curRoundStart
	if attEpoch < curRoundStart {
		expectedTarget, err = st.PreviousRoundStartEpoch()
		if err != nil {
			return err
		}
	}
	if data.Target.Epoch != expectedTarget {
		return fmt.Errorf("target epoch %d != FFG round start epoch %d", data.Target.Epoch, expectedTarget)
	}
	committeesPerSlot, err := pq_das.GetCommitteeCountPerSlot(st, attEpoch)
	if err != nil {
		return err
	}
	if uint64(att.CommitteeIndex) >= committeesPerSlot {
		return errors.New("committee index out of range")
	}
	committee, err := helpers.BeaconCommitteeFromState(ctx, st, data.Slot, att.CommitteeIndex)
	if err != nil {
		return err
	}
	if !slices.Contains(committee, att.AttesterIndex) {
		return errors.New("attester is not a member of the committee")
	}
	if err := pq_das.VerifySingleAttestationSignature(st, att); err != nil {
		return err
	}
	if !s.pqDasAttPool.add(att) {
		return nil
	}
	if s.Broadcaster != nil {
		subnet := pq_das.ComputeSubnetForAttestation(committeesPerSlot, data.Slot, att.CommitteeIndex)
		digest := params.ForkDigest(attEpoch)
		if err := s.Broadcaster.BroadcastAttestation(ctx, subnet, att); err != nil {
			_ = digest
			return err
		}
	}
	if s.OperationNotifier != nil {
		s.OperationNotifier.OperationFeed().Send(&feed.Event{
			Type: operation.SingleAttReceived,
			Data: &operation.SingleAttReceivedData{Attestation: att},
		})
	}
	return nil
}
