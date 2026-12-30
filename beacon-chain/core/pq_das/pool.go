package pq_das

import (
	"slices"
	"sync"

	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
)

const singleAttPoolRetentionSlots primitives.Slot = 64

type singleAttPoolKey struct {
	slot     primitives.Slot
	attester primitives.ValidatorIndex
}

type singleAttPool struct {
	mu      sync.RWMutex
	maxSlot primitives.Slot
	entries map[singleAttPoolKey]*ethpb.SingleAttestationPQDas
}

var defaultSingleAttPool = &singleAttPool{
	entries: make(map[singleAttPoolKey]*ethpb.SingleAttestationPQDas),
}

// SaveSingleAttestation stores a copy of att in the bounded in-memory PQ-DAS pool.
func SaveSingleAttestation(att *ethpb.SingleAttestationPQDas) {
	if att == nil || att.Data == nil {
		return
	}
	defaultSingleAttPool.save(att)
}

// SingleAttestationsForSlots returns copies of pooled PQ-DAS single attestations matching targetSlots.
func SingleAttestationsForSlots(targetSlots []primitives.Slot) []*ethpb.SingleAttestationPQDas {
	if len(targetSlots) == 0 {
		return nil
	}
	return defaultSingleAttPool.forSlots(targetSlots)
}

func (p *singleAttPool) save(att *ethpb.SingleAttestationPQDas) {
	slot := att.Data.Slot
	key := singleAttPoolKey{slot: slot, attester: att.AttesterIndex}
	copied := att.Copy()

	p.mu.Lock()
	defer p.mu.Unlock()
	p.entries[key] = copied
	if slot > p.maxSlot {
		p.maxSlot = slot
		for k := range p.entries {
			if k.slot+singleAttPoolRetentionSlots < p.maxSlot {
				delete(p.entries, k)
			}
		}
	}
}

func (p *singleAttPool) forSlots(targetSlots []primitives.Slot) []*ethpb.SingleAttestationPQDas {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []*ethpb.SingleAttestationPQDas
	for k, att := range p.entries {
		if slices.Contains(targetSlots, k.slot) {
			out = append(out, att.Copy())
		}
	}
	return out
}
