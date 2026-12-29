package kv

import (
	"github.com/OffchainLabs/prysm/v7/encoding/bytesutil"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1/attestation"
	"github.com/OffchainLabs/prysm/v7/time/slots"
)

// CheckPQDasAttestationSlashable evaluates the 3-clause PQ-DAS attester slashing
// rules against previously signed AttestationData records:
//  1. Same-epoch equivocation: same epoch(slot) and data_1 != data_2.
//  2. FFG double vote: same target.epoch with differing target.root or source.
//  3. FFG surround vote: strictly nested source..target spans.
//
// Crucially, honest re-votes of identical (source, target) across different
// epochs of the same multi-epoch FFG round are permitted.
func CheckPQDasAttestationSlashable(existing []*ethpb.AttestationData, candidate *ethpb.AttestationData) SlashingKind {
	if candidate == nil || candidate.Source == nil || candidate.Target == nil {
		return NotSlashable
	}
	candEpoch := slots.ToEpoch(candidate.Slot)
	for _, prev := range existing {
		if prev == nil || prev.Source == nil || prev.Target == nil {
			continue
		}
		if slots.ToEpoch(prev.Slot) == candEpoch && !attestation.AttDataIsEqual(prev, candidate) {
			return DoubleVote
		}
		if prev.Target.Epoch == candidate.Target.Epoch {
			targetDiff := bytesutil.ToBytes32(prev.Target.Root) != bytesutil.ToBytes32(candidate.Target.Root)
			sourceDiff := prev.Source.Epoch != candidate.Source.Epoch || bytesutil.ToBytes32(prev.Source.Root) != bytesutil.ToBytes32(candidate.Source.Root)
			if targetDiff || sourceDiff {
				return DoubleVote
			}
		}
		if prev.Source.Epoch < candidate.Source.Epoch && candidate.Target.Epoch < prev.Target.Epoch {
			return SurroundedVote
		}
		if candidate.Source.Epoch < prev.Source.Epoch && prev.Target.Epoch < candidate.Target.Epoch {
			return SurroundingVote
		}
	}
	return NotSlashable
}
