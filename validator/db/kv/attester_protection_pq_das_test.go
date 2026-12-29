package kv

import (
	"testing"

	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/testing/require"
)

func makeAttDataPQDas(slot primitives.Slot, blockByte byte, srcEp, tgtEp primitives.Epoch, tgtByte byte) *ethpb.AttestationData {
	br := make([]byte, 32)
	br[0] = blockByte
	sr := make([]byte, 32)
	sr[0] = byte(srcEp)
	tr := make([]byte, 32)
	tr[0] = tgtByte
	return &ethpb.AttestationData{
		Slot:            slot,
		CommitteeIndex:  0,
		BeaconBlockRoot: br,
		Source:          &ethpb.Checkpoint{Epoch: srcEp, Root: sr},
		Target:          &ethpb.Checkpoint{Epoch: tgtEp, Root: tr},
	}
}

func TestCheckPQDasAttestationSlashable(t *testing.T) {
	spe := params.BeaconConfig().SlotsPerEpoch
	prev := makeAttDataPQDas(spe*10+1, 0xaa, 9, 10, 0xbb)

	// Honest re-vote of identical (source, target) in next epoch of same FFG round is allowed.
	honestRevote := makeAttDataPQDas(spe*11+2, 0xcc, 9, 10, 0xbb)
	require.Equal(t, NotSlashable, CheckPQDasAttestationSlashable([]*ethpb.AttestationData{prev}, honestRevote))

	// Same-epoch equivocation (distinct data in same epoch) is rejected.
	sameEpoch := makeAttDataPQDas(spe*10+2, 0xdd, 9, 10, 0xbb)
	require.Equal(t, DoubleVote, CheckPQDasAttestationSlashable([]*ethpb.AttestationData{prev}, sameEpoch))

	// FFG double vote with different target root is rejected.
	diffTarget := makeAttDataPQDas(spe*11+2, 0xcc, 9, 10, 0xee)
	require.Equal(t, DoubleVote, CheckPQDasAttestationSlashable([]*ethpb.AttestationData{prev}, diffTarget))

	// FFG double vote with different source epoch is rejected.
	diffSource := makeAttDataPQDas(spe*11+2, 0xcc, 8, 10, 0xbb)
	require.Equal(t, DoubleVote, CheckPQDasAttestationSlashable([]*ethpb.AttestationData{prev}, diffSource))

	// FFG surround & surrounded votes are rejected.
	surrounding := makeAttDataPQDas(spe*12+1, 0x11, 8, 12, 0x22)
	require.Equal(t, SurroundingVote, CheckPQDasAttestationSlashable([]*ethpb.AttestationData{prev}, surrounding))
	surrounded := makeAttDataPQDas(spe*11+1, 0x11, 10, 11, 0x22)
	prevWide := makeAttDataPQDas(spe*12+1, 0xaa, 9, 12, 0xbb)
	require.Equal(t, SurroundedVote, CheckPQDasAttestationSlashable([]*ethpb.AttestationData{prevWide}, surrounded))
}
