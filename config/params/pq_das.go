package params

import "github.com/OffchainLabs/prysm/v7/consensus-types/primitives"

const (
	// BLSHaircutScale is the basis-point denominator for the v1.1 linear BLS effective_balance modifier.
	BLSHaircutScale uint64 = 10000

	// ValidatorPQRegistrationRequestType is the EIP-7685 / EIP-8483 request type for validator PQ registrations.
	ValidatorPQRegistrationRequestType byte = 0x05
	// BuilderPQRegistrationRequestType is the EIP-7685 / EIP-8483 request type for builder PQ registrations.
	BuilderPQRegistrationRequestType byte = 0x06

	// SampledAbandonmentAgainstThresholdBPS is the minimum against-vote share (70%) for sampled block abandonment.
	SampledAbandonmentAgainstThresholdBPS uint64 = 7000
	// SampledAbandonmentMinObservationBPS is the minimum observed stake share (80%) for sampled block abandonment.
	SampledAbandonmentMinObservationBPS uint64 = 8000
	// SampledAbandonmentScale is the basis-point denominator for sampled block abandonment.
	SampledAbandonmentScale uint64 = 10000

	// SupernodeSamplingMarginBPS is the finite-sample concentration buffer for supernode FCR.
	SupernodeSamplingMarginBPS uint64 = 300
	// SupernodeSamplingMarginScale is the basis-point denominator for supernode sampling margin.
	SupernodeSamplingMarginScale uint64 = 10000

	// VRFSecretDomain is the SHAKE256 domain prefix for deriving VRF leaf secrets.
	VRFSecretDomain = "VRF_SECRET"
	// VRFSecretBatchSize is the number of VRF secrets derived per SHAKE256 batch.
	VRFSecretBatchSize uint64 = 1024
	// XMSSKeyLeaves is the total number of one-time leaves in a depth-32 leanXMSS key.
	XMSSKeyLeaves uint64 = 1 << 32
)

// XMSSDepositPrefix is the 8-byte prefix identifying direct PQ-native deposits.
var XMSSDepositPrefix = [8]byte{}

// ParticipationFlagWeightsPQDas returns [TIMELY_SOURCE_WEIGHT_PQ_DAS, TIMELY_TARGET_WEIGHT, TIMELY_HEAD_WEIGHT_PQ_DAS].
func (b *BeaconChainConfig) ParticipationFlagWeightsPQDas() [3]uint64 {
	return [3]uint64{b.TimelySourceWeightPQDas, b.TimelyTargetWeight, b.TimelyHeadWeightPQDas}
}

// PQDasEnabled reports whether PQ-DAS is scheduled in this config.
func PQDasEnabled() bool {
	return BeaconConfig().PQDasForkEpoch < BeaconConfig().FarFutureEpoch
}

// BLSEffectiveBalanceFactorBPS linearly scales legacy BLS effective balance from
// 100% (10,000 bps) down to BLS_HAIRCUT_FLOOR_BPS (6,000 bps = 60%) over
// BLS_HAIRCUT_DURATION_EPOCHS epochs starting at
// PQ_DAS_FORK_EPOCH + BLS_HAIRCUT_START_DELAY_EPOCHS.
// Safe when PQ_DAS_FORK_EPOCH == FAR_FUTURE_EPOCH.
func (b *BeaconChainConfig) BLSEffectiveBalanceFactorBPS(epoch primitives.Epoch) uint64 {
	if b.PQDasForkEpoch == b.FarFutureEpoch {
		return BLSHaircutScale
	}
	if b.BLSHaircutStartDelayEpochs > b.FarFutureEpoch-b.PQDasForkEpoch {
		return BLSHaircutScale
	}
	startEpoch := b.PQDasForkEpoch + b.BLSHaircutStartDelayEpochs
	if epoch <= startEpoch {
		return BLSHaircutScale
	}
	elapsed := uint64(epoch - startEpoch)
	if b.BLSHaircutDurationEpochs == 0 || elapsed >= b.BLSHaircutDurationEpochs {
		return b.BLSHaircutFloorBPS
	}
	reduction := (BLSHaircutScale - b.BLSHaircutFloorBPS) * elapsed / b.BLSHaircutDurationEpochs
	return BLSHaircutScale - reduction
}
