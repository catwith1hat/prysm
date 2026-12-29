package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/OffchainLabs/prysm/v7/beacon-chain/core/signing"
	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/config/params"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	ethpb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/time/slots"
)

// PQDasDualSigner produces optional BLS (96-byte) and leanXMSS (2,264-byte)
// signatures over identical AttestationData for stateless VC submission.
type PQDasDualSigner struct {
	SignBLS  func(ctx context.Context, signingRoot [32]byte) ([]byte, error)
	SignXMSS func(ctx context.Context, signingRoot [40]byte) ([]byte, error)
}

// BuildDualSignatureSubmissionPQDas constructs a SingleAttestationSubmissionPQDas.
// When pqActivationFinalized is true and SignXMSS is available, BLS signing may
// be omitted. When both signers are present (during migration/delay window),
// both signatures cover the identical AttestationData under DOMAIN_BEACON_ATTESTER
// at compute_epoch_at_slot(data.slot).
func BuildDualSignatureSubmissionPQDas(
	ctx context.Context,
	committeeIndex primitives.CommitteeIndex,
	attesterIndex primitives.ValidatorIndex,
	data *ethpb.AttestationData,
	fork *ethpb.Fork,
	genesisValidatorsRoot []byte,
	pqActivationFinalized bool,
	signer PQDasDualSigner,
) (*ethpb.SingleAttestationSubmissionPQDas, error) {
	if data == nil {
		return nil, errors.New("nil attestation data")
	}
	if signer.SignBLS == nil && signer.SignXMSS == nil {
		return nil, errors.New("at least one of BLS or XMSS signer is required")
	}
	attEpoch := slots.ToEpoch(data.Slot)
	domain, err := signing.Domain(fork, attEpoch, params.BeaconConfig().DomainBeaconAttester, genesisValidatorsRoot)
	if err != nil {
		return nil, err
	}
	sr, err := signing.ComputeSigningRoot(data, domain)
	if err != nil {
		return nil, err
	}

	var blsSig, xmssSig []byte
	if signer.SignBLS != nil && (!pqActivationFinalized || signer.SignXMSS == nil) {
		blsSig, err = signer.SignBLS(ctx, sr)
		if err != nil {
			return nil, err
		}
		if len(blsSig) != fieldparams.BLSSignatureLength {
			return nil, fmt.Errorf("invalid BLS signature length %d, want %d", len(blsSig), fieldparams.BLSSignatureLength)
		}
	}
	if signer.SignXMSS != nil {
		var padded [40]byte
		copy(padded[:32], sr[:])
		xmssSig, err = signer.SignXMSS(ctx, padded)
		if err != nil {
			return nil, err
		}
		if len(xmssSig) != fieldparams.XMSSSignatureLength {
			return nil, fmt.Errorf("invalid XMSS signature length %d, want %d", len(xmssSig), fieldparams.XMSSSignatureLength)
		}
	}
	return &ethpb.SingleAttestationSubmissionPQDas{
		CommitteeIndex: committeeIndex,
		AttesterIndex:  attesterIndex,
		Data:           data,
		BlsSignature:   bytes.Clone(blsSig),
		XmssSignature:  bytes.Clone(xmssSig),
	}, nil
}

// BuildSignedVoluntaryExitPQDas signs a voluntary exit using PQ_DAS_FORK_VERSION
// for PQ-active validators or CAPELLA_FORK_VERSION (EIP-7044) for legacy BLS.
func BuildSignedVoluntaryExitPQDas(
	ctx context.Context,
	exit *ethpb.VoluntaryExit,
	genesisValidatorsRoot []byte,
	isPQ bool,
	signer PQDasDualSigner,
) (*ethpb.SignedVoluntaryExitPQDas, error) {
	if exit == nil {
		return nil, errors.New("nil voluntary exit")
	}
	cfg := params.BeaconConfig()
	if isPQ {
		if signer.SignXMSS == nil {
			return nil, errors.New("XMSS signer required for PQ voluntary exit")
		}
		domain, err := signing.ComputeDomain(cfg.DomainVoluntaryExit, cfg.PQDasForkVersion, genesisValidatorsRoot)
		if err != nil {
			return nil, err
		}
		sr, err := signing.ComputeSigningRoot(exit, domain)
		if err != nil {
			return nil, err
		}
		var padded [40]byte
		copy(padded[:32], sr[:])
		sig, err := signer.SignXMSS(ctx, padded)
		if err != nil {
			return nil, err
		}
		return &ethpb.SignedVoluntaryExitPQDas{Message: exit, Signature: bytes.Clone(sig)}, nil
	}
	if signer.SignBLS == nil {
		return nil, errors.New("BLS signer required for legacy voluntary exit")
	}
	domain, err := signing.ComputeDomain(cfg.DomainVoluntaryExit, cfg.CapellaForkVersion, genesisValidatorsRoot)
	if err != nil {
		return nil, err
	}
	sr, err := signing.ComputeSigningRoot(exit, domain)
	if err != nil {
		return nil, err
	}
	sig, err := signer.SignBLS(ctx, sr)
	if err != nil {
		return nil, err
	}
	return &ethpb.SignedVoluntaryExitPQDas{Message: exit, Signature: bytes.Clone(sig)}, nil
}
