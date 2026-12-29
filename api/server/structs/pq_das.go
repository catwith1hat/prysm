package structs

import (
	"fmt"
	"strconv"

	fieldparams "github.com/OffchainLabs/prysm/v7/config/fieldparams"
	"github.com/OffchainLabs/prysm/v7/consensus-types/primitives"
	eth "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/pkg/errors"
)

// SingleAttestationPQDas is the canonical Beacon API representation of
// PQDas.SingleAttestation (96-byte BLS or 2,264-byte leanXMSS signature).
type SingleAttestationPQDas struct {
	CommitteeIndex string           `json:"committee_index"`
	AttesterIndex  string           `json:"attester_index"`
	Data           *AttestationData `json:"data"`
	Signature      string           `json:"signature"`
}

// SingleAttestationPQDasFromConsensus converts a proto SingleAttestationPQDas to JSON struct.
func SingleAttestationPQDasFromConsensus(att *eth.SingleAttestationPQDas) *SingleAttestationPQDas {
	if att == nil {
		return nil
	}
	return &SingleAttestationPQDas{
		CommitteeIndex: strconv.FormatUint(uint64(att.CommitteeIndex), 10),
		AttesterIndex:  strconv.FormatUint(uint64(att.AttesterIndex), 10),
		Data:           AttDataFromConsensus(att.Data),
		Signature:      hexutil.Encode(att.Signature),
	}
}

// SingleAttestationSubmissionPQDas represents PQDas.SingleAttestationSubmission
// for POST /eth/v2/beacon/pool/attestations with Eth-Consensus-Version: pq_das.
type SingleAttestationSubmissionPQDas struct {
	CommitteeIndex string           `json:"committee_index"`
	AttesterIndex  string           `json:"attester_index"`
	Data           *AttestationData `json:"data"`
	BlsSignature   string           `json:"bls_signature,omitempty"`
	XmssSignature  string           `json:"xmss_signature,omitempty"`
}

// ToConsensus validates syntax, presence (at least one signature), and exact byte
// lengths (0 or 96 for BLS, 0 or 2264 for leanXMSS) without verifying crypto.
func (s *SingleAttestationSubmissionPQDas) ToConsensus() (*eth.SingleAttestationSubmissionPQDas, error) {
	if s == nil {
		return nil, errors.New("nil single attestation submission")
	}
	ci, err := strconv.ParseUint(s.CommitteeIndex, 10, 64)
	if err != nil {
		return nil, errors.Wrap(err, "invalid committee_index")
	}
	ai, err := strconv.ParseUint(s.AttesterIndex, 10, 64)
	if err != nil {
		return nil, errors.Wrap(err, "invalid attester_index")
	}
	if s.Data == nil {
		return nil, errors.New("missing attestation data")
	}
	data, err := s.Data.ToConsensus()
	if err != nil {
		return nil, errors.Wrap(err, "invalid attestation data")
	}

	var blsSig, xmssSig []byte
	if s.BlsSignature != "" {
		blsSig, err = hexutil.Decode(s.BlsSignature)
		if err != nil {
			return nil, errors.Wrap(err, "invalid bls_signature hex")
		}
		if len(blsSig) != fieldparams.BLSSignatureLength {
			return nil, fmt.Errorf("invalid bls_signature length %d, want %d", len(blsSig), fieldparams.BLSSignatureLength)
		}
	}
	if s.XmssSignature != "" {
		xmssSig, err = hexutil.Decode(s.XmssSignature)
		if err != nil {
			return nil, errors.Wrap(err, "invalid xmss_signature hex")
		}
		if len(xmssSig) != fieldparams.XMSSSignatureLength {
			return nil, fmt.Errorf("invalid xmss_signature length %d, want %d", len(xmssSig), fieldparams.XMSSSignatureLength)
		}
	}
	if len(blsSig) == 0 && len(xmssSig) == 0 {
		return nil, errors.New("at least one of bls_signature or xmss_signature must be present")
	}

	return &eth.SingleAttestationSubmissionPQDas{
		CommitteeIndex: primitives.CommitteeIndex(ci),
		AttesterIndex:  primitives.ValidatorIndex(ai),
		Data:           data,
		BlsSignature:   blsSig,
		XmssSignature:  xmssSig,
	}, nil
}
