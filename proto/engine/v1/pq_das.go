package enginev1

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/pkg/errors"
)

const (
	validatorPQDasRegistrationRequestSize = 148 // 20 + 48 + 80
)

func (e *ExecutionRequestsPQDas) FlattenRequests() ([]hexutil.Bytes, error) {
	return EncodeExecutionRequestsPQDas(e)
}

func (e *ExecutionRequestsPQDas) Gloas() *ExecutionRequestsGloas {
	if e == nil {
		return &ExecutionRequestsGloas{}
	}
	return &ExecutionRequestsGloas{
		Deposits:        e.Deposits,
		Withdrawals:     e.Withdrawals,
		Consolidations:  e.Consolidations,
		BuilderDeposits: e.BuilderDeposits,
		BuilderExits:    e.BuilderExits,
	}
}

func (e *ExecutionRequestsPQDas) IsEmpty() bool {
	if e == nil {
		return true
	}
	return len(e.Deposits) == 0 &&
		len(e.Withdrawals) == 0 &&
		len(e.Consolidations) == 0 &&
		len(e.BuilderDeposits) == 0 &&
		len(e.BuilderExits) == 0 &&
		len(e.ValidatorPqRegistrations) == 0 &&
		len(e.BuilderPqRegistrations) == 0
}

// Spec: get_execution_requests_list (pq_das)
func EncodeExecutionRequestsPQDas(requests *ExecutionRequestsPQDas) ([]hexutil.Bytes, error) {
	if requests == nil {
		return nil, errors.New("invalid execution requests")
	}
	out, err := EncodeExecutionRequestsGloas(requests.Gloas())
	if err != nil {
		return nil, err
	}
	out, err = appendRequests(out, ValidatorPQRegistrationRequestType, requests.ValidatorPqRegistrations)
	if err != nil {
		return nil, err
	}
	return appendRequests(out, BuilderPQRegistrationRequestType, requests.BuilderPqRegistrations)
}

// Spec: get_execution_requests (pq_das)
func DecodeExecutionRequestsPQDas(raw [][]byte, limits ExecutionRequestLimits) (*ExecutionRequestsPQDas, error) {
	split := len(raw)
	for i, r := range raw {
		if len(r) > 0 && r[0] >= ValidatorPQRegistrationRequestType {
			split = i
			break
		}
	}
	g, err := decodeExecutionRequestListGloas(raw[:split], limits)
	if err != nil {
		return nil, err
	}
	requests := &ExecutionRequestsPQDas{
		Deposits:        g.Deposits,
		Withdrawals:     g.Withdrawals,
		Consolidations:  g.Consolidations,
		BuilderDeposits: g.BuilderDeposits,
		BuilderExits:    g.BuilderExits,
	}
	var prev uint8
	for _, r := range raw[split:] {
		requestType, data, err := decodeExecutionRequest(r)
		if err != nil {
			return nil, err
		}
		if requestType <= prev {
			return nil, errors.New("invalid execution request type order or duplicate requests, requests should be in sorted order and unique")
		}
		prev = requestType
		switch requestType {
		case ValidatorPQRegistrationRequestType:
			requests.ValidatorPqRegistrations, err = unmarshalRequests(data, validatorPQDasRegistrationRequestSize, limits.ValidatorPQRegistrations, func() *ValidatorPQRegistrationRequestPQDas { return &ValidatorPQRegistrationRequestPQDas{} })
		case BuilderPQRegistrationRequestType:
			requests.BuilderPqRegistrations, err = unmarshalRequests(data, builderPQRegistrationRequestSize, limits.BuilderPQRegistrations, func() *BuilderPQRegistrationRequest { return &BuilderPQRegistrationRequest{} })
		default:
			return nil, fmt.Errorf("unsupported execution request type %d", requestType)
		}
		if err != nil {
			return nil, err
		}
	}
	return requests, nil
}
