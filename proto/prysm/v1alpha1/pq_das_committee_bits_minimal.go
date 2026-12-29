//go:build minimal

package eth

import "github.com/OffchainLabs/go-bitfield"

func NewCommitteeBitsPQDas() bitfield.Bitvector64 {
	return bitfield.NewBitvector64()
}
