//go:build !minimal

package eth

import "github.com/OffchainLabs/go-bitfield"

func NewCommitteeBitsPQDas() bitfield.Bitvector256 {
	return bitfield.NewBitvector256()
}
