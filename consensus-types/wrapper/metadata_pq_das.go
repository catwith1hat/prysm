package wrapper

import (
	"encoding/binary"
	"fmt"

	"github.com/OffchainLabs/go-bitfield"
	pb "github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1"
	"github.com/OffchainLabs/prysm/v7/proto/prysm/v1alpha1/metadata"
	"github.com/OffchainLabs/prysm/v7/runtime/version"
	"google.golang.org/protobuf/proto"
)

// MetadataV4 wraps MetaDataV4 (128-bit attnets, custody_group_count, no syncnets).
type MetadataV4 struct {
	md *pb.MetaDataV4
}

func WrappedMetadataV4(md *pb.MetaDataV4) MetadataV4 {
	return MetadataV4{md: md}
}

func (m MetadataV4) SequenceNumber() uint64 {
	return m.md.SeqNumber
}

func (m MetadataV4) AttnetsBitfield() bitfield.Bitvector64 {
	out := bitfield.NewBitvector64()
	if m.md != nil && len(m.md.Attnets) >= 8 {
		copy(out, m.md.Attnets[:8])
	}
	return out
}

func (m MetadataV4) Attnets128Bitfield() bitfield.Bitvector128 {
	out := bitfield.NewBitvector128()
	if m.md != nil {
		copy(out, m.md.Attnets)
	}
	return out
}

func (MetadataV4) SyncnetsBitfield() bitfield.Bitvector4 {
	return bitfield.Bitvector4{0}
}

func (m MetadataV4) CustodyGroupCount() uint64 {
	return m.md.CustodyGroupCount
}

func (m MetadataV4) InnerObject() any {
	return m.md
}

func (m MetadataV4) IsNil() bool {
	return m.md == nil
}

func (m MetadataV4) Copy() metadata.Metadata {
	return WrappedMetadataV4(proto.Clone(m.md).(*pb.MetaDataV4))
}

func (m MetadataV4) MarshalSSZ() ([]byte, error) {
	return m.MarshalSSZTo(make([]byte, 0, 24))
}

func (m MetadataV4) MarshalSSZTo(dst []byte) ([]byte, error) {
	dst = binary.LittleEndian.AppendUint64(dst, m.md.SeqNumber)
	var att [8]byte
	copy(att[:], m.md.Attnets)
	dst = append(dst, att[:]...)
	dst = binary.LittleEndian.AppendUint64(dst, m.md.CustodyGroupCount)
	return dst, nil
}

func (m MetadataV4) SizeSSZ() int {
	return 24
}

func (m MetadataV4) MaxSizeSSZ() int {
	return 24
}

func (m MetadataV4) UnmarshalSSZ(buf []byte) error {
	if len(buf) != 24 {
		return fmt.Errorf("expected 24 bytes for MetadataV4, got %d", len(buf))
	}
	m.md.SeqNumber = binary.LittleEndian.Uint64(buf[0:8])
	att := make(bitfield.Bitvector128, 16)
	copy(att[:8], buf[8:16])
	m.md.Attnets = att
	m.md.CustodyGroupCount = binary.LittleEndian.Uint64(buf[16:24])
	return nil
}

func (MetadataV4) MetadataObjV0() *pb.MetaDataV0 {
	return nil
}

func (MetadataV4) MetadataObjV1() *pb.MetaDataV1 {
	return nil
}

func (MetadataV4) MetadataObjV2() *pb.MetaDataV2 {
	return nil
}

func (MetadataV4) Version() int {
	return version.PQDas
}
