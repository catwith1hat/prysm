package wrapper

import (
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
	return m.md.MarshalSSZ()
}

func (m MetadataV4) MarshalSSZTo(dst []byte) ([]byte, error) {
	return m.md.MarshalSSZTo(dst)
}

func (m MetadataV4) SizeSSZ() int {
	return m.md.SizeSSZ()
}

func (m MetadataV4) MaxSizeSSZ() int {
	return m.SizeSSZ()
}

func (m MetadataV4) UnmarshalSSZ(buf []byte) error {
	return m.md.UnmarshalSSZ(buf)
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
