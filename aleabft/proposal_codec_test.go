package aleabft

import (
	"bytes"
	"reflect"
	"testing"

	"octopus/common/base"
	"octopus/common/utils"
)

func TestAleaProposalCodec(t *testing.T) {
	block := &base.Block{
		Proposer: "node3", ProposerID: 3, Epoch: 17, Timestamp: 1234,
		BlockStatus:  base.BlockStatusReceived,
		Transactions: [][]byte{{0, 255}, {1, 2, 3}},
	}
	data, err := proposalCodec.Encode(block)
	if err != nil {
		t.Fatal(err)
	}
	again, err := proposalCodec.Encode(block)
	if err != nil || !bytes.Equal(data, again) {
		t.Fatal("inconsistent VCBC proposal bytes")
	}
	var decoded base.Block
	if err := proposalCodec.Decode(data, &decoded); err != nil || !reflect.DeepEqual(&decoded, block) {
		t.Fatalf("VCBC round trip: block=%+v err=%v", decoded, err)
	}
	other := base.ProposalCodec{'O', 'C', 'P', 1}
	octopusData, err := other.Encode(block)
	if err != nil || !bytes.Equal(data[4:], octopusData[4:]) {
		t.Fatal("Alea and Octopus should use the same MessagePack block format")
	}
	legacy, err := utils.Encode(block)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{legacy, octopusData, data[:3], data[:len(data)-1]} {
		if proposalCodec.Decode(bad, &base.Block{}) == nil {
			t.Fatal("accepted legacy, wrong-protocol or truncated proposal")
		}
	}
}

func TestAleaProposalSize(t *testing.T) {
	for _, size := range []int{500, 1000, 2000} {
		b := &base.Block{Proposer: "node0", Timestamp: 1700000000000000000, BlockStatus: base.BlockStatusReceived,
			Transactions: make([][]byte, size)}
		tx := bytes.Repeat([]byte{0x5a}, 250)
		for i := range b.Transactions {
			b.Transactions[i] = tx
		}
		binary, err := proposalCodec.Encode(b)
		if err != nil {
			t.Fatal(err)
		}
		legacy, err := utils.Encode(b)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("B=%d MessagePack=%d JSON=%d", size, len(binary), len(legacy))
		if len(binary) >= len(legacy)*4/5 {
			t.Fatal("expected at least 20% less space for 250-byte transactions")
		}
	}
}
