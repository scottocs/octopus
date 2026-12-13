package replica

import (
	"github.com/scottocs/octopus/common/base"
	"testing"
)

func TestWirePayloadDoesNotAcquireBase64Inflation(t *testing.T) {
	const batch, size = 500, 250
	b := &base.Block{Proposer: "node0", Timestamp: 123, Transactions: make([][]byte, batch)}
	for i := range b.Transactions {
		b.Transactions[i] = make([]byte, size)
	}
	body := Pack(b)
	wire := Pack(Message{Sender: "node0", Kind: "block", Body: body})
	if len(wire) > batch*size*105/100+4096 {
		t.Fatalf("binary payload inflated: raw=%d wire=%d", batch*size, len(wire))
	}
	var decoded base.Block
	if err := Unpack(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if Hash(&decoded) != Hash(b) {
		t.Fatal("canonical block identity changed in binary roundtrip")
	}
}
