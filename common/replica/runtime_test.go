package replica

import (
	"octopus/common/base"
	"octopus/common/testutil"
	"testing"
)

func TestCompleteRecordsSelfInCompletionBarrier(t *testing.T) {
	confs := testutil.ReplicaConfigs(t, 4, 3, 1, nil)
	r := New(confs[0], "FIN")
	defer r.Close()
	for _, peer := range []string{"node1", "node2", "node3"} {
		r.recordMeasured(peer)
	}
	if r.AllMeasured() {
		t.Fatal("barrier closed before local replica completed")
	}
	r.Complete()
	if !r.AllMeasured() {
		t.Fatal("barrier did not close once all active replicas including self completed")
	}
}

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
