package control

import (
	"bytes"
	"crypto/ed25519"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-msgpack/codec"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
	"reflect"
	"testing"
)

type testMessage struct {
	Sender string
	Start  uint64
	Value  bool
}

func testTransport(t *testing.T) (*Transport, ed25519.PrivateKey) {
	t.Helper()
	key, pub := sign.GenED25519Keys()
	n := &base.BaseNode{Name: "node0", Logger: hclog.NewNullLogger(), PrivateKey: key, PublicKeyMap: map[string]ed25519.PublicKey{"node0": pub}}
	return New(n, "test", map[uint8]reflect.Type{3: reflect.TypeOf(testMessage{})}, func(tag uint8, _ interface{}) bool { return tag == 3 }), key
}
func item(t *testing.T, m testMessage) Item {
	t.Helper()
	var b bytes.Buffer
	if err := codec.NewEncoder(&b, &codec.MsgpackHandle{}).Encode(m); err != nil {
		t.Fatal(err)
	}
	return Item{3, b.Bytes()}
}
func frame(t *testing.T, b Envelope, key ed25519.PrivateKey) conn.MsgWithSig {
	t.Helper()
	raw, err := utils.Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	return conn.MsgWithSig{RpcType: Tag, Msg: b, Sig: sign.SignEd25519(key, raw)}
}
func TestBatchAuthenticationBindsEveryItem(t *testing.T) {
	tr, key := testTransport(t)
	batch := Envelope{"test", "node0", []Item{item(t, testMessage{"node0", 1, true}), item(t, testMessage{"node0", 2, false})}}
	raw := frame(t, batch, key)
	messages, err := tr.Expand(raw)
	if err != nil || len(messages) != 2 {
		t.Fatalf("valid batch: %v", err)
	}
	for i, m := range messages {
		if m.VerifiedSender != "node0" || m.Msg.(testMessage).Start != uint64(i+1) {
			t.Fatal("identity or instance lost")
		}
	}
	bad := raw
	tampered := batch
	tampered.Items = append([]Item(nil), batch.Items...)
	tampered.Items[1] = item(t, testMessage{"node0", 3, true})
	bad.Msg = tampered
	if out, err := tr.Expand(bad); err == nil || len(out) != 0 {
		t.Fatal("tampered item accepted")
	}
	// Even a correctly signed envelope cannot attribute an item to another signer.
	tampered.Items[1] = item(t, testMessage{"node1", 2, false})
	if out, err := tr.Expand(frame(t, tampered, key)); err == nil || len(out) != 0 {
		t.Fatal("mixed sender batch partially dispatched")
	}
	batch.Domain = "other"
	if _, err := tr.Expand(frame(t, batch, key)); err == nil {
		t.Fatal("cross-protocol envelope accepted")
	}
}
func TestBatchBoundsAndAllowedTags(t *testing.T) {
	tr, key := testTransport(t)
	b := Envelope{"test", "node0", []Item{{99, []byte{0}}}}
	if _, err := tr.Expand(frame(t, b, key)); err == nil {
		t.Fatal("unexpected control tag accepted")
	}
	b.Items = make([]Item, BatchLimit+1)
	if _, err := tr.Expand(frame(t, b, key)); err == nil {
		t.Fatal("oversize batch accepted")
	}
	b.Items = []Item{{3, make([]byte, ItemLimit+1)}}
	if _, err := tr.Expand(frame(t, b, key)); err == nil {
		t.Fatal("oversize item accepted")
	}
}
