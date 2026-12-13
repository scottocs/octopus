package cbc

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/sign"
)

func TestCBCRejectsConflictingValuesBeforeSigning(t *testing.T) {
	h := newCBCTestHarness(t, 4, 1)
	defer h.Cleanup()
	for i := 1; i < 4; i++ {
		c := h.CBCers[i]
		a := &VALMsg{Cbcname: "test-cbc-node0", Proposer: "node0", DataSN: 0, Data: []byte("alpha")}
		if err := c.HandleCBCValMsg(h.Keys.PrivateKeys[i], a); err != nil {
			t.Fatal(err)
		}
		select {
		case <-h.Cluster.Transports[0].MsgChan():
		case <-time.After(time.Second):
			t.Fatal("no first echo")
		}
		b := *a
		b.Data = []byte("beta")
		var wg sync.WaitGroup
		for j := 0; j < 16; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if c.HandleCBCValMsg(h.Keys.PrivateKeys[i], &b) == nil {
					t.Error("conflicting value accepted")
				}
			}()
		}
		wg.Wait()
		if !bytes.Equal(c.valCache[0]["node0"], a.Data) {
			t.Fatal("conflict replaced first value")
		}
	}
	select {
	case <-h.Cluster.Transports[0].MsgChan():
		t.Fatal("second value obtained an echo")
	case <-time.After(50 * time.Millisecond):
	}
}
func TestCBCCertifiedRecoveryDoesNotSignConflictingValue(t *testing.T) {
	h := newCBCTestHarness(t, 4, 1)
	defer h.Cleanup()
	c := h.CBCers[1]
	a := &VALMsg{Cbcname: "test-cbc-node0", Proposer: "node0", DataSN: 0, Data: []byte("alpha")}
	if err := c.HandleCBCValMsg(h.Keys.PrivateKeys[1], a); err != nil {
		t.Fatal(err)
	}
	<-h.Cluster.Transports[0].MsgChan()
	value := []byte("certified beta")
	hash := utils.GenMsgHashSum(value)
	digest, _ := c.echoDigestFromHash("node0", 0, hash)
	parts := [][]byte{}
	for _, i := range []int{0, 2, 3} {
		parts = append(parts, sign.SignTSPartial(h.Keys.TSShares[i], digest))
	}
	sig, err := sign.AssembleIntactTSPartialSafe(parts, h.Keys.TSPubKey, digest, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	final := &FINALMsg{Cbcname: "test-cbc-node0", Sender: "node1", Proposer: "node0", DataSN: 0, DataHash: hash, FinalSig: sig}
	if err := c.HandleCBCFinalMsg(h.Keys.PrivateKeys[1], final); err != nil {
		t.Fatal(err)
	}
	b := *a
	b.Data = value
	if err := c.HandleCBCValMsg(h.Keys.PrivateKeys[1], &b); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-c.ReturnDataChan():
		if !bytes.Equal(out.Data, value) {
			t.Fatal("wrong certified recovery")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recovery stalled")
	}
	if !bytes.Equal(c.echoedHashes[0]["node0"], utils.GenMsgHashSum(a.Data)) {
		t.Fatal("second value was signed")
	}
	if c.HandleCBCValMsg(h.Keys.PrivateKeys[1], a) == nil {
		t.Fatal("late value replaced certified payload")
	}
	other := NewCBCer("node1", "other-session-node1", "", nil, nil, nil, nil, nil, 1, 4, 3, 0, h.Keys.TSPubKey, h.Keys.TSShares[1], true)
	if other.VerifyCertificate("node0", 0, hash, sig) == nil {
		t.Fatal("certificate crossed CBC sessions")
	}
}
