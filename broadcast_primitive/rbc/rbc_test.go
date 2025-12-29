package rbc

import (
	"context"
	"crypto/ed25519"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

const (
	rbcVALTag uint8 = iota
	rbcECHOTag
	rbcREADYTag
)

var rbcMsgTypes = RbcMsgType{
	"VAL":   rbcVALTag,
	"ECHO":  rbcECHOTag,
	"READY": rbcREADYTag,
}

var rbcTypes = map[uint8]reflect.Type{
	rbcVALTag:   reflect.TypeOf(VALMsg{}),
	rbcECHOTag:  reflect.TypeOf(ECHOMsg{}),
	rbcREADYTag: reflect.TypeOf(READYMsg{}),
}

// helper to create a transport bound to a temp port
func newTestTransport(t *testing.T) *conn.NetworkTransport {
	t.Helper()
	trans, err := conn.NewTCPTransport("127.0.0.1:0", 2*time.Second, nil, 8, rbcTypes)
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	// ensure types map is set (defensive, mirroring conn tests)
	trans.MsgChan() // touch to ensure initialized
	return trans
}

// start a per-node dispatcher that routes incoming messages to the proper RBC handlers
func startDispatcher(ctx context.Context, rbcer *ReliableBroadcaster, trans *conn.NetworkTransport, pri ed25519.PrivateKey, cluster map[string]uint8) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msgWithSig := <-trans.MsgChan():
				switch msgWithSig.RpcType {
				case rbcVALTag:
					if m, ok := msgWithSig.Msg.(VALMsg); ok {
						_ = rbcer.HandleRBCValMsg(pri, &m)
					}
				case rbcECHOTag:
					if m, ok := msgWithSig.Msg.(ECHOMsg); ok {
						idx := int(cluster[m.Sender])
						_ = rbcer.HandleRBCEchoMsg(pri, idx, &m)
					}
				case rbcREADYTag:
					if m, ok := msgWithSig.Msg.(READYMsg); ok {
						_ = rbcer.HandleRBCReadyMsg(pri, &m)
					}
				}
			}
		}
	}()
}

func TestRBC4Nodes(t *testing.T) {
	// Focus: ReliableBroadcast with 3 correct nodes and 1 crashed node.
	// Expectation: all 3 correct nodes eventually commit the proposer message.

	n := 4
	f := 1

	// create transports and collect addresses
	transports := make([]*conn.NetworkTransport, n)
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		transports[i] = newTestTransport(t)
		addrs[i] = transports[i].LocalAddr()
	}

	// shared cluster map: address -> shard index
	cluster := make(map[string]uint8, n)
	for i, a := range addrs {
		cluster[a] = uint8(i)
	}

	// name to index mapping for dispatcher
	nameToIdx := make(map[string]uint8, n)
	for i := 0; i < n; i++ {
		name := "node" + strconv.Itoa(i)
		nameToIdx[name] = uint8(i)
	}

	// keys and rbc instances
	pris := make([]ed25519.PrivateKey, n)
	rbcers := make([]*ReliableBroadcaster, n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for i := 0; i < n; i++ {
		pri, _ := sign.GenED25519Keys()
		pris[i] = pri
		name := "node" + strconv.Itoa(i)
		rbcName := "test-rbc-node" + strconv.Itoa(i)
		rbcers[i] = NewRBCer(name, rbcName, addrs[i], cluster, rbcMsgTypes, transports[i], f, n, 4)
	}

	// Simulate one crashed (silent) node: do NOT start its dispatcher.
	crashedIdx := 3
	for i := 0; i < n; i++ {
		if i == crashedIdx {
			continue
		}
		startDispatcher(ctx, rbcers[i], transports[i], pris[i], nameToIdx)
	}

	// proposer broadcasts from a correct node
	proposer := 0
	data := []byte("hello reliable broadcast")
	dataSN := uint64(1)
	if err := rbcers[proposer].BroadcastVALMsg(pris[proposer], dataSN, data); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}

	// Verify the 3 correct nodes eventually commit (receive on dataCh).
	// Data equality is not the focus; success is receiving any reconstruction signal.
	type result struct {
		idx int
		ok  bool
		err error
	}
	resCh := make(chan result, n-1)
	timeout := 8 * time.Second

	for i := 0; i < n; i++ {
		if i == crashedIdx {
			continue
		}
		i := i
		go func() {
			select {
			case commitMsg := <-rbcers[i].ReturnDataChan(): // committed(data reconstructed)
				// verify committed data correctness
				if !reflect.DeepEqual(commitMsg, data) {
					resCh <- result{idx: i, ok: false, err: nil}
					return
				}
				resCh <- result{idx: i, ok: true, err: nil}
			case <-time.After(timeout): // timeout
				resCh <- result{idx: i, ok: false, err: context.DeadlineExceeded}
			}
		}()
	}

	committed := 0
	for committed < n-1 { // expect 3 commits
		r := <-resCh
		if !r.ok {
			t.Fatalf("node %d did not commit within timeout: %v", r.idx, r.err)
		}
		committed++
	}

	// cleanup transports
	for _, tr := range transports {
		_ = tr.Close()
	}
}
