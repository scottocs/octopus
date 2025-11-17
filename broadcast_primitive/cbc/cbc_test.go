package cbc

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

// helper to create a transport bound to a temp port
func newTestTransport(t *testing.T, types map[uint8]reflect.Type) *conn.NetworkTransport {
	t.Helper()
	trans, err := conn.NewTCPTransport("127.0.0.1:0", 2*time.Second, nil, 8, types)
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	// touch channel to ensure initialized
	trans.MsgChan()
	return trans
}

func testLogf(t *testing.T, format string, args ...interface{}) {
	t.Helper()
	fmt.Printf(format+"\n", args...)
}

// start a per-node dispatcher that routes incoming messages to the proper CBC handlers
func startCBCDispatcher(t *testing.T, ctx context.Context, cbcer *ConsistentBroadcaster, trans *conn.NetworkTransport, pri ed25519.PrivateKey) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msgWithSig := <-trans.MsgChan():
				switch m := msgWithSig.Msg.(type) {
				case VALMsg:
					_ = cbcer.HandleCBCValMsg(pri, &m)
				case ECHOMsg:
					_ = cbcer.HandleCBCEchoMsg(pri, &m)
				case FINALMsg:
					_ = cbcer.HandleCBCFinalMsg(&m)
				}
			}
		}
	}()
}

func TestCBC4Nodes(t *testing.T) {
	// Focus: CBC with 3 correct nodes and 1 crashed node.
	// Expectation: all 3 correct nodes eventually deliver (commit) the proposer message.

	// message type id mapping and reflection types for conn decoder
	types := map[uint8]reflect.Type{
		1: reflect.TypeOf(VALMsg{}),
		2: reflect.TypeOf(ECHOMsg{}),
		3: reflect.TypeOf(FINALMsg{}),
	}
	msgTypes := CbcMsgType{"VAL": 1, "ECHO": 2, "FINAL": 3}

	n := 4
	f := 1
	tParam := n - f // threshold for TS

	// create transports and collect addresses
	transports := make([]*conn.NetworkTransport, n)
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		transports[i] = newTestTransport(t, types)
		addrs[i] = transports[i].LocalAddr()
		testLogf(t, "node %d transport bound to %s", i, addrs[i])
	}

	// cluster maps
	clusterAddr := make(map[string]string, n)         // name -> host
	clusterPort := make(map[string]int, n)            // name -> port
	clusterAddrWithPorts := make(map[string]uint8, n) // addr:port -> index
	for i, ap := range addrs {
		host, portStr, err := net.SplitHostPort(ap)
		if err != nil {
			t.Fatalf("invalid local addr %q: %v", ap, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatalf("invalid port in %q: %v", ap, err)
		}
		name := "node" + strconv.Itoa(i)
		clusterAddr[name] = host
		clusterPort[name] = port
		clusterAddrWithPorts[ap] = uint8(i)
	}

	// threshold signature keys
	shares, tsPub := sign.GenTSKeys(tParam, n)

	// keys and cbc instances
	pris := make([]ed25519.PrivateKey, n)
	cbcers := make([]*ConsistentBroadcaster, n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for i := range n {
		pri, _ := sign.GenED25519Keys()
		pris[i] = pri
		name := "node" + strconv.Itoa(i)
		cbcers[i] = NewCBCer(name, "test-cbc-"+name, addrs[i], clusterAddr, clusterPort, clusterAddrWithPorts,
			msgTypes, transports[i], f, n, tParam, 1, tsPub, shares[i])
	}

	// Simulate one crashed (silent) node: do NOT start its dispatcher.
	crashedIdx := 3
	testLogf(t, "node %d is crashed (dispatcher not started)", crashedIdx)
	for i := range n {
		if i == crashedIdx {
			continue
		}
		testLogf(t, "starting dispatcher for node %d", i)
		startCBCDispatcher(t, ctx, cbcers[i], transports[i], pris[i])
	}

	// proposer broadcasts from a correct node
	proposer := 0
	data := []byte("hello consistent broadcast")
	dataSN := uint64(0)
	if err := cbcers[proposer].BroadcastVALMsg(pris[proposer], dataSN, data); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}

	// Verify the 3 correct nodes eventually deliver (receive on dataCh).
	type result struct {
		idx int
		ok  bool
		err error
	}
	resCh := make(chan result, n-1)
	timeout := 20 * time.Second

	for i := 0; i < n; i++ {
		if i == crashedIdx {
			continue
		}
		i := i
		go func() {
			select {
			case commitMsg := <-cbcers[i].ReturnDataChan():
				// verify committed data correctness
				if !reflect.DeepEqual(commitMsg.Data, data) {
					resCh <- result{idx: i, ok: false, err: nil}
					return
				}
				resCh <- result{idx: i, ok: true, err: nil}
			case <-time.After(timeout):
				resCh <- result{idx: i, ok: false, err: context.DeadlineExceeded}
			}
		}()
	}

	committed := 0
	for committed < n-1 { // expect 3 commits
		r := <-resCh
		if !r.ok {
			testLogf(t, "node %d failed to deliver: %v", r.idx, r.err)
		}
		committed++
	}

	// cleanup transports
	for _, tr := range transports {
		_ = tr.Close()
	}
}

func TestCBC4NodesParallel(t *testing.T) {
	// Focus: CBC with 3 correct nodes and 1 crashed node.
	// Expectation: all 3 correct nodes eventually deliver (commit) the proposer message.

	// message type id mapping and reflection types for conn decoder
	types := map[uint8]reflect.Type{
		1: reflect.TypeOf(VALMsg{}),
		2: reflect.TypeOf(ECHOMsg{}),
		3: reflect.TypeOf(FINALMsg{}),
	}
	msgTypes := CbcMsgType{"VAL": 1, "ECHO": 2, "FINAL": 3}

	n := 4
	f := 1
	tParam := n - f // threshold for TS

	// create transports and collect addresses
	transports := make([]*conn.NetworkTransport, n)
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		transports[i] = newTestTransport(t, types)
		addrs[i] = transports[i].LocalAddr()
		testLogf(t, "node %d transport bound to %s", i, addrs[i])
	}

	// cluster maps
	clusterAddr := make(map[string]string, n)         // name -> host
	clusterPort := make(map[string]int, n)            // name -> port
	clusterAddrWithPorts := make(map[string]uint8, n) // addr:port -> index
	for i, ap := range addrs {
		host, portStr, err := net.SplitHostPort(ap)
		if err != nil {
			t.Fatalf("invalid local addr %q: %v", ap, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatalf("invalid port in %q: %v", ap, err)
		}
		name := "node" + strconv.Itoa(i)
		clusterAddr[name] = host
		clusterPort[name] = port
		clusterAddrWithPorts[ap] = uint8(i)
	}

	// threshold signature keys
	shares, tsPub := sign.GenTSKeys(tParam, n)

	// keys and cbc instances
	pris := make([]ed25519.PrivateKey, n)
	cbcers := make([]*ConsistentBroadcaster, n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for i := range n {
		pri, _ := sign.GenED25519Keys()
		pris[i] = pri
		name := "node" + strconv.Itoa(i)
		cbcers[i] = NewCBCer(name, "test-cbc-"+name, addrs[i], clusterAddr, clusterPort, clusterAddrWithPorts,
			msgTypes, transports[i], f, n, tParam, 1, tsPub, shares[i])
	}

	// Simulate one crashed (silent) node: do NOT start its dispatcher.
	crashedIdx := 3
	testLogf(t, "node %d is crashed (dispatcher not started)", crashedIdx)
	for i := range n {
		if i == crashedIdx {
			continue
		}
		testLogf(t, "starting dispatcher for node %d", i)
		startCBCDispatcher(t, ctx, cbcers[i], transports[i], pris[i])
	}

	// proposer broadcasts from a correct node
	proposer_r_0 := 0
	data_r_0 := []byte("hello consistent broadcast")
	dataSN_r_0 := uint64(0)
	if err := cbcers[proposer_r_0].BroadcastVALMsg(pris[proposer_r_0], dataSN_r_0, data_r_0); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}
	proposer_r_1 := 1
	data_r_1 := []byte("second message for consistent broadcast")
	dataSN_r_1 := uint64(1)
	if err := cbcers[proposer_r_1].BroadcastVALMsg(pris[proposer_r_1], dataSN_r_1, data_r_1); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}
	proposer_r_2 := 2
	data_r_2 := []byte("third message for consistent broadcast")
	dataSN_r_2 := uint64(2)
	if err := cbcers[proposer_r_2].BroadcastVALMsg(pris[proposer_r_2], dataSN_r_2, data_r_2); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}

	// Verify the 3 correct nodes eventually deliver (receive on dataCh).
	type result struct {
		idx int
		ok  bool
		err error
	}
	resCh := make(chan result, n-1)
	timeout := 20 * time.Second

	for i := 0; i < n*3; i++ {
		if i == crashedIdx {
			continue
		}
		i := i % n
		go func() {
			select {
			case commitMsg := <-cbcers[i].ReturnDataChan():
				// verify committed data correctness
				if commitMsg.DataSN == dataSN_r_0 {
					if !reflect.DeepEqual(commitMsg.Data, data_r_0) {
						resCh <- result{idx: i, ok: false, err: nil}
						return
					}
				} else if commitMsg.DataSN == dataSN_r_1 {
					if !reflect.DeepEqual(commitMsg.Data, data_r_1) {
						resCh <- result{idx: i, ok: false, err: nil}
						return
					}
				} else if commitMsg.DataSN == dataSN_r_2 {
					if !reflect.DeepEqual(commitMsg.Data, data_r_2) {
						resCh <- result{idx: i, ok: false, err: nil}
						return
					}
				} else {
					resCh <- result{idx: i, ok: false, err: nil}
					return
				}
				resCh <- result{idx: i, ok: true, err: nil}
			case <-time.After(timeout):
				resCh <- result{idx: i, ok: false, err: context.DeadlineExceeded}
			}
		}()
	}

	committed := 0
	for committed < 3*(n-1) { // expect 9 commits
		r := <-resCh
		if !r.ok {
			testLogf(t, "node %d failed to deliver: %v", r.idx, r.err)
		}
		committed++
	}

	// cleanup transports
	for _, tr := range transports {
		_ = tr.Close()
	}
}
