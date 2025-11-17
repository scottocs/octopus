package aba

import (
	"context"
	"crypto/ed25519"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

// helper to create a transport bound to a temp port
func newABATransport(t *testing.T, types map[uint8]reflect.Type) *conn.NetworkTransport {
	t.Helper()
	trans, err := conn.NewTCPTransport("127.0.0.1:0", 2*time.Second, nil, 8, types)
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	// touch to ensure initialized
	trans.MsgChan()
	return trans
}

// start a per-node dispatcher that routes incoming messages to the proper ABA handlers
func startABADispatcher(ctx context.Context, ab *AsynchronousBinaryAgreement, trans *conn.NetworkTransport) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msgWithSig := <-trans.MsgChan():
				switch m := msgWithSig.Msg.(type) {
				case BVALMsg:
					ab.HandleBVALMsg(&m)
				case AUXMsg:
					ab.HandleAUXMsg(&m)
				case CONFMsg:
					ab.HandleCONFMsg(&m)
				case COINSHAREMsg:
					ab.HandleCOINShare(&m)
				case DECIDEMsg:
					ab.HandleDECIDE(&m)
				}
			}
		}
	}()
}

func TestABA4Nodes(t *testing.T) {
	// Focus: ABA with 3 correct nodes and 1 crashed node.
	// Expectation: all 3 correct nodes eventually decide the same bit.

	// message type id mapping and reflection types for conn decoder
	types := map[uint8]reflect.Type{
		1: reflect.TypeOf(BVALMsg{}),
		2: reflect.TypeOf(AUXMsg{}),
		3: reflect.TypeOf(CONFMsg{}),
		4: reflect.TypeOf(DECIDEMsg{}),
		5: reflect.TypeOf(COINSHAREMsg{}),
	}
	msgTypes := AbaMsgType{"BVAL": 1, "AUX": 2, "CONF": 3, "DECIDE": 4, "COINSHARE": 5}

	n := 4
	f := 1
	tParam := n - f // threshold for TS

	// create transports and collect addresses
	transports := make([]*conn.NetworkTransport, n)
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		transports[i] = newABATransport(t, types)
		addrs[i] = transports[i].LocalAddr()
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
		name := ap // use address string as node identity
		clusterAddr[name] = host
		clusterPort[name] = port
		clusterAddrWithPorts[ap] = uint8(i)
	}

	// threshold signature keys for common coin
	shares, tsPub := sign.GenTSKeys(tParam, n)

	// ED25519 keys and ABA instances
	pris := make([]ed25519.PrivateKey, n)
	abas := make([]*AsynchronousBinaryAgreement, n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logLevel := 1
	for i := 0; i < n; i++ {
		pri, _ := sign.GenED25519Keys()
		pris[i] = pri
		name := "node-" + strconv.Itoa(i)
		abas[i] = NewABA(
			name,
			name+"-test-aba",
			addrs[i],
			clusterAddr,
			clusterPort,
			transports[i],
			msgTypes,
			f, n, tParam, logLevel,
			pri,
			tsPub,
			shares[i],
		)
	}

	// Simulate one crashed (silent) node: do NOT start its dispatcher.
	crashedIdx := 3
	for i := 0; i < n; i++ {
		if i == crashedIdx {
			continue
		}
		startABADispatcher(ctx, abas[i], transports[i])
	}

	// Start with mixed proposals
	// Node 0 proposes true, 1 proposes false, 2 proposes true; node 3 crashed.
	// Use a dummy instance range [0,0] for this test
	abas[0].Propose(0, 0, true)
	abas[1].Propose(0, 0, false)
	abas[2].Propose(0, 0, true)

	type result struct {
		idx int
		val bool
		ok  bool
		err error
	}
	resCh := make(chan result, n-1)
	timeout := 15 * time.Second

	for i := 0; i < n; i++ {
		if i == crashedIdx {
			continue
		}
		i := i
		go func() {
			select {
			case d := <-abas[i].ReturnDecisionChan():
				resCh <- result{idx: i, val: d.Value, ok: true, err: nil}
			case <-time.After(timeout):
				resCh <- result{idx: i, ok: false, err: context.DeadlineExceeded}
			}
		}()
	}

	decided := 0
	var decidedVal *bool
	for decided < n-1 { // expect 3 decisions
		r := <-resCh
		if !r.ok {
			t.Fatalf("node %d did not decide within timeout: %v", r.idx, r.err)
		}
		if decidedVal == nil {
			decidedVal = &r.val
		} else {
			if *decidedVal != r.val {
				t.Fatalf("nodes decided different values: got %v vs %v", *decidedVal, r.val)
			}
		}
		decided++
	}

	// cleanup transports
	for _, tr := range transports {
		_ = tr.Close()
	}
}

func TestABA4NodesParallel(t *testing.T) {
	// Focus: ABA with 3 correct nodes and 1 crashed node.
	// Expectation: all 3 correct nodes eventually decide the same bit.

	// message type id mapping and reflection types for conn decoder
	types := map[uint8]reflect.Type{
		1: reflect.TypeOf(BVALMsg{}),
		2: reflect.TypeOf(AUXMsg{}),
		3: reflect.TypeOf(CONFMsg{}),
		4: reflect.TypeOf(DECIDEMsg{}),
		5: reflect.TypeOf(COINSHAREMsg{}),
	}
	msgTypes := AbaMsgType{"BVAL": 1, "AUX": 2, "CONF": 3, "DECIDE": 4, "COINSHARE": 5}

	n := 4
	f := 1
	tParam := n - f // threshold for TS

	// create transports and collect addresses
	transports := make([]*conn.NetworkTransport, n)
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		transports[i] = newABATransport(t, types)
		addrs[i] = transports[i].LocalAddr()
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
		name := ap // use address string as node identity
		clusterAddr[name] = host
		clusterPort[name] = port
		clusterAddrWithPorts[ap] = uint8(i)
	}

	// threshold signature keys for common coin
	shares, tsPub := sign.GenTSKeys(tParam, n)

	// ED25519 keys and ABA instances
	pris := make([]ed25519.PrivateKey, n)
	abas := make([]*AsynchronousBinaryAgreement, n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logLevel := 1
	for i := 0; i < n; i++ {
		pri, _ := sign.GenED25519Keys()
		pris[i] = pri
		name := "node-" + strconv.Itoa(i)
		abas[i] = NewABA(
			name,
			name+"-test-aba",
			addrs[i],
			clusterAddr,
			clusterPort,
			transports[i],
			msgTypes,
			f, n, tParam, logLevel,
			pri,
			tsPub,
			shares[i],
		)
	}

	// Simulate one crashed (silent) node: do NOT start its dispatcher.
	crashedIdx := 3
	for i := 0; i < n; i++ {
		if i == crashedIdx {
			continue
		}
		startABADispatcher(ctx, abas[i], transports[i])
	}

	// Start with mixed proposals
	// Node 0 proposes true, 1 proposes false, 2 proposes true; node 3 crashed.
	// Use a dummy instance range [0,0] for this test
	abas[0].Propose(0, 0, true)
	abas[1].Propose(0, 0, false)
	abas[2].Propose(0, 0, true)
	abas[0].Propose(1, 1, false)
	abas[1].Propose(1, 1, false)
	abas[2].Propose(1, 1, true)
	abas[0].Propose(2, 2, true)
	abas[1].Propose(2, 2, true)
	abas[2].Propose(2, 2, false)

	type result struct {
		idx int
		val bool
		ok  bool
		err error
	}
	resCh := make(chan result, n-1)
	resCh2 := make(chan result, n-1)
	resCh3 := make(chan result, n-1)
	timeout := 15 * time.Second

	for i := 0; i < n*3; i++ {
		if i == crashedIdx {
			continue
		}
		i := i % n
		go func() {
			select {
			case d := <-abas[i].ReturnDecisionChan():
				if d.Start == 0 && d.End == 0 {
					resCh <- result{idx: i, val: d.Value, ok: true, err: nil}
				} else if d.Start == 1 && d.End == 1 {
					resCh2 <- result{idx: i, val: d.Value, ok: true, err: nil}
				} else if d.Start == 2 && d.End == 2 {
					resCh3 <- result{idx: i, val: d.Value, ok: true, err: nil}
				} else {
					t.Fatalf("unexpected decision range [%d|%d]", d.Start, d.End)
				}
			case <-time.After(timeout):
				resCh <- result{idx: i, ok: false, err: context.DeadlineExceeded}
			}
		}()
	}

	decided := 0
	var decidedVal *bool
	for decided < n-1 { // expect 3 decisions
		r := <-resCh
		if !r.ok {
			t.Fatalf("node %d did not decide instance 0 within timeout: %v", r.idx, r.err)
		}
		if decidedVal == nil {
			decidedVal = &r.val
		} else {
			if *decidedVal != r.val {
				t.Fatalf("nodes decided instance 0 different values: got %v vs %v", *decidedVal, r.val)
			}
		}
		decided++
	}

	decided = 0
	decidedVal = nil
	for decided < n-1 { // expect 3 decisions
		r := <-resCh2
		if !r.ok {
			t.Fatalf("node %d did not decide instance 1 within timeout: %v", r.idx, r.err)
		}
		if decidedVal == nil {
			decidedVal = &r.val
		} else {
			if *decidedVal != r.val {
				t.Fatalf("nodes decided instance 1 different values: got %v vs %v", *decidedVal, r.val)
			}
		}
		decided++
	}

	decided = 0
	decidedVal = nil
	for decided < n-1 { // expect 3 decisions
		r := <-resCh3
		if !r.ok {
			t.Fatalf("node %d did not decide instance 2 within timeout: %v", r.idx, r.err)
		}
		if decidedVal == nil {
			decidedVal = &r.val
		} else {
			if *decidedVal != r.val {
				t.Fatalf("nodes decided instance 2 different values: got %v vs %v", *decidedVal, r.val)
			}
		}
		decided++
	}

	// cleanup transports
	for _, tr := range transports {
		_ = tr.Close()
	}
}
