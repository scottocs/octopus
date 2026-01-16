package pb

import (
	"bytes"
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

const (
	pbVALTag uint8 = iota
	pbECHOTag
)

var pbMsgTypes = PbMsgType{
	"VAL":  pbVALTag,
	"ECHO": pbECHOTag,
}

var pbTypes = map[uint8]reflect.Type{
	pbVALTag:  reflect.TypeOf(VALMsg{}),
	pbECHOTag: reflect.TypeOf(ECHOMsg{}),
}

// helper to create a transport bound to a temp port
func newTestTransport(t *testing.T) *conn.NetworkTransport {
	t.Helper()
	trans, err := conn.NewTCPTransport("127.0.0.1:0", 2*time.Second, nil, 8, pbTypes)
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

// startPBDispatcher routes incoming messages to the PB handlers of a node.
func startPBDispatcher(t *testing.T, ctx context.Context, pber *ProvableBroadcaster, trans *conn.NetworkTransport, pri ed25519.PrivateKey) {
	t.Helper()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msgWithSig := <-trans.MsgChan():
				switch msgWithSig.RpcType {
				case pbVALTag:
					if m, ok := msgWithSig.Msg.(VALMsg); ok {
						_ = pber.HandlePBValMsg(pri, &m)
					}
				case pbECHOTag:
					if m, ok := msgWithSig.Msg.(ECHOMsg); ok {
						_ = pber.HandlePBEchoMsg(&m)
					}
				}
			}
		}
	}()
}

func TestPB4Nodes(t *testing.T) {
	// Focus: PB with 4 nodes where 1 may be faulty (f=1).
	// Expectation: all nodes output the proposer's value and the proposer emits a lock once 2f+1 echoes arrive.

	n := 4
	f := 1
	tParam := 2*f + 1

	transports := make([]*conn.NetworkTransport, n)
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		transports[i] = newTestTransport(t)
		addrs[i] = transports[i].LocalAddr()
		testLogf(t, "node %d transport bound to %s", i, addrs[i])
	}

	clusterAddr := make(map[string]string, n)
	clusterPort := make(map[string]int, n)
	clusterAddrWithPorts := make(map[string]uint8, n)
	nodeNames := make([]string, n)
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
		nodeNames[i] = name
		clusterAddr[name] = host
		clusterPort[name] = port
		clusterAddrWithPorts[ap] = uint8(i)
	}

	shares, tsPub := sign.GenTSKeys(tParam, n)

	pris := make([]ed25519.PrivateKey, n)
	pbers := make([]*ProvableBroadcaster, n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for i := 0; i < n; i++ {
		pri, _ := sign.GenED25519Keys()
		pris[i] = pri
		pbers[i] = NewPBer(nodeNames[i], "test-pb-"+nodeNames[i], addrs[i], clusterAddr, clusterPort, clusterAddrWithPorts,
			pbMsgTypes, transports[i], f, n, 1, tsPub, shares[i], true)
		startPBDispatcher(t, ctx, pbers[i], transports[i], pri)
	}

	proposer := 0
	proposerName := nodeNames[proposer]
	data := []byte("hello provable broadcast")
	proof := []byte("proof-bytes")
	dataSN := uint64(0)

	if err := pbers[proposer].BroadcastVALMsg(pris[proposer], dataSN, data, proof); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}

	timeout := 20 * time.Second
	expectedHash := hashValue(data)

	for i := 0; i < n; i++ {
		select {
		case val := <-pbers[i].ReturnValueChan():
			if val.Proposer != proposerName {
				t.Fatalf("node %d expected proposer %q, got %q", i, proposerName, val.Proposer)
			}
			if val.DataSN != dataSN {
				t.Fatalf("node %d expected DataSN %d, got %d", i, dataSN, val.DataSN)
			}
			if !bytes.Equal(val.Data, data) {
				t.Fatalf("node %d value data mismatch", i)
			}
			if !bytes.Equal(val.Proof, proof) {
				t.Fatalf("node %d proof mismatch", i)
			}
		case <-time.After(timeout):
			t.Fatalf("node %d timed out waiting for value output", i)
		}
	}

	select {
	case lock := <-pbers[proposer].ReturnLockChan():
		if lock.Proposer != proposerName {
			t.Fatalf("lock proposer mismatch: expected %q, got %q", proposerName, lock.Proposer)
		}
		if lock.DataSN != dataSN {
			t.Fatalf("lock DataSN mismatch: expected %d, got %d", dataSN, lock.DataSN)
		}
		if !bytes.Equal(lock.ValueHash, expectedHash) {
			t.Fatalf("lock hash mismatch")
		}
		digest, err := pbers[proposer].echoDigestBytes(proposerName, dataSN, expectedHash)
		if err != nil {
			t.Fatalf("lockDigestBytes error: %v", err)
		}
		ok, err := sign.VerifyTS(tsPub, digest, lock.LockSig)
		if err != nil || !ok {
			t.Fatalf("verify lock threshold signature failed: ok=%v err=%v", ok, err)
		}
	case <-time.After(timeout):
		t.Fatal("timeout waiting for lock output on proposer")
	}

	for _, tr := range transports {
		_ = tr.Close()
	}
}

func TestPB4NodesParallel(t *testing.T) {
	n := 4
	f := 1
	tParam := 2*f + 1

	transports := make([]*conn.NetworkTransport, n)
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		transports[i] = newTestTransport(t)
		addrs[i] = transports[i].LocalAddr()
		testLogf(t, "node %d transport bound to %s", i, addrs[i])
	}

	clusterAddr := make(map[string]string, n)
	clusterPort := make(map[string]int, n)
	clusterAddrWithPorts := make(map[string]uint8, n)
	nodeNames := make([]string, n)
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
		nodeNames[i] = name
		clusterAddr[name] = host
		clusterPort[name] = port
		clusterAddrWithPorts[ap] = uint8(i)
	}

	shares, tsPub := sign.GenTSKeys(tParam, n)

	pris := make([]ed25519.PrivateKey, n)
	pbers := make([]*ProvableBroadcaster, n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for i := 0; i < n; i++ {
		pri, _ := sign.GenED25519Keys()
		pris[i] = pri
		pbers[i] = NewPBer(nodeNames[i], "test-pb-"+nodeNames[i], addrs[i], clusterAddr, clusterPort, clusterAddrWithPorts,
			pbMsgTypes, transports[i], f, n, 1, tsPub, shares[i], true)
		startPBDispatcher(t, ctx, pbers[i], transports[i], pri)
	}

	broadcasts := []struct {
		proposer int
		dataSN   uint64
		data     []byte
		proof    []byte
	}{
		{proposer: 0, dataSN: 0, data: []byte("hello provable broadcast"), proof: []byte("proof-bytes-0")},
		{proposer: 1, dataSN: 1, data: []byte("second provable broadcast"), proof: []byte("proof-bytes-1")},
		{proposer: 2, dataSN: 2, data: []byte("third provable broadcast"), proof: []byte("proof-bytes-2")},
	}

	for _, b := range broadcasts {
		if err := pbers[b.proposer].BroadcastVALMsg(pris[b.proposer], b.dataSN, b.data, b.proof); err != nil {
			t.Fatalf("BroadcastVALMsg failed for proposer %d: %v", b.proposer, err)
		}
	}

	timeout := 20 * time.Second

	expected := make(map[uint64]struct {
		proposer string
		data     []byte
		proof    []byte
	})
	expectedHashes := make(map[uint64][]byte)
	for _, b := range broadcasts {
		proposerName := nodeNames[b.proposer]
		expected[b.dataSN] = struct {
			proposer string
			data     []byte
			proof    []byte
		}{proposer: proposerName, data: b.data, proof: b.proof}
		expectedHashes[b.dataSN] = hashValue(b.data)
	}

	for i := 0; i < n; i++ {
		seen := make(map[uint64]bool)
		for len(seen) < len(expected) {
			select {
			case val := <-pbers[i].ReturnValueChan():
				info, ok := expected[val.DataSN]
				if !ok {
					t.Fatalf("node %d received unexpected DataSN %d", i, val.DataSN)
				}
				if val.Proposer != info.proposer {
					t.Fatalf("node %d expected proposer %q for DataSN %d, got %q", i, info.proposer, val.DataSN, val.Proposer)
				}
				if !bytes.Equal(val.Data, info.data) {
					t.Fatalf("node %d data mismatch for DataSN %d", i, val.DataSN)
				}
				if !bytes.Equal(val.Proof, info.proof) {
					t.Fatalf("node %d proof mismatch for DataSN %d", i, val.DataSN)
				}
				if seen[val.DataSN] {
					t.Fatalf("node %d received duplicate value for DataSN %d", i, val.DataSN)
				}
				seen[val.DataSN] = true
			case <-time.After(timeout):
				t.Fatalf("node %d timed out waiting for value outputs", i)
			}
		}
	}

	for _, b := range broadcasts {
		proposerIdx := b.proposer
		proposerName := nodeNames[proposerIdx]
		expectedHash := expectedHashes[b.dataSN]
		select {
		case lock := <-pbers[proposerIdx].ReturnLockChan():
			if lock.Proposer != proposerName {
				t.Fatalf("lock proposer mismatch for DataSN %d: expected %q, got %q", b.dataSN, proposerName, lock.Proposer)
			}
			if lock.DataSN != b.dataSN {
				t.Fatalf("lock DataSN mismatch: expected %d, got %d", b.dataSN, lock.DataSN)
			}
			if !bytes.Equal(lock.ValueHash, expectedHash) {
				t.Fatalf("lock hash mismatch for DataSN %d", b.dataSN)
			}
			digest, err := pbers[proposerIdx].echoDigestBytes(proposerName, b.dataSN, expectedHash)
			if err != nil {
				t.Fatalf("echoDigestBytes error: %v", err)
			}
			ok, err := sign.VerifyTS(tsPub, digest, lock.LockSig)
			if err != nil || !ok {
				t.Fatalf("verify lock threshold signature failed for DataSN %d: ok=%v err=%v", b.dataSN, ok, err)
			}
		case <-time.After(timeout):
			t.Fatalf("timeout waiting for lock output for proposer %d", proposerIdx)
		}
	}

	for _, tr := range transports {
		_ = tr.Close()
	}
}
