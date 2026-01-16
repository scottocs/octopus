package le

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

const (
	leShareTag uint8 = iota
)

var leMsgTypes = LeMsgType{
	"SHARE": leShareTag,
}

var leTypes = map[uint8]reflect.Type{
	leShareTag: reflect.TypeOf(SHAREMsg{}),
}

func newTestTransport(t *testing.T) *conn.NetworkTransport {
	t.Helper()
	trans, err := conn.NewTCPTransport("127.0.0.1:0", 2*time.Second, nil, 8, leTypes)
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	trans.MsgChan()
	return trans
}

func startLEDispatcher(t *testing.T, ctx context.Context, le *LeaderElection, trans *conn.NetworkTransport) {
	t.Helper()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msgWithSig := <-trans.MsgChan():
				switch msgWithSig.RpcType {
				case leShareTag:
					if m, ok := msgWithSig.Msg.(SHAREMsg); ok {
						_ = le.HandleShareMsg(&m)
					}
				}
			}
		}
	}()
}

func TestLeaderElection4Nodes(t *testing.T) {
	const n = 4
	const f = 1
	threshold := 2*f + 1

	transports := make([]*conn.NetworkTransport, n)
	addrs := make([]string, n)
	for i := 0; i < n; i++ {
		transports[i] = newTestTransport(t)
		addrs[i] = transports[i].LocalAddr()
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

	shares, tsPub := sign.GenTSKeys(threshold, n)

	pris := make([]ed25519.PrivateKey, n)
	les := make([]*LeaderElection, n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for i := 0; i < n; i++ {
		pri, pub := sign.GenED25519Keys()
		_ = pub
		pris[i] = pri
		les[i] = NewLeaderElection(nodeNames[i], "test-le-"+nodeNames[i], addrs[i], clusterAddr, clusterPort, clusterAddrWithPorts,
			leMsgTypes, transports[i], f, n, 1, tsPub, shares[i], true)
		startLEDispatcher(t, ctx, les[i], transports[i])
	}

	const instanceID uint64 = 12345
	for i := 0; i < n; i++ {
		if err := les[i].StartElection(pris[i], instanceID); err != nil {
			t.Fatalf("StartElection failed for node %d: %v", i, err)
		}
	}

	timeout := 15 * time.Second
	var electedLeader string

	for i := 0; i < n; i++ {
		select {
		case decision := <-les[i].ReturnDecisionChan():
			if decision.InstanceID != instanceID {
				t.Fatalf("node %d expected instance %d, got %d", i, instanceID, decision.InstanceID)
			}
			digest, err := les[i].shareDigestBytes(instanceID)
			if err != nil {
				t.Fatalf("shareDigestBytes error: %v", err)
			}
			ok, err := sign.VerifyTS(tsPub, digest, decision.Proof)
			if err != nil || !ok {
				t.Fatalf("verify aggregated signature failed: ok=%v err=%v", ok, err)
			}
			if electedLeader == "" {
				electedLeader = decision.Leader
			} else if decision.Leader != electedLeader {
				t.Fatalf("leader mismatch: expected %q, got %q", electedLeader, decision.Leader)
			}
		case <-time.After(timeout):
			t.Fatalf("node %d timed out waiting for decision", i)
		}
	}

	for _, tr := range transports {
		_ = tr.Close()
	}
}
