package le

import (
	"fmt"
	"sync"
	"testing"

	"github.com/scottocs/octopus/sign"
)

func TestLeaderElectionRetriesFailedRecovery(t *testing.T) {
	shares, pub := sign.GenTSKeys(3, 4)
	l := NewLeaderElection("node0", "retry-le-node0", "", map[string]string{"node0": "", "node1": "", "node2": "", "node3": ""}, nil, nil, nil, nil, 1, 4, 0, pub, shares[0], true)
	digest, err := l.shareDigestBytes(7)
	if err != nil {
		t.Fatal(err)
	}
	send := func(i int, msg []byte) error {
		return l.HandleShareMsg(&SHAREMsg{Lename: fmt.Sprintf("retry-le-node%d", i), Sender: fmt.Sprintf("node%d", i), InstanceID: 7, PartialSig: sign.SignTSPartial(shares[i], msg)})
	}
	if err := send(3, []byte("invalid leader digest")); err != nil {
		t.Fatal(err)
	}
	if err := send(0, digest); err != nil {
		t.Fatal(err)
	}
	if err := send(1, digest); err == nil {
		t.Fatal("invalid quorum accepted")
	}
	if l.decided[7] {
		t.Fatal("failed recovery permanently marked election decided")
	}
	if err := send(2, digest); err != nil {
		t.Fatal("later honest share did not permit recovery", err)
	}
	select {
	case d := <-l.ReturnDecisionChan():
		if d.InstanceID != 7 {
			t.Fatal(d)
		}
		if ok, err := sign.VerifyTS(pub, digest, d.Proof); !ok || err != nil {
			t.Fatal("invalid recovered election proof", err)
		}
	default:
		t.Fatal("missing election decision")
	}
	for i := 0; i < 4; i++ {
		if err := send(i, digest); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-l.ReturnDecisionChan():
		t.Fatal("duplicate election output")
	default:
	}
}

func TestLeaderElectionConcurrentSharesOutputOnce(t *testing.T) {
	shares, pub := sign.GenTSKeys(3, 4)
	l := NewLeaderElection("node0", "parallel-le-node0", "", map[string]string{"node0": "", "node1": "", "node2": "", "node3": ""}, nil, nil, nil, nil, 1, 4, 0, pub, shares[0], true)
	digest, _ := l.shareDigestBytes(8)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		msg := &SHAREMsg{Lename: fmt.Sprintf("parallel-le-node%d", i), Sender: fmt.Sprintf("node%d", i), InstanceID: 8, PartialSig: sign.SignTSPartial(shares[i], digest)}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.HandleShareMsg(msg); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(l.decideCh) != 1 {
		t.Fatalf("outputs=%d, want one", len(l.decideCh))
	}
}

func TestConcurrentElectionShareSentOnce(t *testing.T) {
	shares, pub := sign.GenTSKeys(3, 4)
	l := NewLeaderElection("node0", "once-le-node0", "", map[string]string{"node0": ""}, nil, nil, LeMsgType{"SHARE": 1}, nil, 1, 4, 0, pub, shares[0], true)
	var mu sync.Mutex
	messages := []SHAREMsg{}
	l.SetBroadcaster(func(_ uint8, msg interface{}) error {
		mu.Lock()
		defer mu.Unlock()
		messages = append(messages, msg.(SHAREMsg))
		return nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 128; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.StartElection(nil, 7); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(messages) != 1 {
		t.Fatalf("sent %d shares", len(messages))
	}
	// Learning an election result before local invocation must not suppress
	// our first share: lagging peers can still need it to reach their quorum.
	l.decided[8] = true
	if err := l.StartElection(nil, 8); err != nil {
		t.Fatal(err)
	}
	if len(messages) != 2 {
		t.Fatal("early local decision suppressed first share")
	}
}
