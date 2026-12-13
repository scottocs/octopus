package fin

import (
	"github.com/scottocs/octopus/broadcast_primitive/pisa"
	"github.com/scottocs/octopus/common/testutil"
	"testing"
	"time"
)

func TestFINAuthenticatedACS(t *testing.T) {
	for _, faults := range [][]int{nil, {0}} {
		confs := testutil.ReplicaConfigs(t, 4, 3, 2, faults)
		nodes := []*Node{}
		for _, c := range confs {
			if c.IsFaulty {
				continue
			}
			n := NewNode(c)
			if err := n.StartP2PListen(); err != nil {
				t.Fatal(err)
			}
			nodes = append(nodes, n)
			t.Cleanup(n.Close)
		}
		for _, n := range nodes {
			n.Start()
		}
		for _, n := range nodes {
			select {
			case <-n.StatisticsFinish():
			case <-time.After(45 * time.Second):
				t.Fatalf("FIN timed out: node%s events%v", n.Name, n.EventSnapshot())
			}
		}
		hash := replicaOrder(nodes[0])
		for _, n := range nodes {
			if replicaOrder(n) != hash {
				t.Fatal("ordered logs differ")
			}
			if n.Stats().CommittedBlockCount() < 9 {
				t.Fatal("ACS validity")
			}
		}
	}
}
func replicaOrder(n *Node) string { return n.PayloadLogHash() }

func TestFutureRABADecisionAdoptedWhenElectionViewCatchesUp(t *testing.T) {
	confs := testutil.ReplicaConfigs(t, 4, 3, 2, nil)
	n := NewNode(confs[0])
	defer n.Close()
	s := n.at(0)
	// A faster quorum has already decided view 1 while this replica is in view 0.
	for _, sender := range []string{"node1", "node2"} {
		n.raba.Handle(sender, pisa.Message{Instance: "fin/0/1", Kind: "finish", Value: 0, Aux: pisa.Bottom})
	}
	if _, ready := n.raba.Decided("fin/0/1"); !ready {
		t.Fatal("early engine decision missing")
	}
	if s.decision != nil {
		t.Fatal("future callback affected the current election")
	}
	s.view = 1
	s.elected = true
	s.leader = 0
	s.proposed = true
	n.tick()
	if s.view != 2 {
		t.Fatal("cached decision was lost when local view caught up")
	}
}
