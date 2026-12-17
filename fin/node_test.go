package fin

import (
	"encoding/hex"
	"octopus/broadcast_primitive/pisa"
	"octopus/broadcast_primitive/utils"
	"octopus/common/replica"
	"octopus/common/testutil"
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

func TestFINReleasesCommittedAndLatePayloads(t *testing.T) {
	confs := testutil.ReplicaConfigs(t, 4, 3, 2, nil)
	n := NewNode(confs[0])
	defer n.Close()

	s := n.at(0)
	bitmap := []bool{true, true, true, false}
	for p := uint64(0); p < 3; p++ {
		blk := n.Payload(0)
		blk.Proposer = n.ClusterName[p]
		blk.ProposerID = p
		s.payload[p] = blk
	}
	s.proposed = true
	s.elected = true
	s.leader = 0
	s.started = true
	dec := 1
	s.decision = &dec
	w := n.weakAt(s, 0)
	w.value = bitmap
	w.output = replica.Hash(bitmap)

	n.tick()
	if n.epoch != 1 {
		t.Fatalf("epoch = %d, want 1", n.epoch)
	}
	for p := uint64(0); p < 3; p++ {
		if s.payload[p] == nil {
			t.Fatalf("proposer %d shell removed after commit", p)
		}
		if s.payload[p].Transactions != nil {
			t.Fatalf("proposer %d transactions retained after commit", p)
		}
	}
	if !n.validBitmap(s, bitmap) {
		t.Fatal("validBitmap must remain true after clearing committed transactions")
	}

	// Late RBC delivery for epoch 0 after advancing to epoch 1 must not retain transactions.
	late := n.Payload(0)
	late.Proposer = n.ClusterName[3]
	late.ProposerID = 3
	data := replica.Pack(late)
	k := n.NodeNum - 2*n.GetFaultyNum()
	shards, err := utils.Encode(data, k, n.NodeNum-k)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := utils.BuildMerkleTree(shards)
	if err != nil {
		t.Fatal(err)
	}
	root := hex.EncodeToString(tree[1])
	for i := 0; i < n.QuorumNum; i++ {
		branch, err := utils.GetMerkleBranch(tree, i)
		if err != nil {
			t.Fatal(err)
		}
		sender := n.ClusterName[uint64(i)]
		n.ct(replica.Message{Kind: "ct", Epoch: 0, Sender: sender}, s, broadcast{
			Proposer: 3, Phase: "echo", Root: root, Size: len(data), Index: i, Shard: shards[i], Branch: branch,
		})
		n.ct(replica.Message{Kind: "ct", Epoch: 0, Sender: sender}, s, broadcast{
			Proposer: 3, Phase: "ready", Root: root, Size: len(data),
		})
	}
	if s.payload[3] == nil || s.payload[3].Transactions != nil {
		t.Fatal("late CT-RBC delivery retained transactions after epoch commit")
	}
	if s.rbc[3].groups != nil {
		t.Fatal("delivered CT-RBC retained shard groups")
	}
}
