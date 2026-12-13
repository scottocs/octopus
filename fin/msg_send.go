package fin

import (
	"encoding/hex"

	"github.com/scottocs/octopus/broadcast_primitive/pisa"
	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/common/replica"
)

func (n *Node) begin() {
	if n.epoch >= uint64(n.Conf.Round) {
		return
	}
	b := n.Payload(n.epoch)
	data := replica.Pack(b)
	k := n.NodeNum - 2*n.GetFaultyNum()
	shards, err := utils.Encode(data, k, n.NodeNum-k)
	if err != nil {
		panic(err)
	}
	tree, err := utils.BuildMerkleTree(shards)
	if err != nil {
		panic(err)
	}
	for i := 0; i < n.NodeNum; i++ {
		branch, err := utils.GetMerkleBranch(tree, i)
		if err != nil {
			panic(err)
		}
		n.Send(n.ClusterName[uint64(i)], replica.Message{Kind: "ct", Epoch: n.epoch, Body: replica.Pack(broadcast{Proposer: n.Index, Phase: "val", Root: hex.EncodeToString(tree[1]), Size: len(data), Index: i, Shard: shards[i], Branch: branch})})
	}
}

func (n *Node) tryEcho(ep uint64, s *epoch, p uint64, w *weak) {
	if w.echoSent || !n.validBitmap(s, w.value) {
		return
	}
	w.echoSent = true
	w.digest = replica.Hash(w.value)
	n.Broadcast(replica.Message{Kind: "wr", Epoch: ep, Body: replica.Pack(broadcast{Proposer: p, Phase: "echo", Root: w.digest})})
}

func (h rabaHost) Broadcast(m pisa.Message) {
	h.n.Broadcast(replica.Message{Kind: "raba", Body: replica.Pack(m)})
}
