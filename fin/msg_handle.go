package fin

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/pisa"
	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/replica"
)

func (n *Node) handle(m replica.Message) {
	if m.Kind == "raba" {
		var v pisa.Message
		if replica.Unpack(m.Body, &v) == nil {
			var ep, view uint64
			if _, err := fmt.Sscanf(v.Instance, "fin/%d/%d", &ep, &view); err == nil && v.Instance == fmt.Sprintf("fin/%d/%d", ep, view) && ep < uint64(n.Conf.Round) && view < 1024 {
				n.raba.Handle(m.Sender, v)
			}
		}
		return
	}
	if m.Epoch >= uint64(n.Conf.Round) {
		return
	}
	var b broadcast
	if replica.Unpack(m.Body, &b) != nil || b.Proposer >= uint64(n.NodeNum) {
		return
	}
	s := n.at(m.Epoch)
	switch m.Kind {
	case "ct":
		n.ct(m, s, b)
	case "wr":
		n.wr(m, s, b)
	case "wr-rep":
		if b.Proposer == n.Index {
			s.replies[m.Sender] = true
		}
	}
}

func (n *Node) ct(m replica.Message, s *epoch, b broadcast) {
	r := s.rbc[b.Proposer]
	if r == nil {
		r = &reliable{groups: map[string]*group{}}
		s.rbc[b.Proposer] = r
	}
	if r.delivered {
		return
	}
	if len(b.Root) != 64 || b.Size <= 0 || b.Size > n.BatchSize*(n.TxSize+16)*3+65536 {
		return
	}
	key := b.Root + "/" + strconv.Itoa(b.Size)
	g := r.groups[key]
	if g == nil {
		if len(r.groups) >= n.NodeNum {
			return
		}
		g = newGroup(b.Root, b.Size, n.NodeNum)
		r.groups[key] = g
	}
	if b.Phase == "val" || b.Phase == "echo" {
		if b.Index < 0 || b.Index >= n.NodeNum || len(b.Shard) == 0 {
			return
		}
		if b.Phase == "val" && (m.Sender != n.ClusterName[b.Proposer] || b.Index != int(n.Index)) {
			return
		}
		if b.Phase == "echo" && n.ClusterIndex[m.Sender] != uint64(b.Index) {
			return
		}
		root, err := hex.DecodeString(b.Root)
		if err != nil {
			return
		}
		tree, err := utils.BuildMerkleTree([][]byte{b.Shard})
		if err != nil || len(b.Branch) == 0 || !bytes.Equal(tree[1], b.Branch[0]) {
			return
		}
		computed, err := utils.RootFromMerkleBranch(b.Branch, b.Index)
		if err != nil || !bytes.Equal(computed, root) {
			return
		}
		if b.Phase == "val" {
			if !r.echoSent {
				r.echoSent = true
				b.Phase = "echo"
				n.Broadcast(replica.Message{Kind: "ct", Epoch: m.Epoch, Body: replica.Pack(b)})
			}
			return
		}
		if !g.echoes[m.Sender] {
			g.echoes[m.Sender] = true
			g.shards[b.Index] = b.Shard
		}
	} else if b.Phase == "ready" {
		g.ready[m.Sender] = true
	} else {
		return
	}
	if !r.readySent && (len(g.echoes) >= n.QuorumNum || len(g.ready) >= n.GetFaultyNum()+1) {
		r.readySent = true
		n.Broadcast(replica.Message{Kind: "ct", Epoch: m.Epoch, Body: replica.Pack(broadcast{Proposer: b.Proposer, Phase: "ready", Root: g.root, Size: g.size})})
	}
	k := n.NodeNum - 2*n.GetFaultyNum()
	if len(g.ready) < n.QuorumNum || len(g.echoes) < k {
		return
	}
	shards := append([][]byte(nil), g.shards...)
	data, err := utils.Decode(shards, k, n.NodeNum-k, g.size)
	if err != nil {
		return
	}
	tree, err := utils.BuildMerkleTree(shards)
	if err != nil || hex.EncodeToString(tree[1]) != g.root {
		return
	}
	var block base.Block
	if replica.Unpack(data, &block) != nil || !n.PayloadValid(&block) || block.ProposerID != b.Proposer || block.Epoch != m.Epoch {
		return
	}
	r.delivered = true
	s.payload[b.Proposer] = &block
	s.certified[b.Proposer] = time.Now().UnixNano()
	g.shards = nil
	n.Count("ct_deliveries", 1)
	for p, w := range s.wrbc {
		if len(w.value) > 0 && !w.echoSent {
			n.tryEcho(m.Epoch, s, p, w)
		}
	}
}

func (n *Node) validBitmap(s *epoch, v []bool) bool {
	if len(v) != n.NodeNum {
		return false
	}
	count := 0
	for i, b := range v {
		if b {
			count++
			if s.payload[uint64(i)] == nil {
				return false
			}
		}
	}
	return count >= n.QuorumNum
}

func (n *Node) wr(m replica.Message, s *epoch, b broadcast) {
	w := n.weakAt(s, b.Proposer)
	if b.Phase == "send" {
		if m.Sender != n.ClusterName[b.Proposer] || len(w.value) > 0 || len(b.Bitmap) != n.NodeNum {
			return
		}
		w.value = b.Bitmap
		n.tryEcho(m.Epoch, s, b.Proposer, w)
		return
	}
	if b.Phase == "value" {
		if len(b.Bitmap) == n.NodeNum && replica.Hash(b.Bitmap) == w.output && n.validBitmap(s, b.Bitmap) {
			w.value = b.Bitmap
			w.digest = w.output
		}
		return
	}
	if b.Phase != "echo" && b.Phase != "ready" || len(b.Root) != 64 {
		return
	}
	g := w.groups[b.Root]
	if g == nil {
		if len(w.groups) >= n.NodeNum {
			return
		}
		g = newGroup(b.Root, 0, n.NodeNum)
		w.groups[b.Root] = g
	}
	if b.Phase == "echo" {
		g.echoes[m.Sender] = true
	} else {
		g.ready[m.Sender] = true
	}
	if !w.readySent && (len(g.echoes) >= n.QuorumNum || len(g.ready) >= n.GetFaultyNum()+1) {
		w.readySent = true
		n.Broadcast(replica.Message{Kind: "wr", Epoch: m.Epoch, Body: replica.Pack(broadcast{Proposer: b.Proposer, Phase: "ready", Root: b.Root})})
	}
	if w.output == "" && len(g.ready) >= n.QuorumNum {
		w.output = b.Root
		if len(w.value) > 0 && replica.Hash(w.value) != w.output {
			w.value = nil
		}
		n.Send(n.ClusterName[b.Proposer], replica.Message{Kind: "wr-rep", Epoch: m.Epoch, Body: replica.Pack(broadcast{Proposer: b.Proposer})})
		n.Count("wr_deliveries", 1)
	}
}
