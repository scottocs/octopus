package octopus

import (
	"bytes"
	"encoding/hex"
	"sync"
	"testing"

	"octopus/broadcast_primitive/aba"
	"octopus/broadcast_primitive/cbc"
	"octopus/common/utils"
)

func proposalForTest(t testing.TB, n *Node, sn uint64, content string) (*Block, []byte) {
	t.Helper()
	pid := sn % uint64(n.NodeNum)
	block := &Block{Epoch: sn / uint64(n.NodeNum), ProposerID: pid, Proposer: n.ClusterName[pid], Timestamp: 42, Transactions: [][]byte{[]byte(content)}}
	data, err := encodeProposal(block)
	if err != nil {
		t.Fatal(err)
	}
	return block, data
}

func TestDecodedVALBoundAndCertifiedReplacement(t *testing.T) {
	n := newRowConsensusTestNode(4, 2)
	n.producerSpace = 1
	for sn := uint64(0); sn < 8; sn++ {
		block, data := proposalForTest(t, n, sn, "cached")
		n.rememberVALLocked(sn, block, data)
	}
	if len(n.decodedVALs) != 4 || len(n.rqcDigests) != 0 || len(n.pendingBlocks) != 0 {
		t.Fatal("VAL window unbounded or certified prematurely")
	}
	for _, sn := range []uint64{0, 4} {
		_, data := proposalForTest(t, n, sn, "actual")
		hash := utils.GenMsgHashSum(data)
		n.onCBCCertified(cbc.Certificate{Proposer: "node0", DataSN: sn, DataHash: hash, FinalSig: []byte{1}})
		wrong := n.decodedVALs[0].canonical
		n.installPayload(sn, wrong, hash, true)
		if hasRQCPayload(n.pendingBlocks[sn/4][0]) {
			t.Fatal("accepted stale bytes")
		}
		n.installPayload(sn, data, hash, true)
		if got := string(n.pendingBlocks[sn/4][0].Transactions[0]); got != "actual" {
			t.Fatalf("cache replaced certified data: %s", got)
		}
		if sn == 0 && n.decodedVALs[0].sn != 4 {
			t.Fatal("late install evicted newer window")
		}
	}
	if _, ok := n.decodedVALs[0]; ok {
		t.Fatal("consumed VAL retained")
	}
	block, raw := proposalForTest(t, n, 5, "dummy")
	n.rememberVALLocked(5, block, raw)
	n.onCBCDelivered(cbc.Decision{DataSN: 5, Proposer: "node1", Data: raw, DataHash: utils.GenMsgHashSum(raw), FinalSig: []byte{1}})
	n.markBlockAsDQC(5)
	if _, ok := n.payloads[5]; ok {
		t.Fatal("dummy retained cached payload")
	}
}

func TestCachedVALDeliveryAndRecovery(t *testing.T) {
	n := newRowConsensusTestNode(4, 2)
	b, raw := proposalForTest(t, n, 0, "normal")
	hash := utils.GenMsgHashSum(raw)
	n.rememberVALLocked(0, b, raw)
	n.onCBCCertified(cbc.Certificate{Proposer: "node0", DataHash: hash, FinalSig: []byte{1}})
	n.onABADecided(aba.Decision{Start: 0, End: 0, Value: true})
	if n.consumerView != 0 {
		t.Fatal("cache released slot before payload installation")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); n.installPayload(0, bytes.Clone(raw), hash, true) }()
	}
	wg.Wait()
	if n.consumerView != 1 || n.diagnostics.payloadRecoveries.Load() != 1 || len(n.orderedResolutions) != 1 || n.orderedResolutions[0].Hash != hex.EncodeToString(hash) {
		t.Fatal("wrong resolution count, digest or recovery accounting")
	}
	if &n.ledger.Blocks[0][0].Transactions[0][0] != &b.Transactions[0][0] {
		t.Fatal("cached VAL was decoded again")
	}
	if &n.payloads[0].data[0] != &raw[0] {
		t.Fatal("canonical bytes were rebuilt")
	}
	req := &PullRequestMsg{DataHash: hash}
	reply := n.pullReply(req)
	if reply == nil || !bytes.Equal(reply.BlockData, raw) {
		t.Fatal("missing committed bytes")
	}
	reply.BlockData[0] ^= 1
	if next := n.pullReply(req); next == nil || !bytes.Equal(next.BlockData, raw) {
		t.Fatal("PULL exposed mutable cache")
	}
}

func TestNoncanonicalProposalOrderAndArchive(t *testing.T) {
	n := newRowConsensusTestNode(4, 2)
	defer n.CloseArchive()
	n.payloadRetention = 1
	b, canonical := proposalForTest(t, n, 0, "tx")
	b.RQC = []byte{77}
	wire, err := encodeProposal(b)
	if err != nil {
		t.Fatal(err)
	}
	digest := utils.GenMsgHashSum(wire)
	n.onCBCDelivered(cbc.Decision{Proposer: "node0", Data: wire, DataHash: digest, FinalSig: []byte{1}})
	n.onABADecided(aba.Decision{Start: 0, End: 0, Value: true})
	if n.orderedResolutions[0].Hash != hex.EncodeToString(utils.GenMsgHashSum(canonical)) {
		t.Fatal("normalized order digest changed")
	}
	for sn := uint64(1); sn < 8; sn++ {
		n.markBlockAsDQC(sn)
	}
	n.FlushArchive()
	if _, ok := n.payloads[0]; ok || hasRQCPayload(n.ledger.Blocks[0][0]) {
		t.Fatal("payload survived spill")
	}
	if reply := n.pullReply(&PullRequestMsg{DataHash: digest}); reply == nil || !bytes.Equal(reply.BlockData, wire) {
		t.Fatal("archived bytes do not match the RQC")
	}
}

func TestIncrementalRQCCounts(t *testing.T) {
	n := newRowConsensusTestNode(4, 2)
	cert := func(sn uint64) {
		_, raw := proposalForTest(t, n, sn, "tx")
		c := cbc.Certificate{Proposer: n.ClusterName[sn%4], DataSN: sn, DataHash: utils.GenMsgHashSum(raw), FinalSig: []byte{1}}
		n.onCBCCertified(c)
		n.onCBCCertified(c)
	}
	cert(0)
	cert(1)
	if n.countReceivedRQCLocked(0) != 2 || n.lookaheadReadyLocked(0) {
		t.Fatal("counted a duplicate")
	}
	n.markBlockAsDQC(1)
	n.markBlockAsDQC(2)
	cert(2)
	if !n.lookaheadReadyLocked(0) || n.countReceivedRQCLocked(0) != 1 {
		t.Fatal("incorrect seen/pending counts on dummy")
	}
	_, raw := proposalForTest(t, n, 0, "tx")
	n.installPayload(0, raw, utils.GenMsgHashSum(raw), false)
	n.onABADecided(aba.Decision{Start: 0, End: 0, Value: true})
	cert(0)
	if n.consumerView != 3 || n.countReceivedRQCLocked(0) != 0 || n.rqcByColumn[0].seen != 3 {
		t.Fatal("delivery changed historical count or retained pending certificate")
	}
}
