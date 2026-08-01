package aleabft

import (
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/utils"
)

func TestMissingBlockPlaceholderCanBeDeliveredAndAdvancesQueue(t *testing.T) {
	node := &Node{
		BaseNode: &base.BaseNode{
			Name:        "node0",
			NodeNum:     4,
			Logger:      hclog.NewNullLogger(),
			ClusterName: map[uint64]string{2: "node2"},
		},
		stats:    base.NewStatistics(),
		queues:   NewQueueManager(4, 8),
		recovery: make(map[string]FillerMsg),
	}

	proposerID := uint64(2)
	slot := uint64(0)
	value, ok := node.enqueueMissingBlockPlaceholder(proposerID, slot)
	if !ok {
		t.Fatal("expected placeholder enqueue to succeed")
	}

	var block base.Block
	if err := utils.Decode(value, &block); err != nil {
		t.Fatalf("decode placeholder: %v", err)
	}
	if block.Proposer != "node2" || block.ProposerID != proposerID || block.Epoch != slot {
		t.Fatalf("unexpected placeholder identity: %+v", block)
	}
	if block.BlockStatus != base.BlockStatusReceived {
		t.Fatalf("placeholder status = %d, want received", block.BlockStatus)
	}

	dataSN := slot*uint64(node.NodeNum) + proposerID
	node.stats.SetAgreementStartTime(dataSN, time.Now().UnixNano())
	if !node.queues.MarkHeadRemoved(proposerID) {
		t.Fatal("placeholder should make the decided head removable")
	}
	node.queues.DequeueEverywhere(value)
	node.stats.SetFinalCommitTime(dataSN, time.Now().UnixNano())

	if got := node.queues.HeadSlot(proposerID); got != slot+1 {
		t.Fatalf("queue head = %d, want %d", got, slot+1)
	}
	if got := node.queues.GetPendingSize(proposerID); got != 0 {
		t.Fatalf("pending size = %d, want 0", got)
	}
	if !node.queues.IsDelivered(value) {
		t.Fatal("placeholder value should be globally marked delivered")
	}
	if node.stats.CommittedBlockCount() != 1 {
		t.Fatalf("committed count = %d, want 1", node.stats.CommittedBlockCount())
	}
}
