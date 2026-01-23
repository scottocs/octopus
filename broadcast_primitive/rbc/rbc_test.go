package rbc

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/scottocs/octopus/broadcast_primitive/utils"
)

// RBC message type tags
const (
	rbcVALTag uint8 = iota
	rbcECHOTag
	rbcREADYTag
)

var rbcMsgTypes = RbcMsgType{
	"VAL":   rbcVALTag,
	"ECHO":  rbcECHOTag,
	"READY": rbcREADYTag,
}

var rbcReflectTypes = map[uint8]reflect.Type{
	rbcVALTag:   reflect.TypeOf(VALMsg{}),
	rbcECHOTag:  reflect.TypeOf(ECHOMsg{}),
	rbcREADYTag: reflect.TypeOf(READYMsg{}),
}

// rbcTestHarness extends TestHarness with RBC-specific functionality.
type rbcTestHarness struct {
	*utils.TestHarness
	RBCers    []*ReliableBroadcaster
	NameToIdx map[string]uint8
	AddrToIdx map[string]uint8
}

// newRBCTestHarness creates a test harness configured for RBC tests.
func newRBCTestHarness(t *testing.T, n, f int) *rbcTestHarness {
	t.Helper()

	cfg := utils.ConfigWithThreshold(n, f, utils.ThresholdNMinusF)
	th := utils.NewTestHarness(t, cfg, rbcReflectTypes)

	h := &rbcTestHarness{
		TestHarness: th,
		RBCers:      make([]*ReliableBroadcaster, cfg.N),
		NameToIdx:   make(map[string]uint8, cfg.N),
		AddrToIdx:   make(map[string]uint8, cfg.N),
	}

	// Build name and address to index mappings
	for i := 0; i < cfg.N; i++ {
		name := h.Cluster.NodeNames[i]
		h.NameToIdx[name] = uint8(i)
		h.AddrToIdx[h.Cluster.Addrs[i]] = uint8(i)
	}

	// Create RBC instances
	for i := 0; i < cfg.N; i++ {
		name := h.Cluster.NodeNames[i]
		rbcName := "test-rbc-" + name
		h.RBCers[i] = NewRBCer(
			name,
			rbcName,
			h.Cluster.Addrs[i],
			h.AddrToIdx,
			rbcMsgTypes,
			h.Cluster.Transports[i],
			cfg.F, cfg.N,
			cfg.LogLevel,
		)
	}

	return h
}

// startDispatcher starts a message dispatcher for the specified node.
func (h *rbcTestHarness) startDispatcher(nodeIdx int) {
	rbcer := h.RBCers[nodeIdx]
	trans := h.Cluster.Transports[nodeIdx]
	pri := h.Keys.PrivateKeys[nodeIdx]
	nameToIdx := h.NameToIdx

	handlers := map[uint8]func(interface{}){
		rbcVALTag: func(m interface{}) {
			if msg, ok := m.(VALMsg); ok {
				_ = rbcer.HandleRBCValMsg(pri, &msg)
			}
		},
		rbcECHOTag: func(m interface{}) {
			if msg, ok := m.(ECHOMsg); ok {
				idx := int(nameToIdx[msg.Sender])
				_ = rbcer.HandleRBCEchoMsg(pri, idx, &msg)
			}
		},
		rbcREADYTag: func(m interface{}) {
			if msg, ok := m.(READYMsg); ok {
				_ = rbcer.HandleRBCReadyMsg(pri, &msg)
			}
		},
	}

	utils.StartGenericDispatcher(utils.DispatcherConfig{
		Ctx:       h.Ctx,
		Transport: trans,
		Handlers:  handlers,
	})
}

// startDispatchersExcept starts dispatchers for all nodes except the specified ones.
func (h *rbcTestHarness) startDispatchersExcept(exclude ...int) {
	excludeSet := make(map[int]bool)
	for _, idx := range exclude {
		excludeSet[idx] = true
	}

	for i := 0; i < h.Config.N; i++ {
		if !excludeSet[i] {
			h.startDispatcher(i)
		}
	}
}

// collectCommits collects commit messages from specified nodes.
func (h *rbcTestHarness) collectCommits(nodeIndices []int) []utils.TestResult {
	collector := utils.NewResultCollector(len(nodeIndices))

	for _, idx := range nodeIndices {
		go func(i int) {
			data, ok := utils.WaitForDecision(h.RBCers[i].ReturnDataChan(), h.Config.Timeout)
			if !ok {
				collector.ResultCh <- utils.TestResult{
					NodeIdx: i,
					Success: false,
					Error:   context.DeadlineExceeded,
				}
				return
			}
			collector.ResultCh <- utils.TestResult{
				NodeIdx: i,
				Success: true,
				Value:   data,
			}
		}(idx)
	}

	return collector.CollectAll(h.T, h.Config.Timeout)
}

func TestRBC4Nodes(t *testing.T) {
	// Test parameters
	const (
		n          = 4 // Total number of nodes
		f          = 1 // Maximum number of faulty nodes
		proposer   = 0 // Proposer node index
		crashedIdx = 3 // Index of crashed node
		dataSN     = 1 // Data sequence number
	)
	var data = []byte("hello reliable broadcast") // Data to broadcast

	// Focus: ReliableBroadcast with 3 correct nodes and 1 crashed node.
	// Expectation: all 3 correct nodes eventually commit the proposer message.

	h := newRBCTestHarness(t, n, f)
	defer h.Cleanup()

	h.startDispatchersExcept(crashedIdx)

	// Proposer broadcasts

	if err := h.RBCers[proposer].BroadcastVALMsg(h.Keys.PrivateKeys[proposer], dataSN, data); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}

	// Collect commits from active nodes
	activeNodes := utils.SkipNode(h.Config.N, crashedIdx)
	results := h.collectCommits(activeNodes)

	// Verify all succeeded with correct data
	for _, r := range results {
		if !r.Success {
			t.Fatalf("node %d did not commit within timeout: %v", r.NodeIdx, r.Error)
		}
		committedData := r.Value.([]byte)
		if !bytes.Equal(committedData, data) {
			t.Fatalf("node %d committed wrong data", r.NodeIdx)
		}
	}

	t.Log("All correct nodes committed the broadcast message")
}

func TestRBC4NodesAllCorrect(t *testing.T) {
	// Test parameters
	const (
		n        = 4 // Total number of nodes
		f        = 1 // Maximum number of faulty nodes
		proposer = 0 // Proposer node index
		dataSN   = 1 // Data sequence number
	)
	var data = []byte("hello reliable broadcast") // Data to broadcast

	// Focus: ReliableBroadcast with all 4 nodes correct.
	// Expectation: all 4 nodes eventually commit the proposer message.

	h := newRBCTestHarness(t, n, f)
	defer h.Cleanup()

	// Start all dispatchers
	for i := 0; i < h.Config.N; i++ {
		h.startDispatcher(i)
	}

	// Proposer broadcasts
	data = []byte("hello reliable broadcast - all correct")

	if err := h.RBCers[proposer].BroadcastVALMsg(h.Keys.PrivateKeys[proposer], dataSN, data); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}

	// Collect commits from all nodes
	allNodes := utils.AllNodes(h.Config.N)
	results := h.collectCommits(allNodes)

	// Verify all succeeded with correct data
	for _, r := range results {
		if !r.Success {
			t.Fatalf("node %d did not commit within timeout: %v", r.NodeIdx, r.Error)
		}
		committedData := r.Value.([]byte)
		if !bytes.Equal(committedData, data) {
			t.Fatalf("node %d committed wrong data", r.NodeIdx)
		}
	}

	t.Log("All nodes committed the broadcast message")
}
