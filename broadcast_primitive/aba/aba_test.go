package aba

import (
	"context"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/utils"
)

// ABA message type tags
const (
	abaBVALTag uint8 = iota
	abaAUXTag
	abaCONFTag
	abaDECIDETag
	abaCOINSHARETag
	abaINITTag
	abaFINISHTag
)

var abaMsgTypes = AbaMsgType{
	"BVAL":      abaBVALTag,
	"AUX":       abaAUXTag,
	"CONF":      abaCONFTag,
	"DECIDE":    abaDECIDETag,
	"COINSHARE": abaCOINSHARETag,
	"INIT":      abaINITTag,
	"FINISH":    abaFINISHTag,
}

var abaReflectTypes = map[uint8]reflect.Type{
	abaBVALTag:      reflect.TypeOf(BVALMsg{}),
	abaAUXTag:       reflect.TypeOf(AUXMsg{}),
	abaCONFTag:      reflect.TypeOf(CONFMsg{}),
	abaDECIDETag:    reflect.TypeOf(DECIDEMsg{}),
	abaCOINSHARETag: reflect.TypeOf(COINSHAREMsg{}),
	abaINITTag:      reflect.TypeOf(INITMsg{}),
	abaFINISHTag:    reflect.TypeOf(FINISHMsg{}),
}

// abaTestHarness extends TestHarness with ABA-specific functionality.
type abaTestHarness struct {
	*utils.TestHarness
	ABAs []*AsynchronousBinaryAgreement

	pendingMu        sync.Mutex
	pendingDecisions map[int][]Decision
}

// newABATestHarness creates a test harness configured for ABA tests.
func newABATestHarness(t *testing.T, n, f int) *abaTestHarness {
	t.Helper()

	cfg := utils.ConfigWithThreshold(n, f, utils.ThresholdNMinusF)
	th := utils.NewTestHarness(t, cfg, abaReflectTypes)

	h := &abaTestHarness{
		TestHarness:      th,
		ABAs:             make([]*AsynchronousBinaryAgreement, cfg.N),
		pendingDecisions: make(map[int][]Decision),
	}

	// Create ABA instances
	for i := 0; i < cfg.N; i++ {
		name := "node" + strconv.Itoa(i)
		abaName := "test-aba-" + name
		h.ABAs[i] = NewABA(
			name,
			abaName,
			h.Cluster.Addrs[i],
			h.Cluster.ClusterAddr,
			h.Cluster.ClusterPort,
			h.Cluster.Transports[i],
			abaMsgTypes,
			cfg.F, cfg.N, cfg.Threshold, cfg.LogLevel,
			h.Keys.PrivateKeys[i],
			h.Keys.TSPubKey,
			h.Keys.TSShares[i],
			true,
		)
	}

	return h
}

// startDispatcher starts a message dispatcher for the specified node.
func (h *abaTestHarness) startDispatcher(nodeIdx int) {
	ab := h.ABAs[nodeIdx]
	trans := h.Cluster.Transports[nodeIdx]

	handlers := map[uint8]func(interface{}){
		abaBVALTag: func(m interface{}) {
			if msg, ok := m.(BVALMsg); ok {
				ab.HandleBVALMsg(&msg)
			}
		},
		abaAUXTag: func(m interface{}) {
			if msg, ok := m.(AUXMsg); ok {
				ab.HandleAUXMsg(&msg)
			}
		},
		abaCONFTag: func(m interface{}) {
			if msg, ok := m.(CONFMsg); ok {
				ab.HandleCONFMsg(&msg)
			}
		},
		abaCOINSHARETag: func(m interface{}) {
			if msg, ok := m.(COINSHAREMsg); ok {
				ab.HandleCOINShare(&msg)
			}
		},
		abaDECIDETag: func(m interface{}) {
			if msg, ok := m.(DECIDEMsg); ok {
				ab.HandleDECIDE(&msg)
			}
		},
		abaINITTag: func(m interface{}) {
			if msg, ok := m.(INITMsg); ok {
				ab.HandleINITMsg(&msg)
			}
		},
		abaFINISHTag: func(m interface{}) {
			if msg, ok := m.(FINISHMsg); ok {
				ab.HandleFINISHMsg(&msg)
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
func (h *abaTestHarness) startDispatchersExcept(exclude ...int) {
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

// collectDecisions collects decisions from specified nodes.
func (h *abaTestHarness) collectDecisions(nodeIndices []int, instanceStart, instanceEnd uint64) []utils.TestResult {
	collector := utils.NewResultCollector(len(nodeIndices))

	for _, idx := range nodeIndices {
		go func(i int) {
			// First, see if a matching decision was buffered from a prior read.
			if d, ok := h.popPendingDecision(i, instanceStart, instanceEnd); ok {
				collector.ResultCh <- utils.TestResult{NodeIdx: i, Success: true, Value: d.Value}
				return
			}

			timer := time.NewTimer(h.Config.Timeout)
			defer func() {
				if !timer.Stop() {
					<-timer.C
				}
			}()

			for {
				select {
				case <-timer.C:
					collector.ResultCh <- utils.TestResult{NodeIdx: i, Success: false, Error: context.DeadlineExceeded}
					return
				case decision := <-h.ABAs[i].ReturnDecisionChan():
					if decision.Start == instanceStart && decision.End == instanceEnd {
						collector.ResultCh <- utils.TestResult{NodeIdx: i, Success: true, Value: decision.Value}
						return
					}
					// Decision for another instance; buffer it for future calls and keep waiting.
					h.storePendingDecision(i, decision)
				}
			}
		}(idx)
	}

	return collector.CollectAll(h.T, h.Config.Timeout)
}

// popPendingDecision returns and removes a buffered decision for the given node/instance, if present.
func (h *abaTestHarness) popPendingDecision(nodeIdx int, instanceStart, instanceEnd uint64) (Decision, bool) {
	h.pendingMu.Lock()
	defer h.pendingMu.Unlock()

	decisions := h.pendingDecisions[nodeIdx]
	for i, d := range decisions {
		if d.Start == instanceStart && d.End == instanceEnd {
			h.pendingDecisions[nodeIdx] = append(decisions[:i], decisions[i+1:]...)
			return d, true
		}
	}
	return Decision{}, false
}

// storePendingDecision buffers a decision that arrived earlier than needed.
func (h *abaTestHarness) storePendingDecision(nodeIdx int, d Decision) {
	h.pendingMu.Lock()
	h.pendingDecisions[nodeIdx] = append(h.pendingDecisions[nodeIdx], d)
	h.pendingMu.Unlock()
}

func TestABA4Nodes(t *testing.T) {
	// Test parameters
	const (
		n          = 4    // Total number of nodes
		f          = 1    // Maximum number of faulty nodes
		crashedIdx = 3    // Index of the crashed node
		proposal   = true // Proposal value for all correct nodes
	)

	// Focus: ABA with 3 correct nodes and 1 crashed node.
	// Expectation: all 3 correct nodes eventually decide the same bit.

	h := newABATestHarness(t, n, f)
	defer h.Cleanup()

	h.startDispatchersExcept(crashedIdx)

	// All correct nodes propose the same value
	activeNodes := utils.SkipNode(h.Config.N, crashedIdx)
	for _, idx := range activeNodes {
		h.ABAs[idx].Propose(0, 0, true)
	}

	// Collect and verify decisions
	results := h.collectDecisions(activeNodes, 0, 0)
	h.TestHarness.T.Helper()

	// Verify all succeeded
	for _, r := range results {
		if !r.Success {
			t.Fatalf("node %d did not decide within timeout: %v", r.NodeIdx, r.Error)
		}
	}

	// Verify consensus
	utils.VerifyConsensus(t, results, func(v interface{}) bool {
		return v.(bool)
	})
}

func TestABA4NodesParallel(t *testing.T) {
	// Test parameters
	const (
		n          = 4 // Total number of nodes
		f          = 1 // Maximum number of faulty nodes
		crashedIdx = 3 // Index of the crashed node
	)

	// Focus: Multiple parallel ABA instances with 3 correct nodes and 1 crashed node.
	// Expectation: all instances reach consensus among correct nodes.

	h := newABATestHarness(t, n, f)
	defer h.Cleanup()

	h.startDispatchersExcept(crashedIdx)

	activeNodes := utils.SkipNode(h.Config.N, crashedIdx)

	// Test cases: multiple parallel instances with different proposals
	testCases := []struct {
		instanceID uint64
		proposals  []bool // proposals for nodes 0, 1, 2
	}{
		{instanceID: 0, proposals: []bool{true, false, true}},
		{instanceID: 1, proposals: []bool{false, false, true}},
		{instanceID: 2, proposals: []bool{true, true, false}},
	}

	// Start all proposals
	for _, tc := range testCases {
		for i, nodeIdx := range activeNodes {
			h.ABAs[nodeIdx].Propose(tc.instanceID, tc.instanceID, tc.proposals[i])
		}
	}

	// Verify each instance reaches consensus
	for _, tc := range testCases {
		results := h.collectDecisions(activeNodes, tc.instanceID, tc.instanceID)

		for _, r := range results {
			if !r.Success {
				t.Fatalf("instance %d: node %d did not decide within timeout: %v",
					tc.instanceID, r.NodeIdx, r.Error)
			}
		}

		utils.VerifyConsensus(t, results, func(v interface{}) bool {
			return v.(bool)
		})

		t.Logf("Instance %d reached consensus", tc.instanceID)
	}
}
