package cbc

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"octopus/broadcast_primitive/utils"
)

// CBC message type tags
const (
	cbcVALTag uint8 = iota
	cbcECHOTag
	cbcFINALTag
)

var cbcMsgTypes = CbcMsgType{
	"VAL":   cbcVALTag,
	"ECHO":  cbcECHOTag,
	"FINAL": cbcFINALTag,
}

var cbcReflectTypes = map[uint8]reflect.Type{
	cbcVALTag:   reflect.TypeOf(VALMsg{}),
	cbcECHOTag:  reflect.TypeOf(ECHOMsg{}),
	cbcFINALTag: reflect.TypeOf(FINALMsg{}),
}

// cbcTestHarness extends TestHarness with CBC-specific functionality.
type cbcTestHarness struct {
	*utils.TestHarness
	CBCers []*ConsistentBroadcaster
}

// newCBCTestHarness creates a test harness configured for CBC tests.
func newCBCTestHarness(t *testing.T, n, f int) *cbcTestHarness {
	t.Helper()

	cfg := utils.ConfigWithThreshold(n, f, utils.ThresholdNMinusF)
	th := utils.NewTestHarness(t, cfg, cbcReflectTypes)

	h := &cbcTestHarness{
		TestHarness: th,
		CBCers:      make([]*ConsistentBroadcaster, cfg.N),
	}

	// Create CBC instances
	for i := 0; i < cfg.N; i++ {
		name := h.Cluster.NodeNames[i]
		cbcName := "test-cbc-" + name
		h.CBCers[i] = NewCBCer(
			name,
			cbcName,
			h.Cluster.Addrs[i],
			h.Cluster.ClusterAddr,
			h.Cluster.ClusterPort,
			h.Cluster.ClusterAddrWithIdx,
			cbcMsgTypes,
			h.Cluster.Transports[i],
			cfg.F, cfg.N, cfg.Threshold, cfg.LogLevel,
			h.Keys.TSPubKey,
			h.Keys.TSShares[i],
			true,
		)
	}

	return h
}

// startDispatcher starts a message dispatcher for the specified node.
func (h *cbcTestHarness) startDispatcher(nodeIdx int) {
	cbcer := h.CBCers[nodeIdx]
	trans := h.Cluster.Transports[nodeIdx]
	pri := h.Keys.PrivateKeys[nodeIdx]

	handlers := map[uint8]func(interface{}){
		cbcVALTag: func(m interface{}) {
			if msg, ok := m.(VALMsg); ok {
				_ = cbcer.HandleCBCValMsg(pri, &msg)
			}
		},
		cbcECHOTag: func(m interface{}) {
			if msg, ok := m.(ECHOMsg); ok {
				_ = cbcer.HandleCBCEchoMsg(pri, &msg)
			}
		},
		cbcFINALTag: func(m interface{}) {
			if msg, ok := m.(FINALMsg); ok {
				_ = cbcer.HandleCBCFinalMsg(pri, &msg)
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
func (h *cbcTestHarness) startDispatchersExcept(exclude ...int) {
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

// commitResult holds the result of a CBC commit.
type commitResult struct {
	DataSN uint64
	Data   []byte
}

// collectCommits collects commit messages from specified nodes.
func (h *cbcTestHarness) collectCommits(nodeIndices []int, expectedCount int) []utils.TestResult {
	collector := utils.NewResultCollector(expectedCount)

	for _, idx := range nodeIndices {
		go func(i int) {
			commitMsg, ok := utils.WaitForDecision(h.CBCers[i].ReturnDataChan(), h.Config.Timeout)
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
				Value:   commitResult{DataSN: commitMsg.DataSN, Data: commitMsg.Data},
			}
		}(idx)
	}

	return collector.CollectAll(h.T, h.Config.Timeout)
}

// collectMultipleCommits collects multiple commit messages from each node.
func (h *cbcTestHarness) collectMultipleCommits(nodeIndices []int, commitsPerNode int) []utils.TestResult {
	totalExpected := len(nodeIndices) * commitsPerNode
	collector := utils.NewResultCollector(totalExpected)

	for _, idx := range nodeIndices {
		go func(i int) {
			for c := 0; c < commitsPerNode; c++ {
				commitMsg, ok := utils.WaitForDecision(h.CBCers[i].ReturnDataChan(), h.Config.Timeout)
				if !ok {
					collector.ResultCh <- utils.TestResult{
						NodeIdx: i,
						Success: false,
						Error:   context.DeadlineExceeded,
					}
					continue
				}
				collector.ResultCh <- utils.TestResult{
					NodeIdx: i,
					Success: true,
					Value:   commitResult{DataSN: commitMsg.DataSN, Data: commitMsg.Data},
				}
			}
		}(idx)
	}

	return collector.CollectAll(h.T, h.Config.Timeout)
}

func TestCBC4Nodes(t *testing.T) {
	// Test parameters
	const (
		n          = 4 // Total number of nodes
		f          = 1 // Maximum number of faulty nodes
		crashedIdx = 3 // Index of the crashed node
		proposer   = 0 // Proposer node index
		dataSN     = 0 // Data sequence number
	)

	// Focus: CBC with 3 correct nodes and 1 crashed node.
	// Expectation: all 3 correct nodes eventually deliver the proposer's message.

	h := newCBCTestHarness(t, n, f)
	defer h.Cleanup()

	h.startDispatchersExcept(crashedIdx)

	// Proposer broadcasts
	data := []byte("hello consistent broadcast")

	if err := h.CBCers[proposer].BroadcastVALMsg(h.Keys.PrivateKeys[proposer], dataSN, data); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}

	// Collect commits from active nodes
	activeNodes := utils.SkipNode(h.Config.N, crashedIdx)
	results := h.collectCommits(activeNodes, len(activeNodes))

	// Verify all succeeded with correct data
	for _, r := range results {
		if !r.Success {
			t.Fatalf("node %d did not commit within timeout: %v", r.NodeIdx, r.Error)
		}
		cr := r.Value.(commitResult)
		if !bytes.Equal(cr.Data, data) {
			t.Fatalf("node %d committed wrong data", r.NodeIdx)
		}
	}
}

func TestCBC4NodesParallel(t *testing.T) {
	// Test parameters
	const (
		n          = 4 // Total number of nodes
		f          = 1 // Maximum number of faulty nodes
		crashedIdx = 3 // Index of the crashed node
	)

	// Focus: Multiple parallel CBC broadcasts with 3 correct nodes and 1 crashed node.
	// Expectation: all broadcasts are delivered to all correct nodes.

	h := newCBCTestHarness(t, n, f)
	defer h.Cleanup()

	h.startDispatchersExcept(crashedIdx)

	activeNodes := utils.SkipNode(h.Config.N, crashedIdx)

	// Test cases: multiple parallel broadcasts
	broadcasts := []struct {
		proposer int
		dataSN   uint64
		data     []byte
	}{
		{proposer: 0, dataSN: 0, data: []byte("hello consistent broadcast")},
		{proposer: 1, dataSN: 1, data: []byte("second message for consistent broadcast")},
		{proposer: 2, dataSN: 2, data: []byte("third message for consistent broadcast")},
	}

	// Start all broadcasts
	for _, b := range broadcasts {
		if err := h.CBCers[b.proposer].BroadcastVALMsg(h.Keys.PrivateKeys[b.proposer], b.dataSN, b.data); err != nil {
			t.Fatalf("BroadcastVALMsg failed for proposer %d: %v", b.proposer, err)
		}
	}

	// Collect all commits
	results := h.collectMultipleCommits(activeNodes, len(broadcasts))

	// Build expected data map
	expectedData := make(map[uint64][]byte)
	for _, b := range broadcasts {
		expectedData[b.dataSN] = b.data
	}

	// Verify all results
	for _, r := range results {
		if !r.Success {
			t.Fatalf("node %d did not commit within timeout: %v", r.NodeIdx, r.Error)
		}
		cr := r.Value.(commitResult)
		expected, ok := expectedData[cr.DataSN]
		if !ok {
			t.Fatalf("unexpected DataSN %d", cr.DataSN)
		}
		if !bytes.Equal(cr.Data, expected) {
			t.Fatalf("node %d committed wrong data for DataSN %d", r.NodeIdx, cr.DataSN)
		}
	}

	t.Logf("All %d broadcasts delivered successfully", len(broadcasts))
}

func TestCBCReleaseDropsStateAndRejectsLateMessages(t *testing.T) {
	const dataSN = uint64(17)
	c := NewCBCer(
		"node0", "Octopus-r4-cbc-node0", "", nil, nil, nil, nil, nil,
		1, 4, 3, 3, nil, nil, false,
	)

	c.lock.Lock()
	c.ensureMaps(dataSN, "node0")
	c.echoSigs[dataSN]["node0"] = [][]byte{{1, 2, 3}}
	c.echoFromSender[dataSN]["node0"]["node1"] = true
	c.valCache[dataSN]["node0"] = newCachedVAL([]byte("payload"))
	c.finalSent[dataSN]["node0"] = true
	c.certified[dataSN]["node0"] = true
	c.delivered[dataSN]["node0"] = true
	c.pendingFinal[dataSN]["node0"] = &FINALMsg{DataSN: dataSN}
	c.lock.Unlock()

	c.Release(dataSN)

	c.lock.Lock()
	if !c.released[dataSN] {
		t.Fatal("release tombstone was not retained")
	}
	if _, ok := c.echoSigs[dataSN]; ok {
		t.Fatal("echo signatures survived release")
	}
	if _, ok := c.echoFromSender[dataSN]; ok {
		t.Fatal("echo sender set survived release")
	}
	if _, ok := c.valCache[dataSN]; ok {
		t.Fatal("payload cache survived release")
	}
	if _, ok := c.finalSent[dataSN]; ok {
		t.Fatal("FINAL state survived release")
	}
	if _, ok := c.certified[dataSN]; ok {
		t.Fatal("certificate state survived release")
	}
	if _, ok := c.delivered[dataSN]; ok {
		t.Fatal("delivery state survived release")
	}
	if _, ok := c.pendingFinal[dataSN]; ok {
		t.Fatal("pending FINAL survived release")
	}
	c.lock.Unlock()

	lateVAL := &VALMsg{Cbcname: c.cbcName, Proposer: "node0", DataSN: dataSN, Data: []byte("late")}
	if err := c.HandleCBCValMsg(nil, lateVAL); err != nil {
		t.Fatalf("late VAL returned error: %v", err)
	}
	lateFINAL := &FINALMsg{
		Cbcname:  c.cbcName,
		Sender:   "node0",
		Proposer: "node0",
		DataSN:   dataSN,
		DataHash: utils.GenMsgHashSum([]byte("late")),
		FinalSig: []byte("dummy"),
	}
	if err := c.HandleCBCFinalMsg(nil, lateFINAL); err != nil {
		t.Fatalf("late FINAL returned error: %v", err)
	}

	c.lock.Lock()
	defer c.lock.Unlock()
	if _, ok := c.valCache[dataSN]; ok {
		t.Fatal("late VAL recreated released payload state")
	}
	if _, ok := c.pendingFinal[dataSN]; ok {
		t.Fatal("late FINAL recreated released state")
	}
}

func TestCBCFinalEmitsCertificateBeforeMatchingPayload(t *testing.T) {
	const dataSN = uint64(9)
	payload := []byte("certified payload")
	c := NewCBCer(
		"node1", "Octopus-r2-cbc-node1", "", nil, nil, nil, nil, nil,
		1, 4, 3, 3, nil, nil, false,
	)
	final := &FINALMsg{
		Cbcname:  c.cbcName,
		Sender:   "node0",
		Proposer: "node0",
		DataSN:   dataSN,
		DataHash: utils.GenMsgHashSum(payload),
		FinalSig: []byte("dummy"),
	}
	if err := c.HandleCBCFinalMsg(nil, final); err != nil {
		t.Fatalf("handle FINAL before VAL: %v", err)
	}
	select {
	case cert := <-c.ReturnCertificateChan():
		if cert.DataSN != dataSN || !bytes.Equal(cert.DataHash, final.DataHash) {
			t.Fatalf("unexpected certificate: %+v", cert)
		}
	default:
		t.Fatal("certificate was not emitted before the payload")
	}
	select {
	case <-c.ReturnDataChan():
		t.Fatal("payload was delivered before VAL arrived")
	default:
	}

	c.lock.Lock()
	c.ensureMaps(dataSN, "node0")
	c.valCache[dataSN]["node0"] = newCachedVAL(payload)
	c.lock.Unlock()
	if err := c.HandleCBCFinalMsg(nil, final); err != nil {
		t.Fatalf("handle FINAL after VAL: %v", err)
	}
	select {
	case decision := <-c.ReturnDataChan():
		if !bytes.Equal(decision.Data, payload) {
			t.Fatalf("delivered payload = %q, want %q", decision.Data, payload)
		}
	default:
		t.Fatal("matching payload was not delivered")
	}
}
