package aba

import (
	"context"
	"crypto/ed25519"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/pairing/bn256"
	"go.dedis.ch/kyber/v3/sign/tbls"
)

func TestFastPathUsesCoreQuorumForNonThreeFPlusOneCommittee(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a := NewABA(
		"node0", "threshold-test-node0", "",
		map[string]string{}, map[string]int{}, nil, abaMsgTypes,
		2, 8, 6, 0, privateKey, nil, nil, false,
	)
	id := ABAInstanceID{Start: 0, End: 7}
	for sender := 0; sender < 5; sender++ {
		a.HandleINITMsg(&INITMsg{
			Abaname: "threshold-test-node" + strconv.Itoa(sender),
			Sender:  "node" + strconv.Itoa(sender),
			Start:   id.Start,
			End:     id.End,
			Value:   true,
		})
	}
	if a.fastDecided[id] {
		t.Fatal("fast path accepted 2f+1=5 inputs; want unified q=n-f=6")
	}
	a.HandleINITMsg(&INITMsg{
		Abaname: "threshold-test-node5",
		Sender:  "node5",
		Start:   id.Start,
		End:     id.End,
		Value:   true,
	})
	if !a.fastDecided[id] {
		t.Fatal("fast path did not accept unified q=n-f=6 inputs")
	}

	for sender := 0; sender < 5; sender++ {
		a.HandleFINISHMsg(&FINISHMsg{
			Abaname: "threshold-test-node" + strconv.Itoa(sender),
			Sender:  "node" + strconv.Itoa(sender),
			Start:   id.Start,
			End:     id.End,
			Value:   true,
		})
	}
	if a.decided[id] {
		t.Fatal("FINISH fast path accepted 2f+1=5 messages; want unified q=n-f=6")
	}
	a.HandleFINISHMsg(&FINISHMsg{
		Abaname: "threshold-test-node5",
		Sender:  "node5",
		Start:   id.Start,
		End:     id.End,
		Value:   true,
	})
	if !a.decided[id] {
		t.Fatal("FINISH fast path did not accept unified q=n-f=6 messages")
	}
}

func TestFinishFastPathRequiresMatchingQuorum(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a := NewABA(
		"node0", "finish-value-test-node0", "",
		map[string]string{}, map[string]int{}, nil, abaMsgTypes,
		2, 8, 6, 0, privateKey, nil, nil, false,
	)
	id := ABAInstanceID{Start: 8, End: 15}
	for sender := 0; sender < 5; sender++ {
		a.HandleFINISHMsg(&FINISHMsg{
			Abaname: "finish-value-test-node" + strconv.Itoa(sender),
			Sender:  "node" + strconv.Itoa(sender),
			Start:   id.Start,
			End:     id.End,
			Value:   true,
		})
	}
	a.HandleFINISHMsg(&FINISHMsg{
		Abaname: "finish-value-test-node5",
		Sender:  "node5",
		Start:   id.Start,
		End:     id.End,
		Value:   false,
	})
	if a.decided[id] {
		t.Fatal("mixed FINISH values formed a quorum")
	}
	a.HandleFINISHMsg(&FINISHMsg{
		Abaname: "finish-value-test-node6",
		Sender:  "node6",
		Start:   id.Start,
		End:     id.End,
		Value:   true,
	})
	if !a.decided[id] {
		t.Fatal("matching q=n-f FINISH values did not form a quorum")
	}
}

func newPendingMessageTestABA(t *testing.T, name string) *AsynchronousBinaryAgreement {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return NewABA(
		"node0", name+"-node0", "",
		map[string]string{}, map[string]int{}, nil, abaMsgTypes,
		1, 4, 3, 0, privateKey, nil, nil, false,
	)
}

func TestEarlyAUXMessagesAreReplayedAfterBinValueArrives(t *testing.T) {
	a := newPendingMessageTestABA(t, "pending-aux-test")
	id := ABAInstanceID{Start: 20, End: 23}

	for sender := 0; sender < 3; sender++ {
		a.HandleAUXMsg(&AUXMsg{
			Abaname: "pending-aux-test-node" + strconv.Itoa(sender),
			Sender:  "node" + strconv.Itoa(sender),
			Start:   id.Start,
			End:     id.End,
			Round:   0,
			Value:   true,
		})
	}
	if got := len(a.pendingAUX[id][0]); got != 3 {
		t.Fatalf("pending AUX messages = %d, want 3", got)
	}
	if got := len(a.auxFromSender[id][0]); got != 0 {
		t.Fatalf("early AUX messages counted before bin delivery: %d", got)
	}

	for sender := 0; sender < 3; sender++ {
		a.HandleBVALMsg(&BVALMsg{
			Abaname: "pending-aux-test-node" + strconv.Itoa(sender),
			Sender:  "node" + strconv.Itoa(sender),
			Start:   id.Start,
			End:     id.End,
			Round:   0,
			Value:   true,
		})
	}

	if got := len(a.pendingAUX[id][0]); got != 0 {
		t.Fatalf("pending AUX messages after bin delivery = %d, want 0", got)
	}
	if got := len(a.auxFromSender[id][0]); got != 3 {
		t.Fatalf("replayed AUX senders = %d, want 3", got)
	}
	if !a.confSent[id][0] {
		t.Fatal("AUX quorum did not advance to CONF after replay")
	}
}

func TestEarlyCONFMessagesAreReplayedAfterBinValueArrives(t *testing.T) {
	a := newPendingMessageTestABA(t, "pending-conf-test")
	id := ABAInstanceID{Start: 24, End: 27}

	for sender := 0; sender < 3; sender++ {
		a.HandleCONFMsg(&CONFMsg{
			Abaname: "pending-conf-test-node" + strconv.Itoa(sender),
			Sender:  "node" + strconv.Itoa(sender),
			Start:   id.Start,
			End:     id.End,
			Round:   0,
			Values:  []bool{true},
		})
	}
	if got := len(a.pendingCONF[id][0]); got != 3 {
		t.Fatalf("pending CONF messages = %d, want 3", got)
	}
	if got := len(a.confFromSender[id][0]); got != 0 {
		t.Fatalf("early CONF messages counted before bin delivery: %d", got)
	}

	for sender := 0; sender < 3; sender++ {
		a.HandleBVALMsg(&BVALMsg{
			Abaname: "pending-conf-test-node" + strconv.Itoa(sender),
			Sender:  "node" + strconv.Itoa(sender),
			Start:   id.Start,
			End:     id.End,
			Round:   0,
			Value:   true,
		})
	}

	if got := len(a.pendingCONF[id][0]); got != 0 {
		t.Fatalf("pending CONF messages after bin delivery = %d, want 0", got)
	}
	if got := len(a.confFromSender[id][0]); got != 3 {
		t.Fatalf("replayed CONF senders = %d, want 3", got)
	}
}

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

func TestABAReleaseDropsStateAndRejectsLateMessages(t *testing.T) {
	a := NewABA(
		"node0", "Octopus-r0-aba-node0", "", nil, nil, nil, nil,
		1, 4, 3, 3, nil, nil, nil, false,
	)
	id := ABAInstanceID{Start: 8, End: 15}

	a.lock.Lock()
	a.round[id] = 2
	a.est[id] = true
	a.decided[id] = true
	a.ensureInstanceRound(id, 2)
	a.initFrom[id]["node0"] = true
	a.initValues[id][true] = 1
	a.initSent[id] = true
	a.finishFrom[id]["node0"] = true
	a.finishSent[id] = true
	a.finishValue[id] = true
	a.fastDecided[id] = true
	a.bvalFrom[id][2][true]["node0"] = true
	a.bvalSent[id][2][true] = true
	a.binValues[id][2][true] = true
	a.auxFromSender[id][2]["node0"] = true
	a.auxValues[id][2][true] = true
	a.auxSent[id][2] = true
	a.pendingAUX[id][2]["node1"] = AUXMsg{Sender: "node1", Value: true}
	a.confFromSender[id][2]["node0"] = true
	a.confValues[id][2][true] = true
	a.confSent[id][2] = true
	a.pendingCONF[id][2]["node1"] = CONFMsg{Sender: "node1", Values: []bool{true}}
	a.coinBit[id][2] = 1
	a.coinReady[id][2] = true
	a.lock.Unlock()

	a.ReleaseInstance(id.Start, id.End)

	assertReleased := func() {
		t.Helper()
		a.lock.Lock()
		defer a.lock.Unlock()
		if !a.released[id] {
			t.Fatal("release tombstone was not retained")
		}
		if len(a.round) != 0 || len(a.est) != 0 || len(a.decided) != 0 || len(a.decisionOnce) != 0 ||
			len(a.initFrom) != 0 || len(a.initValues) != 0 || len(a.initSent) != 0 ||
			len(a.finishFrom) != 0 || len(a.finishSent) != 0 || len(a.finishValue) != 0 || len(a.fastDecided) != 0 ||
			len(a.bvalFrom) != 0 || len(a.bvalSent) != 0 || len(a.binValues) != 0 ||
			len(a.auxFromSender) != 0 || len(a.auxValues) != 0 || len(a.auxSent) != 0 || len(a.pendingAUX) != 0 ||
			len(a.confFromSender) != 0 || len(a.confValues) != 0 || len(a.confSent) != 0 || len(a.pendingCONF) != 0 ||
			len(a.coinContainer) != 0 || len(a.coinBit) != 0 || len(a.coinReady) != 0 {
			t.Fatal("per-instance ABA state survived or was recreated after release")
		}
	}
	assertReleased()

	a.Propose(id.Start, id.End, true)
	a.HandleINITMsg(&INITMsg{Abaname: a.abaName, Sender: "node1", Start: id.Start, End: id.End, Value: true})
	a.HandleBVALMsg(&BVALMsg{Abaname: a.abaName, Sender: "node1", Start: id.Start, End: id.End, Round: 2, Value: true})
	a.HandleFINISHMsg(&FINISHMsg{Abaname: a.abaName, Sender: "node1", Start: id.Start, End: id.End, Value: true})
	assertReleased()

	select {
	case decision := <-a.decideCh:
		t.Fatalf("late message emitted another decision: %+v", decision)
	default:
	}
}

func TestConcurrentCoinShareSignedAndSentOnce(t *testing.T) {
	a := newPendingMessageTestABA(t, "coin-once")
	shares, pub := sign.GenTSKeys(3, 4)
	a.tsPriv = shares[0]
	a.tsPub = pub
	a.useThresholdCrypto = true
	var mu sync.Mutex
	sent := []COINSHAREMsg{}
	a.SetBroadcaster(func(_ uint8, msg interface{}) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, msg.(COINSHAREMsg))
		return nil
	})
	id := ABAInstanceID{Start: 40, End: 43}
	var wg sync.WaitGroup
	for j := 0; j < 128; j++ {
		wg.Add(1)
		go func() { defer wg.Done(); a.broadcastCOINShare(id, 0) }()
	}
	wg.Wait()
	a.broadcastCOINShare(id, 1)
	if len(sent) != 2 || sent[0].Round != 0 || sent[1].Round != 1 {
		t.Fatalf("sent %d shares", len(sent))
	}
	digest := utils.ComputeCommonCoinMessage("40|43", 0)
	if err := tbls.Verify(bn256.NewSuite(), pub, digest, sent[0].PartialSig); err != nil {
		t.Fatal(err)
	}
	a.ReleaseInstance(id.Start, id.End)
	a.broadcastCOINShare(id, 0)
	if len(sent) != 2 {
		t.Fatal("released instance sent another share")
	}
}

func TestDecisionTimingIsPerRangeAndSurvivesRelease(t *testing.T) {
	a := newPendingMessageTestABA(t, "timing")
	a.SetBroadcaster(func(uint8, interface{}) error { return nil })
	id := ABAInstanceID{Start: 0, End: 7}
	a.Propose(id.Start, id.End, true)
	first := a.proposedAt[id]
	a.Propose(id.Start, id.End, true)
	for i := 0; i < 3; i++ {
		a.HandleFINISHMsg(&FINISHMsg{Abaname: "timing-node1", Sender: strconv.Itoa(i), Start: id.Start, End: id.End, Value: true})
	}
	select {
	case d := <-a.ReturnDecisionChan():
		a.ReleaseInstance(d.Start, d.End)
		if first.IsZero() || d.ProposedAt != first || d.DecidedAt.Before(first) || len(a.proposedAt) != 0 {
			t.Fatalf("wrong first proposal or decision time after release: %+v", d)
		}
	case <-time.After(time.Second):
		t.Fatal("missing local decision")
	}

	// Another range with the same start can decide before a local proposal.
	a.HandleDECIDE(&DECIDEMsg{Abaname: "timing-node1", Start: 0, End: 4, Value: false})
	select {
	case d := <-a.ReturnDecisionChan():
		if d.End != 4 || !d.ProposedAt.IsZero() || d.DecidedAt.IsZero() {
			t.Fatalf("remote-only decision inherited a proposal: %+v", d)
		}
	case <-time.After(time.Second):
		t.Fatal("missing remote decision")
	}
}
