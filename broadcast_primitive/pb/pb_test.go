package pb

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/sign"
)

// PB message type tags (refactored version)
const (
	pbVALTagV2 uint8 = iota
	pbECHOTagV2
)

var pbMsgTypesV2 = PbMsgType{
	"VAL":  pbVALTagV2,
	"ECHO": pbECHOTagV2,
}

var pbReflectTypesV2 = map[uint8]reflect.Type{
	pbVALTagV2:  reflect.TypeOf(VALMsg{}),
	pbECHOTagV2: reflect.TypeOf(ECHOMsg{}),
}

// pbTestHarness extends TestHarness with PB-specific functionality.
type pbTestHarness struct {
	*utils.TestHarness
	PBers []*ProvableBroadcaster
}

// newPBTestHarness creates a test harness configured for PB tests.
func newPBTestHarness(t *testing.T, n, f int) *pbTestHarness {
	t.Helper()

	cfg := utils.ConfigWithThreshold(n, f, utils.ThresholdNMinusF)
	th := utils.NewTestHarness(t, cfg, pbReflectTypesV2)

	h := &pbTestHarness{
		TestHarness: th,
		PBers:       make([]*ProvableBroadcaster, cfg.N),
	}

	// Create PB instances
	for i := 0; i < cfg.N; i++ {
		name := h.Cluster.NodeNames[i]
		pbName := "test-pb-" + name
		h.PBers[i] = NewPBer(
			name,
			pbName,
			h.Cluster.Addrs[i],
			h.Cluster.ClusterAddr,
			h.Cluster.ClusterPort,
			h.Cluster.ClusterAddrWithIdx,
			pbMsgTypesV2,
			h.Cluster.Transports[i],
			cfg.F, cfg.N, cfg.LogLevel,
			h.Keys.TSPubKey,
			h.Keys.TSShares[i],
			true,
		)
	}

	return h
}

// startDispatcher starts a message dispatcher for the specified node.
func (h *pbTestHarness) startDispatcher(nodeIdx int) {
	pber := h.PBers[nodeIdx]
	trans := h.Cluster.Transports[nodeIdx]
	pri := h.Keys.PrivateKeys[nodeIdx]

	handlers := map[uint8]func(interface{}){
		pbVALTagV2: func(m interface{}) {
			if msg, ok := m.(VALMsg); ok {
				_ = pber.HandlePBValMsg(pri, &msg)
			}
		},
		pbECHOTagV2: func(m interface{}) {
			if msg, ok := m.(ECHOMsg); ok {
				_ = pber.HandlePBEchoMsg(&msg)
			}
		},
	}

	utils.StartGenericDispatcher(utils.DispatcherConfig{
		Ctx:       h.Ctx,
		Transport: trans,
		Handlers:  handlers,
	})
}

// startAllDispatchers starts dispatchers for all nodes.
func (h *pbTestHarness) startAllDispatchers() {
	for i := 0; i < h.Config.N; i++ {
		h.startDispatcher(i)
	}
}

// valueResult holds the result of a PB value output.
type valueResult struct {
	Proposer string
	DataSN   uint64
	Data     []byte
	Proof    []byte
}

// lockResult holds the result of a PB lock output.
type lockResult struct {
	Proposer  string
	DataSN    uint64
	ValueHash []byte
	LockSig   []byte
}

// collectValues collects value outputs from specified nodes.
func (h *pbTestHarness) collectValues(nodeIndices []int, expectedCount int) []utils.TestResult {
	collector := utils.NewResultCollector(expectedCount)

	for _, idx := range nodeIndices {
		go func(i int) {
			val, ok := utils.WaitForDecision(h.PBers[i].ReturnValueChan(), h.Config.Timeout)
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
				Value: valueResult{
					Proposer: val.Proposer,
					DataSN:   val.DataSN,
					Data:     val.Data,
					Proof:    val.Proof,
				},
			}
		}(idx)
	}

	return collector.CollectAll(h.T, h.Config.Timeout)
}

// collectMultipleValues collects multiple value outputs from each node.
func (h *pbTestHarness) collectMultipleValues(nodeIndices []int, valuesPerNode int) []utils.TestResult {
	totalExpected := len(nodeIndices) * valuesPerNode
	collector := utils.NewResultCollector(totalExpected)

	for _, idx := range nodeIndices {
		go func(i int) {
			for v := 0; v < valuesPerNode; v++ {
				val, ok := utils.WaitForDecision(h.PBers[i].ReturnValueChan(), h.Config.Timeout)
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
					Value: valueResult{
						Proposer: val.Proposer,
						DataSN:   val.DataSN,
						Data:     val.Data,
						Proof:    val.Proof,
					},
				}
			}
		}(idx)
	}

	return collector.CollectAll(h.T, h.Config.Timeout)
}

// collectLock collects lock output from the proposer.
func (h *pbTestHarness) collectLock(proposerIdx int) (lockResult, bool) {
	lock, ok := utils.WaitForDecision(h.PBers[proposerIdx].ReturnLockChan(), h.Config.Timeout)
	if !ok {
		return lockResult{}, false
	}
	return lockResult{
		Proposer:  lock.Proposer,
		DataSN:    lock.DataSN,
		ValueHash: lock.ValueHash,
		LockSig:   lock.LockSig,
	}, true
}

// verifyLockSignature verifies the threshold signature on a lock.
func (h *pbTestHarness) verifyLockSignature(proposerIdx int, lock lockResult) error {
	digest, err := h.PBers[proposerIdx].echoDigestBytes(lock.Proposer, lock.DataSN, lock.ValueHash)
	if err != nil {
		return err
	}
	ok, err := sign.VerifyTS(h.Keys.TSPubKey, digest, lock.LockSig)
	if err != nil {
		return err
	}
	if !ok {
		return context.DeadlineExceeded // reuse error for test failure
	}
	return nil
}

func TestPB4Nodes(t *testing.T) {
	// Test parameters
	const (
		n        = 4 // Total number of nodes
		f        = 1 // Maximum number of faulty nodes
		proposer = 0 // Proposer node index
		dataSN   = 0 // Data sequence number
	)
	var (
		data  = []byte("hello provable broadcast") // Value to broadcast
		proof = []byte("proof-bytes")              // Proof bytes
	)

	// Focus: PB with 4 nodes where 1 may be faulty (f=1).
	// Expectation: all nodes output the proposer's value and the proposer emits a lock.

	h := newPBTestHarness(t, n, f)
	defer h.Cleanup()

	h.startAllDispatchers()

	// Proposer broadcasts
	proposerName := h.Cluster.NodeNames[proposer]

	if err := h.PBers[proposer].BroadcastVALMsg(h.Keys.PrivateKeys[proposer], dataSN, data, proof); err != nil {
		t.Fatalf("BroadcastVALMsg failed: %v", err)
	}

	// Collect values from all nodes
	allNodes := utils.AllNodes(h.Config.N)
	results := h.collectValues(allNodes, len(allNodes))

	// Verify all values
	for _, r := range results {
		if !r.Success {
			t.Fatalf("node %d did not output value within timeout: %v", r.NodeIdx, r.Error)
		}
		vr := r.Value.(valueResult)
		if vr.Proposer != proposerName {
			t.Fatalf("node %d: expected proposer %q, got %q", r.NodeIdx, proposerName, vr.Proposer)
		}
		if vr.DataSN != dataSN {
			t.Fatalf("node %d: expected DataSN %d, got %d", r.NodeIdx, dataSN, vr.DataSN)
		}
		if !bytes.Equal(vr.Data, data) {
			t.Fatalf("node %d: data mismatch", r.NodeIdx)
		}
		if !bytes.Equal(vr.Proof, proof) {
			t.Fatalf("node %d: proof mismatch", r.NodeIdx)
		}
	}

	// Verify lock on proposer
	lock, ok := h.collectLock(proposer)
	if !ok {
		t.Fatal("timeout waiting for lock output on proposer")
	}

	if lock.Proposer != proposerName || lock.DataSN != dataSN {
		t.Fatalf("lock metadata mismatch")
	}

	expectedHash := hashValue(data)
	if !bytes.Equal(lock.ValueHash, expectedHash) {
		t.Fatalf("lock hash mismatch")
	}

	if err := h.verifyLockSignature(proposer, lock); err != nil {
		t.Fatalf("verify lock threshold signature failed: %v", err)
	}
}

func TestPB4NodesParallel(t *testing.T) {
	// Test parameters
	const (
		n = 4 // Total number of nodes
		f = 1 // Maximum number of faulty nodes
	)

	// Focus: Multiple parallel PB broadcasts.
	// Expectation: all broadcasts output correctly and produce valid locks.

	h := newPBTestHarness(t, n, f)
	defer h.Cleanup()

	h.startAllDispatchers()

	// Test cases: multiple parallel broadcasts
	broadcasts := []struct {
		proposer int
		dataSN   uint64
		data     []byte
		proof    []byte
	}{
		{proposer: 0, dataSN: 0, data: []byte("hello provable broadcast"), proof: []byte("proof-bytes-0")},
		{proposer: 1, dataSN: 1, data: []byte("second provable broadcast"), proof: []byte("proof-bytes-1")},
		{proposer: 2, dataSN: 2, data: []byte("third provable broadcast"), proof: []byte("proof-bytes-2")},
	}

	// Start all broadcasts
	for _, b := range broadcasts {
		if err := h.PBers[b.proposer].BroadcastVALMsg(h.Keys.PrivateKeys[b.proposer], b.dataSN, b.data, b.proof); err != nil {
			t.Fatalf("BroadcastVALMsg failed for proposer %d: %v", b.proposer, err)
		}
	}

	// Build expected data map
	expected := make(map[uint64]struct {
		proposer string
		data     []byte
		proof    []byte
	})
	for _, b := range broadcasts {
		expected[b.dataSN] = struct {
			proposer string
			data     []byte
			proof    []byte
		}{
			proposer: h.Cluster.NodeNames[b.proposer],
			data:     b.data,
			proof:    b.proof,
		}
	}

	// Collect all values from all nodes
	allNodes := utils.AllNodes(h.Config.N)
	results := h.collectMultipleValues(allNodes, len(broadcasts))

	// Verify all values
	for _, r := range results {
		if !r.Success {
			t.Fatalf("node %d did not output value within timeout: %v", r.NodeIdx, r.Error)
		}
		vr := r.Value.(valueResult)
		info, ok := expected[vr.DataSN]
		if !ok {
			t.Fatalf("node %d: unexpected DataSN %d", r.NodeIdx, vr.DataSN)
		}
		if vr.Proposer != info.proposer {
			t.Fatalf("node %d: expected proposer %q for DataSN %d, got %q", r.NodeIdx, info.proposer, vr.DataSN, vr.Proposer)
		}
		if !bytes.Equal(vr.Data, info.data) {
			t.Fatalf("node %d: data mismatch for DataSN %d", r.NodeIdx, vr.DataSN)
		}
		if !bytes.Equal(vr.Proof, info.proof) {
			t.Fatalf("node %d: proof mismatch for DataSN %d", r.NodeIdx, vr.DataSN)
		}
	}

	// Verify locks from each proposer
	for _, b := range broadcasts {
		lock, ok := h.collectLock(b.proposer)
		if !ok {
			t.Fatalf("timeout waiting for lock from proposer %d", b.proposer)
		}

		proposerName := h.Cluster.NodeNames[b.proposer]
		if lock.Proposer != proposerName || lock.DataSN != b.dataSN {
			t.Fatalf("lock metadata mismatch for proposer %d", b.proposer)
		}

		expectedHash := hashValue(b.data)
		if !bytes.Equal(lock.ValueHash, expectedHash) {
			t.Fatalf("lock hash mismatch for DataSN %d", b.dataSN)
		}

		if err := h.verifyLockSignature(b.proposer, lock); err != nil {
			t.Fatalf("verify lock signature failed for DataSN %d: %v", b.dataSN, err)
		}
	}

	t.Logf("All %d broadcasts completed with valid locks", len(broadcasts))
}
