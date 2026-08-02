package le

import (
	"context"
	"reflect"
	"testing"

	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/sign"
)

// LE message type tags
const (
	leShareTag uint8 = iota
)

var leMsgTypes = LeMsgType{
	"SHARE": leShareTag,
}

var leReflectTypes = map[uint8]reflect.Type{
	leShareTag: reflect.TypeOf(SHAREMsg{}),
}

// leTestHarness extends TestHarness with LE-specific functionality.
type leTestHarness struct {
	*utils.TestHarness
	LEs []*LeaderElection
}

// newLETestHarness creates a test harness configured for LE tests.
func newLETestHarness(t *testing.T, n, f int) *leTestHarness {
	t.Helper()

	cfg := utils.ConfigWithThreshold(n, f, utils.ThresholdNMinusF)
	th := utils.NewTestHarness(t, cfg, leReflectTypes)

	h := &leTestHarness{
		TestHarness: th,
		LEs:         make([]*LeaderElection, cfg.N),
	}

	// Create LE instances
	for i := 0; i < cfg.N; i++ {
		name := h.Cluster.NodeNames[i]
		leName := "test-le-" + name
		h.LEs[i] = NewLeaderElection(
			name,
			leName,
			h.Cluster.Addrs[i],
			h.Cluster.ClusterAddr,
			h.Cluster.ClusterPort,
			h.Cluster.ClusterAddrWithIdx,
			leMsgTypes,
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
func (h *leTestHarness) startDispatcher(nodeIdx int) {
	le := h.LEs[nodeIdx]
	trans := h.Cluster.Transports[nodeIdx]

	handlers := map[uint8]func(interface{}){
		leShareTag: func(m interface{}) {
			if msg, ok := m.(SHAREMsg); ok {
				_ = le.HandleShareMsg(&msg)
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
func (h *leTestHarness) startAllDispatchers() {
	for i := 0; i < h.Config.N; i++ {
		h.startDispatcher(i)
	}
}

// decisionResult holds the result of a leader election.
type decisionResult struct {
	InstanceID uint64
	Leader     string
	Proof      []byte
}

// collectDecisions collects leader election decisions from all nodes.
func (h *leTestHarness) collectDecisions(nodeIndices []int, instanceID uint64) []utils.TestResult {
	collector := utils.NewResultCollector(len(nodeIndices))

	for _, idx := range nodeIndices {
		go func(i int) {
			decision, ok := utils.WaitForDecision(h.LEs[i].ReturnDecisionChan(), h.Config.Timeout)
			if !ok {
				collector.ResultCh <- utils.TestResult{
					NodeIdx: i,
					Success: false,
					Error:   context.DeadlineExceeded,
				}
				return
			}
			if decision.InstanceID != instanceID {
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
				Value: decisionResult{
					InstanceID: decision.InstanceID,
					Leader:     decision.Leader,
					Proof:      decision.Proof,
				},
			}
		}(idx)
	}

	return collector.CollectAll(h.T, h.Config.Timeout)
}

// verifyLeaderProof verifies the threshold signature proof for a leader election.
func (h *leTestHarness) verifyLeaderProof(nodeIdx int, instanceID uint64, proof []byte) error {
	digest, err := h.LEs[nodeIdx].shareDigestBytes(instanceID)
	if err != nil {
		return err
	}
	ok, err := sign.VerifyTS(h.Keys.TSPubKey, digest, proof)
	if err != nil {
		return err
	}
	if !ok {
		return context.DeadlineExceeded
	}
	return nil
}

func TestLeaderElection4Nodes(t *testing.T) {
	// Test parameters
	const (
		n          = 4     // Total number of nodes
		f          = 1     // Maximum number of faulty nodes
		instanceID = 12345 // Election instance ID
	)

	// Focus: Leader election with 4 nodes.
	// Expectation: all nodes agree on the same leader with a valid proof.

	h := newLETestHarness(t, n, f)
	defer h.Cleanup()

	h.startAllDispatchers()

	// Start election on all nodes
	for i := 0; i < h.Config.N; i++ {
		if err := h.LEs[i].StartElection(h.Keys.PrivateKeys[i], instanceID); err != nil {
			t.Fatalf("StartElection failed for node %d: %v", i, err)
		}
	}

	// Collect decisions from all nodes
	allNodes := utils.AllNodes(h.Config.N)
	results := h.collectDecisions(allNodes, instanceID)

	// Verify all succeeded
	var electedLeader string
	for _, r := range results {
		if !r.Success {
			t.Fatalf("node %d did not decide within timeout: %v", r.NodeIdx, r.Error)
		}
		dr := r.Value.(decisionResult)

		// Verify proof
		if err := h.verifyLeaderProof(r.NodeIdx, instanceID, dr.Proof); err != nil {
			t.Fatalf("node %d: verify proof failed: %v", r.NodeIdx, err)
		}

		// Verify consensus on leader
		if electedLeader == "" {
			electedLeader = dr.Leader
		} else if dr.Leader != electedLeader {
			t.Fatalf("leader mismatch: node %d got %q, expected %q", r.NodeIdx, dr.Leader, electedLeader)
		}
	}

	t.Logf("All nodes agreed on leader: %s", electedLeader)
}

func TestLeaderElection4NodesParallel(t *testing.T) {
	// Test parameters
	const (
		n = 4 // Total number of nodes
		f = 1 // Maximum number of faulty nodes
	)

	// Focus: Multiple parallel leader elections.
	// Expectation: each instance reaches consensus independently.

	h := newLETestHarness(t, n, f)
	defer h.Cleanup()

	h.startAllDispatchers()

	// Test multiple election instances
	instanceIDs := []uint64{100, 200, 300}

	for _, instID := range instanceIDs {
		// Start election on all nodes
		for i := 0; i < h.Config.N; i++ {
			if err := h.LEs[i].StartElection(h.Keys.PrivateKeys[i], instID); err != nil {
				t.Fatalf("StartElection failed for node %d, instance %d: %v", i, instID, err)
			}
		}

		// Collect decisions
		allNodes := utils.AllNodes(h.Config.N)
		results := h.collectDecisions(allNodes, instID)

		// Verify consensus
		var electedLeader string
		for _, r := range results {
			if !r.Success {
				t.Fatalf("instance %d: node %d did not decide within timeout: %v", instID, r.NodeIdx, r.Error)
			}
			dr := r.Value.(decisionResult)

			if err := h.verifyLeaderProof(r.NodeIdx, instID, dr.Proof); err != nil {
				t.Fatalf("instance %d: node %d verify proof failed: %v", instID, r.NodeIdx, err)
			}

			if electedLeader == "" {
				electedLeader = dr.Leader
			} else if dr.Leader != electedLeader {
				t.Fatalf("instance %d: leader mismatch: got %q, expected %q", instID, dr.Leader, electedLeader)
			}
		}

		t.Logf("Instance %d: all nodes agreed on leader %s", instID, electedLeader)
	}
}
