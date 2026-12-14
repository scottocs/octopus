package octopus

import (
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/quorum"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/sign"
)

// setupOctopusNodes initializes nodes, networking, CBC, and ABA
func setupOctopusNodes(logLevel int, n int, f int, batchSize int, rounds int, useThresholdCrypto bool, txSize int, abaRowThreshold int, producerSpace uint64) []*Node {
	// Build node names and cluster maps dynamically for n nodes
	const basePort = 18100
	const portIncrement = 1

	names := make([]string, n)
	clusterAddrWithPorts := make(map[string]uint8)
	clusterIndex := make(map[string]int)
	clusterAddr := make(map[string]string)
	clusterPort := make(map[string]int)

	for i := 0; i < n; i++ {
		name := "node" + strconv.Itoa(i)
		addr := "127.0.0.1"
		port := basePort + i*portIncrement

		names[i] = name
		clusterAddrWithPorts[addr+":"+strconv.Itoa(port)] = uint8(i)
		clusterIndex[name] = i
		clusterAddr[name] = addr
		clusterPort[name] = port
	}

	// Generate ED25519 keys
	privKeys := make([]ed25519.PrivateKey, n)
	pubKeys := make([]ed25519.PublicKey, n)
	for i := 0; i < n; i++ {
		privKeys[i], pubKeys[i] = sign.GenED25519Keys()
	}
	pubKeyMap := make(map[string]ed25519.PublicKey)
	for i := 0; i < n; i++ {
		pubKeyMap[names[i]] = pubKeys[i]
	}

	// Protocol quorums depend on committee size, not on the number of silent
	// nodes selected for this particular run.
	shares, pubPoly := sign.GenTSKeys(quorum.Size(n), n)

	// Configs and nodes
	confs := make([]*config.Config, n)
	nodes := make([]*Node, n)
	for i := 0; i < n; i++ {
		confs[i] = config.New(
			names[i],
			10, // maxPool
			clusterIndex,
			clusterAddr,
			clusterPort,
			nil, // rpcPort unused here
			clusterAddrWithPorts,
			nil, // rpcAddrWithPorts unused
			pubKeyMap,
			privKeys[i],
			pubPoly,
			shares[i],
			logLevel,
			false, // not faulty
			batchSize,
			rounds,
			useThresholdCrypto,
			txSize,
		)
		confs[i].AbaRowThreshold = abaRowThreshold
		confs[i].ProducerSpace = int(producerSpace)
		confs[i].FaultyNumber = f
		for nodeID := 0; nodeID < f; nodeID++ {
			confs[i].FaultyNodes = append(confs[i].FaultyNodes, nodeID)
		}
		nodes[i] = NewNode(confs[i], producerSpace)
		nodes[i].abaRowThreshold = abaRowThreshold
		if err := nodes[i].StartP2PListen(); err != nil {
			panic(err)
		}
		// Pre-create pendingBlocks sub-maps to avoid nil access in broadcastBlock
		for k := uint64(1); k <= uint64(rounds); k++ {
			if nodes[i].pendingBlocks[k] == nil {
				nodes[i].pendingBlocks[k] = make(map[uint64]*Block)
			}
		}
	}
	for i := 0; i < n; i++ {
		go nodes[i].EstablishP2PConns()
	}
	// Allow connection establishment
	time.Sleep(2 * time.Second)
	return nodes
}

func cleanupOctopus(nodes []*Node) {
	for _, n := range nodes {
		_ = n.Trans.Close()
	}
}

func newRowConsensusTestNode(nodeNum, rowThreshold int) *Node {
	clusterIndex := make(map[string]uint64, nodeNum)
	for i := 0; i < nodeNum; i++ {
		clusterIndex[fmt.Sprintf("node%d", i)] = uint64(i)
	}
	return &Node{
		BaseNode: &base.BaseNode{
			NodeNum:      nodeNum,
			QuorumNum:    nodeNum - (nodeNum-1)/3,
			ClusterIndex: clusterIndex,
			Logger:       hclog.NewNullLogger(),
		},
		abaRowThreshold:  rowThreshold,
		ledger:           base.NewCommonLedger(),
		pendingBlocks:    make(map[uint64]map[uint64]*Block),
		rqcDigests:       make(map[uint64][]byte),
		resolvedBlocks:   make(map[uint64]uint8),
		producerSpace:    uint64(rowThreshold + 1),
		payloadRetention: uint64(rowThreshold + 1),
		roundNumber:      100,
		stats:            base.NewStatistics(),
		abaStarted:       make(map[uint64]bool),
	}
}

func addTestRQC(node *Node, epoch, proposerID uint64) {
	if node.pendingBlocks[epoch] == nil {
		node.pendingBlocks[epoch] = make(map[uint64]*Block)
	}
	node.pendingBlocks[epoch][proposerID] = &Block{
		ProposerID:   proposerID,
		Epoch:        epoch,
		BlockStatus:  UnresolvedRQC,
		RQC:          []byte{1},
		Timestamp:    1,
		Transactions: [][]byte{{1}},
	}
}

func TestReadyUsesCertificateWithoutTreatingMissingPayloadAsCommitted(t *testing.T) {
	node := newRowConsensusTestNode(4, 1)
	for proposerID := uint64(0); proposerID < 4; proposerID++ {
		addTestRQC(node, 0, proposerID)
		node.pendingBlocks[0][proposerID].Transactions = nil
	}
	if !node.isAllRQCReceivedInEpochRangeLocked(0, 0) {
		t.Fatal("verified RQC certificates without payload did not satisfy Ready")
	}

	for proposerID := uint64(0); proposerID < 4; proposerID++ {
		if hasRQCPayload(node.pendingBlocks[0][proposerID]) {
			t.Fatalf("certificate-only slot %d was treated as having payload", proposerID)
		}
		if _, committed := node.ledger.BlockStatus[0][proposerID]; committed {
			t.Fatalf("certificate-only slot %d was committed without payload", proposerID)
		}
	}
}

func TestCollectABATriggerRequestsLockedStartsOptimisticRoot(t *testing.T) {
	node := newRowConsensusTestNode(4, 3)
	for epoch := uint64(0); epoch < 3; epoch++ {
		for proposerID := uint64(0); proposerID < 4; proposerID++ {
			addTestRQC(node, epoch, proposerID)
		}
	}

	requests := node.collectABATriggerRequestsLocked(2)
	if len(requests) != 1 {
		t.Fatalf("expected one root ABA request, got %d", len(requests))
	}
	request := requests[0]
	if request.instanceHeight != 0 || request.start != 0 || request.end != 11 || !request.value {
		t.Fatalf("unexpected optimistic root request: %+v", request)
	}
	for dataSN := uint64(0); dataSN <= 11; dataSN++ {
		if !node.abaStarted[dataSN] {
			t.Fatalf("root request did not mark dataSN %d as started", dataSN)
		}
	}
	if duplicate := node.collectABATriggerRequestsLocked(2); len(duplicate) != 0 {
		t.Fatalf("expected duplicate root trigger to be suppressed, got %+v", duplicate)
	}
}

func TestCollectABATriggerRequestsLockedUsesOnlyFirstLookAheadColumn(t *testing.T) {
	node := newRowConsensusTestNode(8, 3) // n-f = 6, while 2f+1 = 5.
	for proposerID := uint64(0); proposerID < 6; proposerID++ {
		addTestRQC(node, 4, proposerID)
	}
	if got := node.collectABATriggerRequestsLocked(4); len(got) != 0 {
		t.Fatalf("out-of-order second column triggered root: %+v", got)
	}
	for proposerID := uint64(0); proposerID < 5; proposerID++ {
		addTestRQC(node, 3, proposerID)
	}
	if got := node.collectABATriggerRequestsLocked(3); len(got) != 0 {
		t.Fatalf("sub-quorum column triggered root: %+v", got)
	}
	addTestRQC(node, 3, 5)
	requests := node.collectABATriggerRequestsLocked(3)
	if len(requests) != 1 || requests[0].start != 0 || requests[0].end != 23 || requests[0].value {
		t.Fatalf("unexpected look-ahead root request: %+v", requests)
	}
	if got := node.collectABATriggerRequestsLocked(3); len(got) != 0 {
		t.Fatalf("duplicate look-ahead trigger: %+v", got)
	}
}

func TestProducerEndsAfterOneLookAheadColumn(t *testing.T) {
	for _, tc := range []struct {
		rounds, end uint64
		width       int
	}{{30, 31, 1}, {30, 31, 2}, {30, 31, 3}, {31, 34, 3}, {32, 34, 3}, {0, 0, 3}} {
		node := newRowConsensusTestNode(4, tc.width)
		node.roundNumber = tc.rounds
		if got := node.producerEnd(); got != tc.end {
			t.Fatalf("rounds=%d width=%d: producer end = %d, want %d", tc.rounds, tc.width, got, tc.end)
		}
		if tc.rounds == 0 {
			continue
		}
		last := tc.end - 1
		for id := uint64(0); id < 4; id++ {
			addTestRQC(node, last, id)
		}
		got := node.collectABATriggerRequestsLocked(last)
		if len(got) != 1 || got[0].start != (last-uint64(tc.width))*4 || got[0].end != last*4-1 || got[0].value {
			t.Fatalf("width=%d: expected only the final measured root, got %+v", tc.width, got)
		}
	}
}

func TestRootOnlyBestCaseUsesNormalEligibilityAndStartsOnlyRootTrue(t *testing.T) {
	node := newRowConsensusTestNode(4, 3)
	node.rootOnlyBestCase = true

	// One column is sufficient in best-case mode too, which forces input true.
	for proposerID := uint64(0); proposerID < 3; proposerID++ {
		addTestRQC(node, 3, proposerID)
	}
	requests := node.collectABATriggerRequestsLocked(3)
	if len(requests) != 1 || requests[0].start != 0 || requests[0].end != 11 || !requests[0].value {
		t.Fatalf("unexpected look-ahead root-only request: %+v", requests)
	}

	// A fully certified current batch also starts exactly one root=true.
	for epoch := uint64(0); epoch < 3; epoch++ {
		for proposerID := uint64(0); proposerID < 4; proposerID++ {
			addTestRQC(node, epoch, proposerID)
		}
	}
	if duplicate := node.collectABATriggerRequestsLocked(2); len(duplicate) != 0 {
		t.Fatalf("root-only mode scheduled a duplicate root: %+v", duplicate)
	}

	for epoch := uint64(6); epoch < 9; epoch++ {
		for proposerID := uint64(0); proposerID < 4; proposerID++ {
			addTestRQC(node, epoch, proposerID)
		}
	}
	requests = node.collectABATriggerRequestsLocked(6)
	if len(requests) != 2 ||
		requests[0].start != 12 || requests[0].end != 23 || !requests[0].value ||
		requests[1].start != 24 || requests[1].end != 35 || !requests[1].value {
		t.Fatalf("unexpected fully certified root-only request: %+v", requests)
	}
}

func TestRootOnlyBestCaseEnablesPerPeerNetworkBackpressure(t *testing.T) {
	conf := &config.Config{
		Name:                    "node0",
		ClusterIndex:            map[string]int{"node0": 0},
		ClusterAddr:             map[string]string{"node0": "127.0.0.1"},
		ClusterPort:             map[string]int{"node0": 9000},
		ClusterAddrWithPorts:    map[string]uint8{"127.0.0.1:9000": 0},
		Round:                   1,
		AbaRowThreshold:         1,
		OctopusRootOnlyBestCase: true,
	}
	node := NewNode(conf, 1)
	if got := node.MaxActiveConnsPerTarget; got != rootOnlyMaxActiveConnsPerTarget {
		t.Fatalf("root-only active connections per peer = %d, want %d", got, rootOnlyMaxActiveConnsPerTarget)
	}

	conf.OctopusRootOnlyBestCase = false
	node = NewNode(conf, 1)
	if got := node.MaxActiveConnsPerTarget; got != 0 {
		t.Fatalf("production Octopus unexpectedly enabled a connection cap: %d", got)
	}
}

func TestCollectABATriggerRequestsLockedDoesNotWaitForEarlierEpoch(t *testing.T) {
	node := newRowConsensusTestNode(4, 1)
	for proposerID := uint64(0); proposerID < 3; proposerID++ {
		addTestRQC(node, 2, proposerID)
	}

	// Epoch 0 is unresolved and consumerView is still zero, but epoch 2 is a
	// sufficient look-ahead quorum to invoke the independent epoch-1 root.
	requests := node.collectABATriggerRequestsLocked(2)
	if len(requests) != 1 {
		t.Fatalf("expected one independent future root request, got %d", len(requests))
	}
	request := requests[0]
	if request.start != 4 || request.end != 7 || request.value {
		t.Fatalf("unexpected epoch-1 root request: %+v", request)
	}
	if node.consumerView != 0 || node.abaStarted[0] {
		t.Fatalf("future invocation changed or depended on prior delivery: view=%d started0=%t",
			node.consumerView, node.abaStarted[0])
	}
}

func TestRowRequestsForFailedRootBatch(t *testing.T) {
	node := newRowConsensusTestNode(4, 3)
	for epoch := uint64(0); epoch < 3; epoch++ {
		addTestRQC(node, epoch, 0)
	}
	addTestRQC(node, 0, 2)

	requests := node.rowRequestsForRootBatch(0, 11)
	if len(requests) != 4 {
		t.Fatalf("expected four row requests, got %d", len(requests))
	}
	wantStarts := []uint64{0, 1, 2, 3}
	wantEnds := []uint64{8, 9, 10, 11}
	for i, request := range requests {
		if request.instanceHeight != wantStarts[i] || request.start != wantStarts[i] || request.end != wantEnds[i] {
			t.Errorf("row %d has unexpected range: %+v", i, request)
		}
		wantValue := i == 0
		if request.value != wantValue {
			t.Errorf("row %d value = %t, want %t", i, request.value, wantValue)
		}
	}
}

func TestRefineFailedRowSegmentByColumn(t *testing.T) {
	node := newRowConsensusTestNode(4, 4)
	addTestRQC(node, 0, 1)
	addTestRQC(node, 1, 1)

	requests := node.refineRowSegmentRequests(1, 13)
	if len(requests) != 2 {
		t.Fatalf("expected two child row requests, got %d", len(requests))
	}
	if requests[0].start != 1 || requests[0].end != 5 || !requests[0].value {
		t.Fatalf("unexpected left child: %+v", requests[0])
	}
	if requests[1].start != 9 || requests[1].end != 13 || requests[1].value {
		t.Fatalf("unexpected right child: %+v", requests[1])
	}
	if requests := node.refineRowSegmentRequests(1, 1); len(requests) != 0 {
		t.Fatalf("singleton must not be refined, got %+v", requests)
	}
}

func TestABATrueDecisionUsesRootAndRowLayouts(t *testing.T) {
	t.Run("root batch", func(t *testing.T) {
		node := newRowConsensusTestNode(4, 2)
		for epoch := uint64(0); epoch < 2; epoch++ {
			for proposerID := uint64(0); proposerID < 4; proposerID++ {
				addTestRQC(node, epoch, proposerID)
			}
		}

		node.onABADecided(aba.Decision{Start: 0, End: 7, Value: true})
		for epoch := uint64(0); epoch < 2; epoch++ {
			for proposerID := uint64(0); proposerID < 4; proposerID++ {
				if got := node.ledger.BlockStatus[epoch][proposerID]; got != ResolvedRQC {
					t.Errorf("block (%d,%d) status = %d, want RQC", epoch, proposerID, got)
				}
			}
		}
	})

	t.Run("row segment", func(t *testing.T) {
		node := newRowConsensusTestNode(4, 3)
		for epoch := uint64(0); epoch < 3; epoch++ {
			addTestRQC(node, epoch, 2)
			addTestRQC(node, epoch, 3)
		}

		node.onABADecided(aba.Decision{Start: 2, End: 10, Value: true})
		if node.consumerView != 0 {
			t.Fatalf("out-of-order row advanced view to %d, want 0", node.consumerView)
		}
		for epoch := uint64(0); epoch < 3; epoch++ {
			if _, committed := node.ledger.BlockStatus[epoch][2]; committed {
				t.Errorf("row decision committed (%d,2) before preceding dataSNs", epoch)
			}
		}

		node.markBlockAsDQC(0)
		node.markBlockAsDQC(1)
		if node.consumerView != 3 {
			t.Fatalf("view = %d after resolving dataSNs 0 and 1, want 3", node.consumerView)
		}
		if got := node.ledger.BlockStatus[0][2]; got != ResolvedRQC {
			t.Errorf("row block (0,2) status = %d, want RQC", got)
		}
		if _, committed := node.ledger.BlockStatus[1][2]; committed {
			t.Error("future row block (1,2) committed across unresolved dataSN 3")
		}
	})
}

func TestAdvanceViewCommitsOutOfOrderBatchesAsOnePrefix(t *testing.T) {
	node := newRowConsensusTestNode(4, 1)
	for epoch := uint64(0); epoch < 2; epoch++ {
		for proposerID := uint64(0); proposerID < 4; proposerID++ {
			addTestRQC(node, epoch, proposerID)
		}
	}

	// Resolve the second column first. It must remain internal to the consumer.
	node.onABADecided(aba.Decision{Start: 4, End: 7, Value: true})
	if node.consumerView != 0 || len(node.ledger.Blocks) != 0 {
		t.Fatalf("future batch became visible: view=%d ledger=%v", node.consumerView, node.ledger.Blocks)
	}

	// Resolving the missing prefix releases both columns in strict dataSN order.
	node.onABADecided(aba.Decision{Start: 0, End: 3, Value: true})
	if node.consumerView != 8 {
		t.Fatalf("view = %d, want 8", node.consumerView)
	}
	if node.ledger.H != 2 {
		t.Fatalf("ledger column height = %d, want 2", node.ledger.H)
	}
	for epoch := uint64(0); epoch < 2; epoch++ {
		for proposerID := uint64(0); proposerID < 4; proposerID++ {
			if got := node.ledger.BlockStatus[epoch][proposerID]; got != ResolvedRQC {
				t.Errorf("block (%d,%d) status = %d, want RQC", epoch, proposerID, got)
			}
		}
	}
}

func TestTrueABADecisionWaitsForPulledPayload(t *testing.T) {
	node := newRowConsensusTestNode(4, 1)
	addTestRQC(node, 0, 0)
	addTestRQC(node, 0, 2)
	addTestRQC(node, 0, 3)

	node.onABADecided(aba.Decision{Start: 0, End: 3, Value: true})
	if node.consumerView != 1 {
		t.Fatalf("view = %d before missing payload arrives, want 1", node.consumerView)
	}
	if got := node.resolvedBlocks[1]; got != UnresolvedRQC {
		t.Fatalf("missing slot status = %d, want UnresolvedRQC", got)
	}
	if _, committed := node.ledger.BlockStatus[0][1]; committed {
		t.Fatal("missing payload was committed as a synthetic RQC")
	}

	pulled := &Block{
		Proposer:     "node1",
		ProposerID:   1,
		Epoch:        0,
		Timestamp:    1,
		Transactions: [][]byte{{1}},
	}
	encoded, err := encodeProposal(pulled)
	if err != nil {
		t.Fatalf("encode pulled block: %v", err)
	}
	node.stats.SetAgreementStartTime(1, 2)
	node.handlePullResponse(&PullResponseMsg{
		Sender:       "node1",
		ProposerID:   1,
		Epoch:        0,
		ResponseType: PullResponseRQC,
		BlockData:    encoded,
		DataHash:     utils.GenMsgHashSum(encoded),
		RQC:          []byte{1},
	})

	if node.diagnostics.payloadRecoveries.Load() != 1 || node.diagnostics.certificateRecoveries.Load() != 1 {
		t.Fatal("expected recovery of both missing payload and certificate")
	}
	if node.consumerView != 4 {
		t.Fatalf("view = %d after pulled payload arrives, want 4", node.consumerView)
	}
	if got := node.ledger.BlockStatus[0][1]; got != ResolvedRQC {
		t.Fatalf("pulled block status = %d, want ResolvedRQC", got)
	}
	if got := node.stats.CalculateMetrics(1).ValidBlockNum; got != 1 {
		t.Fatalf("complete pulled-block timing samples = %d, want 1", got)
	}
}

func TestEmptyRQCTombstoneCannotReplacePulledPayload(t *testing.T) {
	node := newRowConsensusTestNode(4, 1)
	for proposerID := uint64(0); proposerID < 4; proposerID++ {
		addTestRQC(node, 0, proposerID)
	}
	node.pendingBlocks[0][1].Transactions = nil

	node.onABADecided(aba.Decision{Start: 0, End: 3, Value: true})
	if node.consumerView != 1 {
		t.Fatalf("view = %d with empty RQC tombstone, want 1", node.consumerView)
	}
	if got := node.resolvedBlocks[1]; got != UnresolvedRQC {
		t.Fatalf("empty RQC status = %d, want UnresolvedRQC", got)
	}
	if _, committed := node.ledger.BlockStatus[0][1]; committed {
		t.Fatal("empty RQC tombstone was committed without PULL")
	}

	pulled := &Block{
		Proposer:     "node1",
		ProposerID:   1,
		Epoch:        0,
		Timestamp:    1,
		Transactions: [][]byte{{1}},
	}
	encoded, err := encodeProposal(pulled)
	if err != nil {
		t.Fatalf("encode pulled block: %v", err)
	}
	node.rqcDigests[1] = utils.GenMsgHashSum(encoded)
	response := &PullResponseMsg{
		Sender:       "node1",
		ProposerID:   1,
		Epoch:        0,
		ResponseType: PullResponseRQC,
		BlockData:    encoded,
		DataHash:     utils.GenMsgHashSum(encoded),
		RQC:          []byte{1},
	}
	node.handlePullResponse(response)
	node.handlePullResponse(response)
	if node.diagnostics.payloadRecoveries.Load() != 1 || node.diagnostics.certificateRecoveries.Load() != 0 {
		t.Fatal("expected a single payload-only recovery")
	}
	if node.consumerView != 4 {
		t.Fatalf("view = %d after real payload arrives, want 4", node.consumerView)
	}
}

func TestPullRecoveryRetriesUntilPayloadBecomesAvailable(t *testing.T) {
	cluster := setupOctopusNodes(3, 4, 0, 1, 1, false, 32, 1, 3)
	defer cleanupOctopus(cluster)
	for _, node := range cluster {
		go node.HandleMsgLoop()
	}

	requester := cluster[1]
	requester.Lock.Lock()
	requester.resolvedBlocks[0] = UnresolvedRQC
	requester.Lock.Unlock()
	requester.startPullRecovery(0, 0)

	// Let the first request reach every peer before any of them has the block.
	time.Sleep(pullRetryInterval + 250*time.Millisecond)
	source := cluster[0]
	source.Lock.Lock()
	if source.pendingBlocks[0] == nil {
		source.pendingBlocks[0] = make(map[uint64]*Block)
	}
	source.pendingBlocks[0][0] = &Block{
		Proposer:     "node0",
		ProposerID:   0,
		Epoch:        0,
		Timestamp:    1,
		Transactions: [][]byte{{1}},
		RQC:          []byte{1},
		BlockStatus:  UnresolvedRQC,
	}
	source.Lock.Unlock()

	deadline := time.Now().Add(4 * pullRetryInterval)
	for time.Now().Before(deadline) {
		requester.Lock.RLock()
		status := requester.ledger.BlockStatus[0][0]
		view := requester.consumerView
		active := requester.pullRecoveries[0]
		requester.Lock.RUnlock()
		if status == ResolvedRQC && view == 1 && !active {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}

	requester.Lock.RLock()
	defer requester.Lock.RUnlock()
	t.Fatalf("PULL retry did not recover delayed payload: view=%d status=%d active=%t",
		requester.consumerView, requester.ledger.BlockStatus[0][0], requester.pullRecoveries[0])
}

func TestPullRecoveryCandidatesPreferProposerAndSuccessfulPeer(t *testing.T) {
	node := newRowConsensusTestNode(8, 0)
	node.Name = "node7"
	node.ClusterAddr = make(map[string]string, node.NodeNum)
	for name := range node.ClusterIndex {
		node.ClusterAddr[name] = "127.0.0.1"
	}
	node.pullPreferredPeers = map[uint64]string{2: "node5"}

	candidates := node.pullRecoveryCandidates(18, 2)
	if len(candidates) != 7 {
		t.Fatalf("candidate count = %d, want 7: %v", len(candidates), candidates)
	}
	if candidates[0] != "node2" || candidates[1] != "node5" {
		t.Fatalf("candidate priority = %v, want proposer node2 then preferred node5", candidates)
	}
	seen := make(map[string]bool)
	for _, candidate := range candidates {
		if candidate == node.Name || seen[candidate] {
			t.Fatalf("invalid candidate ordering: %v", candidates)
		}
		seen[candidate] = true
	}
}

func TestPullRecoveryFanoutExpandsAndCapsAtFPlusOne(t *testing.T) {
	node := newRowConsensusTestNode(8, 0)
	wants := []int{1, 2, 3, 3, 3}
	for attempt, want := range wants {
		if got := node.pullRecoveryFanout(attempt+1, 7); got != want {
			t.Fatalf("attempt %d fanout = %d, want %d", attempt+1, got, want)
		}
	}
}

func TestRemoteRootABAParticipationRecordsAgreementStart(t *testing.T) {
	node := newRowConsensusTestNode(4, 2)
	node.roundNumber = 2
	node.recordAgreementStartForRange(0, 7)
	firstStart := node.stats.AgreementStartTimes[0]
	time.Sleep(time.Nanosecond)
	node.recordAgreementStartForRange(0, 7)
	if got := node.stats.AgreementStartTimes[0]; got != firstStart {
		t.Fatalf("duplicate remote ABA message changed agreement start: got %d, want %d", got, firstStart)
	}

	commitAt := time.Now().UnixNano() + 1
	for dataSN := uint64(0); dataSN < 8; dataSN++ {
		node.stats.SetBroadcastStartTime(dataSN, 1)
		node.stats.SetBroadcastEndTime(dataSN, 2)
		node.stats.SetFinalCommitTime(dataSN, commitAt)
	}
	if got := node.stats.CalculateMetrics(1).ValidBlockNum; got != 8 {
		t.Fatalf("complete remote-root timing samples = %d, want 8", got)
	}
}

func TestProducerCapacityRequiresOrderedDelivery(t *testing.T) {
	node := newRowConsensusTestNode(4, 2)
	node.Index = 2
	node.roundNumber = 10
	node.producerSpace = 3
	node.producerBroadcastLimit = 3

	own := &Block{ProposerID: 2, Epoch: 0, BlockStatus: UnresolvedRQC, Timestamp: 1, Transactions: [][]byte{{1}}}
	node.receiveBlock(0, own)
	if node.producerBroadcastLimit != 3 {
		t.Fatalf("producer limit = %d after own RQC, want 3", node.producerBroadcastLimit)
	}
	for proposerID := uint64(0); proposerID < 4; proposerID++ {
		if proposerID != node.Index {
			addTestRQC(node, 0, proposerID)
		}
		addTestRQC(node, 1, proposerID)
	}

	// An independently completed future epoch is retained out of order and must
	// not open the producer window past an unresolved prefix.
	node.onABADecided(aba.Decision{Start: 4, End: 7, Value: true})
	if node.consumerView != 0 || node.producerBroadcastLimit != 3 {
		t.Fatalf("future decision advanced producer: view=%d limit=%d",
			node.consumerView, node.producerBroadcastLimit)
	}

	// Resolving the prefix exposes two completed columns and releases exactly two
	// producer slots, preserving the configured three-column look-ahead window.
	node.onABADecided(aba.Decision{Start: 0, End: 3, Value: true})
	if node.consumerView != 8 || node.ledger.H != 2 {
		t.Fatalf("ordered prefix = view %d, height %d; want 8, 2",
			node.consumerView, node.ledger.H)
	}
	if node.producerBroadcastLimit != 5 {
		t.Fatalf("producer limit = %d after two ordered columns, want 5", node.producerBroadcastLimit)
	}
}

func TestCommitStatisticsCountOnlyMeasuredActivePayloadRQC(t *testing.T) {
	node := newRowConsensusTestNode(4, 1)
	node.roundNumber = 2
	node.FaultyNodes = map[uint64]bool{1: true}

	node.commitBlockLocked(0, &Block{
		ProposerID:   0,
		Epoch:        0,
		Timestamp:    1,
		Transactions: [][]byte{{1}},
		BlockStatus:  ResolvedRQC,
	})
	node.commitBlockLocked(0, &Block{
		ProposerID:   1,
		Epoch:        0,
		Timestamp:    1,
		Transactions: [][]byte{{1}},
		BlockStatus:  ResolvedRQC,
	})
	node.commitBlockLocked(0, &Block{
		ProposerID:  2,
		Epoch:       0,
		Timestamp:   1,
		BlockStatus: ResolvedRQC,
	})
	node.commitBlockLocked(1, &Block{
		ProposerID:  3,
		Epoch:       1,
		Timestamp:   1,
		BlockStatus: ResolvedDQC,
	})
	node.commitBlockLocked(2, &Block{
		ProposerID:   0,
		Epoch:        2,
		Timestamp:    1,
		Transactions: [][]byte{{1}},
		BlockStatus:  ResolvedRQC,
	})

	if got := node.stats.CommittedBlockCount(); got != 1 {
		t.Fatalf("measured committed blocks = %d, want 1", got)
	}
}

func TestOctopusPrunesPayloadButRetainsResolutionStatus(t *testing.T) {
	node := newRowConsensusTestNode(4, 1)
	node.payloadRetention = 2
	for height := uint64(0); height < 4; height++ {
		node.commitBlockLocked(height, &Block{
			Proposer:     "node0",
			ProposerID:   0,
			Epoch:        height,
			Transactions: [][]byte{{byte(height)}},
			BlockStatus:  ResolvedRQC,
		})
	}
	node.ledger.H = 4
	node.pruneLedgerPayloadsLocked()

	if _, ok := node.ledger.Blocks[0]; ok {
		t.Fatal("oldest payload column survived retention pruning")
	}
	if _, ok := node.ledger.Blocks[1]; ok {
		t.Fatal("payload outside retention window survived pruning")
	}
	if node.ledger.Blocks[2][0] == nil || node.ledger.Blocks[3][0] == nil {
		t.Fatal("recent recovery payload was pruned")
	}
	for height := uint64(0); height < 4; height++ {
		if node.ledger.BlockStatus[height][0] != ResolvedRQC {
			t.Fatalf("resolution status for height %d was lost", height)
		}
	}
}

func TestOctopusExactWindowWithSilentFault(t *testing.T) {
	const (
		nodes     = 4
		faults    = 1
		rounds    = 2
		batchSize = 4
	)
	cluster := setupOctopusNodes(3, nodes, faults, batchSize, rounds, true, 32, 1, 3)
	defer cleanupOctopus(cluster)
	_ = cluster[0].Trans.Close()

	for nodeID := faults; nodeID < nodes; nodeID++ {
		go cluster[nodeID].HandleMsgLoop()
		go cluster[nodeID].RunLoop()
	}

	deadline := time.After(60 * time.Second)
	for nodeID := faults; nodeID < nodes; nodeID++ {
		select {
		case <-cluster[nodeID].statisticsFinish:
		case <-deadline:
			t.Fatalf("node%d did not finish the exact Octopus measurement window", nodeID)
		}
		metrics := cluster[nodeID].stats.CalculateMetrics(batchSize)
		maxPayloads := rounds * (nodes - faults)
		if metrics.BlockNum == 0 || metrics.BlockNum > maxPayloads || metrics.ValidBlockNum != metrics.BlockNum {
			t.Fatalf("node%d total/valid blocks = %d/%d, want 1..%d complete payloads",
				nodeID, metrics.BlockNum, metrics.ValidBlockNum, maxPayloads)
		}
		cluster[nodeID].Lock.RLock()
		consumerView := cluster[nodeID].consumerView
		cluster[nodeID].Lock.RUnlock()
		expectedDecisions := uint64(rounds * nodes)
		if consumerView != expectedDecisions {
			t.Fatalf("node%d consumer view = %d, want exact decision window %d",
				nodeID, consumerView, expectedDecisions)
		}
	}
}

func TestOctopusRootOnlyBestCaseEndToEnd(t *testing.T) {
	const (
		nodes        = 4
		rounds       = 4
		batchSize    = 4
		rowThreshold = 2
	)
	cluster := setupOctopusNodes(3, nodes, 0, batchSize, rounds, true, 32, rowThreshold, 6)
	defer cleanupOctopus(cluster)
	for _, node := range cluster {
		node.rootOnlyBestCase = true
		go node.HandleMsgLoop()
		go node.RunLoop()
	}

	deadline := time.After(60 * time.Second)
	for nodeID, node := range cluster {
		select {
		case <-node.statisticsFinish:
		case <-deadline:
			node.Lock.RLock()
			rqcCounts := make([]int, rounds+rowThreshold)
			for height := range rqcCounts {
				rqcCounts[height] = node.countReceivedRQCLocked(uint64(height))
			}
			consumerView := node.consumerView
			node.Lock.RUnlock()
			node.abaLock.RLock()
			started := len(node.abaStarted)
			instances := len(node.abaInstances)
			node.abaLock.RUnlock()
			t.Fatalf("node%d did not finish root-only best-case mode: view=%d RQCs=%v started=%d ABA containers=%d",
				nodeID, consumerView, rqcCounts, started, instances)
		}
		metrics := node.stats.CalculateMetrics(batchSize)
		if metrics.ValidBlockNum != rounds*nodes {
			t.Fatalf("node%d valid blocks = %d, want %d", nodeID, metrics.ValidBlockNum, rounds*nodes)
		}
		if node.abaInstanceNum < rounds/rowThreshold || node.abaInstanceNum > (rounds+rowThreshold)/rowThreshold {
			t.Fatalf("node%d ABA instances = %d, want only %d..%d root windows",
				nodeID, node.abaInstanceNum, rounds/rowThreshold, (rounds+rowThreshold)/rowThreshold)
		}
		for height := uint64(0); height < rounds; height++ {
			for proposerID := uint64(0); proposerID < nodes; proposerID++ {
				if node.ledger.BlockStatus[height][proposerID] != ResolvedRQC {
					t.Fatalf("node%d height=%d proposer=%d did not resolve as RQC",
						nodeID, height, proposerID)
				}
			}
		}
	}
}

func TestOctopus4NodesWithSpaceLogic(t *testing.T) {
	txSize := 200                         // Size of each transaction in bytes
	batchSize := 1000                     // Number of transactions per block
	rounds := 100                         // Number of consensus rounds to run (Total blocks = rounds * numNodes)
	useThresholdCrypto := true            // Whether to use threshold signatures
	abaRowThreshold := 10                 // How many rounds for 1 ABA instance (ABA blocks = abaRowThreshold * numNodes)
	producerSpace := abaRowThreshold + 10 // Producer space in number of blocks
	f := 3                                // Max faulty nodes
	n := 3*f + 1                          // Number of nodes

	logLevel := 3 // Log level for nodes: see https://pkg.go.dev/github.com/hashicorp/go-hclog@v1.6.3#Level
	nodes := setupOctopusNodes(logLevel, n, f, batchSize, rounds, useThresholdCrypto, txSize, abaRowThreshold, uint64(producerSpace))
	faulty := make(map[int]bool, f)
	for nodeID := 0; nodeID < f; nodeID++ {
		faulty[nodeID] = true
	}
	t.Logf("octopus faulty node indices: [0,%d)", f)
	statsNode := -1
	// Start core loops
	for i := 0; i < n; i++ {
		if faulty[i] {
			fmt.Printf("octopus node%d is faulty\n", i)
			nodes[i].IsFaulty = true
			_ = nodes[i].Trans.Close()
		} else {
			if statsNode == -1 {
				statsNode = i
			}
			fmt.Printf("octopus node%d starting loops\n", i)
			go nodes[i].RunLoop()
			go nodes[i].HandleMsgLoop()
		}
	}

	for i := 0; i < n; i++ {
		if !faulty[i] {
			<-nodes[i].statisticsFinish
		}
	}

	// Statistics may be calculated before every out-of-order ABA result has become
	// deliverable. Wait explicitly for the complete consecutive consumer prefix so
	// this test verifies AdvanceView rather than only an intermediate commit count.
	expectedConsumerView := uint64(rounds * n)
	viewDeadline := time.Now().Add(30 * time.Second)
	for {
		allAdvanced := true
		views := make(map[int]uint64)
		for i := 0; i < n; i++ {
			if faulty[i] {
				continue
			}
			nodes[i].Lock.RLock()
			views[i] = nodes[i].consumerView
			allAdvanced = allAdvanced && nodes[i].consumerView >= expectedConsumerView
			nodes[i].Lock.RUnlock()
		}
		if allAdvanced {
			break
		}
		if time.Now().After(viewDeadline) {
			t.Fatalf("consumer views did not reach %d: %v", expectedConsumerView, views)
		}
		time.Sleep(10 * time.Millisecond)
	}

	dir := t.TempDir()
	if err := nodes[statsNode].stats.ExportTimingDataToCSV(filepath.Join(dir, "timing.csv")); err != nil {
		t.Fatal(err)
	}
	if err := nodes[statsNode].stats.ExportMetricsToLog(filepath.Join(dir, "metrics.log"), batchSize); err != nil {
		t.Fatal(err)
	}

	cleanupOctopus(nodes)
}

func TestLookaheadAblationRequiresContiguousPrefix(t *testing.T) {
	n := newRowConsensusTestNode(4, 2)
	n.lookahead = 2
	if got := n.producerEnd(); got != 102 {
		t.Fatalf("producer end = %d", got)
	}
	for id := uint64(0); id < 3; id++ {
		addTestRQC(n, 3, id)
	}
	if got := n.collectABATriggerRequestsLocked(3); len(got) != 0 {
		t.Fatalf("missing first column: %+v", got)
	}
	for id := uint64(0); id < 3; id++ {
		addTestRQC(n, 2, id)
	}
	got := n.collectABATriggerRequestsLocked(2)
	if len(got) != 1 || got[0].value || got[0].end != 7 {
		t.Fatalf("missing trigger after receiving first column last: %+v", got)
	}
}
