package octopus

import (
	"crypto/ed25519"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/testutil"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/sign"
)

// setupOctopusNodes initializes nodes, networking, CBC, and ABA
func setupOctopusNodes(logLevel int, n int, f int, batchSize int, rounds int, useThresholdCrypto bool, txSize int, abaRowThreshold int, producerSpace uint64) []*Node {
	// Build node names and cluster maps dynamically for n nodes
	const basePort = 8100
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

	// Threshold signature keys with t = n-f for n nodes
	shares, pubPoly := sign.GenTSKeys(n-f, n)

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
	return &Node{
		BaseNode: &base.BaseNode{
			NodeNum:   nodeNum,
			QuorumNum: nodeNum - (nodeNum-1)/3,
			Logger:    hclog.NewNullLogger(),
		},
		abaRowThreshold: rowThreshold,
		ledger:          base.NewCommonLedger(),
		pendingBlocks:   make(map[uint64]map[uint64]*Block),
		resolvedBlocks:  make(map[uint64]uint8),
		producerSpace:   uint64(rowThreshold + 1),
		roundNumber:     100,
		nextHeight:      make(chan uint64, 1),
		stats:           base.NewStatistics(),
		abaStarted:      make(map[uint64]bool),
	}
}

func addTestRQC(node *Node, epoch, proposerID uint64) {
	if node.pendingBlocks[epoch] == nil {
		node.pendingBlocks[epoch] = make(map[uint64]*Block)
	}
	node.pendingBlocks[epoch][proposerID] = &Block{
		ProposerID:  proposerID,
		Epoch:       epoch,
		BlockStatus: UnresolvedRQC,
		Timestamp:   1,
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

func TestCollectABATriggerRequestsLockedUsesLookAheadQuorum(t *testing.T) {
	node := newRowConsensusTestNode(4, 3)
	for epoch := uint64(3); epoch < 6; epoch++ {
		for proposerID := uint64(0); proposerID < 3; proposerID++ {
			addTestRQC(node, epoch, proposerID)
		}
	}

	requests := node.collectABATriggerRequestsLocked(5)
	if len(requests) != 1 {
		t.Fatalf("expected one previous-batch root request, got %d", len(requests))
	}
	request := requests[0]
	if request.instanceHeight != 0 || request.start != 0 || request.end != 11 || request.value {
		t.Fatalf("unexpected look-ahead root request: %+v", request)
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
	faulty := testutil.RandomFaultySet(n, f)
	t.Logf("octopus faulty node indices: %v", testutil.FaultyIndices(faulty))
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

	// Create stats directory if it doesn't exist
	_, errDir := exec.Command("mkdir", "-p", "./stats").Output()
	if errDir != nil {
		t.Logf("Warning: Failed to create stats directory: %v", errDir)
	}
	// Export timing data to CSV and generate plots
	csvFile := fmt.Sprintf("./stats/octopus_data_node%d.csv", statsNode)
	err := nodes[statsNode].stats.ExportTimingDataToCSV(csvFile)
	logFile := fmt.Sprintf("./stats/octopus_data_node%d.log", statsNode)
	errLog := nodes[statsNode].stats.ExportMetricsToLog(logFile, batchSize)
	if err != nil || errLog != nil {
		t.Logf("Warning: Failed to export to %s or %s: %v, %v", csvFile, logFile, err, errLog)
	} else {
		fmt.Printf("Timing data exported to %s and metrics exported to %s\n", csvFile, logFile)

		// Automatically run Python plotting script
		pythonPath := "../benchmark/.venv/bin/python"
		if runtime.GOOS == "windows" {
			pythonPath = "../benchmark/.venv/Scripts/python.exe"
		}
		cmd := exec.Command(pythonPath, "../benchmark/local/plot_timing.py", csvFile)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("Warning: Failed to run plotting script: %v\n%s", err, string(output))
		} else {
			fmt.Printf("Plot generated successfully:\n%s\n", string(output))
		}
	}

	cleanupOctopus(nodes)
}
