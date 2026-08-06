package dumbong

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/smvba"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

// setupDumboNGNodes initializes nodes and networking for Dumbo-NG
func setupDumboNGNodes(logLevel int, n int, f int, batchSize int, rounds int, useThresholdCrypto bool, txSize int) []*Node {
	// Build node names and cluster maps dynamically for n nodes
	const basePort = 9200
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
		confs[i].FaultyNumber = f
		for nodeID := 0; nodeID < f; nodeID++ {
			confs[i].FaultyNodes = append(confs[i].FaultyNodes, nodeID)
		}
		nodes[i] = NewNode(confs[i])
		if err := nodes[i].StartP2PListen(); err != nil {
			panic(err)
		}
	}

	// Establish connections
	for i := 0; i < n; i++ {
		go nodes[i].EstablishP2PConns()
	}

	// Allow connection establishment
	time.Sleep(2 * time.Second)
	return nodes
}

func cleanupDumboNG(nodes []*Node) {
	for _, n := range nodes {
		n.Stop()
	}
}

func TestMeasurementDoneSignalIsIdempotent(t *testing.T) {
	node := &Node{measurementDone: make(chan struct{})}
	node.signalMeasurementDone()
	node.signalMeasurementDone()

	select {
	case <-node.measurementDone:
	default:
		t.Fatal("measurement completion channel was not closed")
	}
}

func TestCommitStatisticsCountOnlyMeasuredActivePayloadBlocks(t *testing.T) {
	node := &Node{
		BaseNode: &base.BaseNode{
			NodeNum:      4,
			ClusterIndex: map[string]uint64{"node0": 0, "node1": 1, "node2": 2},
			FaultyNodes:  map[uint64]bool{1: true},
			Logger:       hclog.NewNullLogger(),
		},
		ledger: base.NewCommonLedger(),
		rounds: 2,
		stats:  base.NewStatistics(),
	}

	node.commitBlock(1, &Block{
		Proposer:     "node0",
		ProposerID:   0,
		Epoch:        1,
		Timestamp:    1,
		Transactions: [][]byte{{1}},
	})
	node.commitBlock(1, &Block{
		Proposer:     "node1",
		ProposerID:   1,
		Epoch:        1,
		Timestamp:    1,
		Transactions: [][]byte{{1}},
	})
	node.commitBlock(1, &Block{
		Proposer:   "node2",
		ProposerID: 2,
		Epoch:      1,
		Timestamp:  1,
	})
	node.commitBlock(3, &Block{
		Proposer:     "node0",
		ProposerID:   0,
		Epoch:        3,
		Timestamp:    1,
		Transactions: [][]byte{{1}},
	})

	if got := node.stats.CommittedBlockCount(); got != 1 {
		t.Fatalf("measured committed blocks = %d, want 1", got)
	}
}

func TestPayloadRetentionBudgetAndPruning(t *testing.T) {
	if got := calculatePayloadRetentionSlots(96, 2000, 200); got != 6 {
		t.Fatalf("WAN96 retention slots = %d, want 6", got)
	}
	if got := calculatePayloadRetentionSlots(1, 1, 1); got != maxPayloadRetentionSlots {
		t.Fatalf("small payload retention = %d, want cap %d", got, maxPayloadRetentionSlots)
	}
	if got := calculatePayloadRetentionSlots(1000, 100000, 1000); got != minPayloadRetentionSlots {
		t.Fatalf("large payload retention = %d, want floor %d", got, minPayloadRetentionSlots)
	}

	node := &Node{
		orderedIndices:   map[uint64]uint64{0: 10, 1: 5},
		payloadRetention: 3,
		fixedTX: FixedTXRecord{
			0: {7: &Block{}, 8: &Block{}},
			1: {2: &Block{}, 3: &Block{}},
		},
		receivedBlocks: map[uint64]map[uint64]*Block{
			2: {1: &Block{}},
			7: {0: &Block{}},
			8: {0: &Block{}},
		},
	}
	node.pruneCommittedPayloadsLocked()

	if _, ok := node.fixedTX[0][7]; ok {
		t.Fatal("fixed payload outside proposer 0 retention window survived")
	}
	if node.fixedTX[0][8] == nil || node.fixedTX[1][3] == nil {
		t.Fatal("payload inside retention window was pruned")
	}
	if _, ok := node.receivedBlocks[7]; ok {
		t.Fatal("received payload outside retention window survived")
	}
	if node.receivedBlocks[8][0] == nil {
		t.Fatal("recent received payload was pruned")
	}
}

func TestLedgerStoresCompactBlocks(t *testing.T) {
	node := &Node{
		BaseNode: &base.BaseNode{
			NodeNum:      1,
			ClusterIndex: map[string]uint64{"node0": 0},
			FaultyNodes:  map[uint64]bool{},
			Logger:       hclog.NewNullLogger(),
		},
		ledger: base.NewCommonLedger(),
		rounds: 2,
		stats:  base.NewStatistics(),
	}
	block := &Block{
		Proposer:         "node0",
		ProposerID:       0,
		Epoch:            1,
		Timestamp:        1,
		Transactions:     [][]byte{{1, 2, 3}},
		PrevThresholdSig: []byte{4, 5, 6},
	}
	node.receiveBlock(1, block)
	stored := node.ledger.Blocks[1][0]
	if len(stored.Transactions) != 0 || len(stored.PrevThresholdSig) != 0 {
		t.Fatal("received ledger block retained payload or previous certificate")
	}
	if len(block.Transactions) == 0 || len(block.PrevThresholdSig) == 0 {
		t.Fatal("compacting ledger mutated the recovery-cache block")
	}

	node.commitBlock(1, block)
	stored = node.ledger.Blocks[1][0]
	if len(stored.Transactions) != 0 || len(stored.PrevThresholdSig) != 0 {
		t.Fatal("committed ledger block retained payload or previous certificate")
	}
}

func TestBroadcastVoteStateReleasedAfterCertification(t *testing.T) {
	node := &Node{
		BaseNode: &base.BaseNode{
			Index:     0,
			NodeNum:   4,
			QuorumNum: 2,
			Logger:    hclog.NewNullLogger(),
		},
		broadcastVotes:     make(map[uint64]map[uint64]map[string]bool),
		broadcastVoteSigs:  make(map[uint64]map[uint64]map[string][]byte),
		thresholdSigs:      make(map[uint64]map[uint64][]byte),
		broadcastCertified: make(map[uint64]bool),
		voteReady:          make(map[uint64]chan struct{}),
	}

	node.handleBroadcastVote(&BroadcastVoteMsg{Proposer: "node1", Epoch: 5, ProposerID: 0, SigShare: []byte("s1")})
	node.handleBroadcastVote(&BroadcastVoteMsg{Proposer: "node2", Epoch: 5, ProposerID: 0, SigShare: []byte("s2")})

	if !node.broadcastCertified[5] || len(node.thresholdSigs[5][0]) == 0 {
		t.Fatal("vote quorum did not retain its compact certificate")
	}
	if _, ok := node.broadcastVotes[5]; ok {
		t.Fatal("vote sender map survived certification")
	}
	if _, ok := node.broadcastVoteSigs[5]; ok {
		t.Fatal("vote share map survived certification")
	}
	node.waitForVoteShares(5)
	if _, ok := node.voteReady[5]; ok {
		t.Fatal("vote-ready channel survived consumption")
	}
}

func TestRetireMVBAEpochDropsStateAndRejectsRecreation(t *testing.T) {
	componentConfig := &smvba.ComponentConfig{
		NodeName:             "node0",
		ProtocolName:         "DumboNG",
		ClusterAddr:          map[string]string{"node0": "127.0.0.1"},
		ClusterPort:          map[string]int{"node0": 9000},
		ClusterAddrWithPorts: map[string]uint8{"127.0.0.1:9000": 0},
		NodeNum:              1,
		QuorumNum:            1,
		GetTransport:         func() *conn.NetworkTransport { return nil },
	}
	node := &Node{
		BaseNode:         &base.BaseNode{Logger: hclog.NewNullLogger()},
		mvbaInstances:    make(map[uint64]*MVBAInstance),
		mvbaRetired:      make(map[uint64]bool),
		mvbaEpochStarted: make(map[uint64]bool),
		smvbaFactory:     smvba.NewSMVBAComponentFactory(componentConfig, nil, nil, nil),
	}
	inst := node.getOrCreateMVBAInstance(7)
	inst.OriginalWiData = []byte("large Wi")
	inst.PB1Values["node0"] = []byte("payload")
	inst.pb1LockReceived["node0"] = &BroadcastVoteMsg{SigShare: []byte("share")}
	if node.getOrCreateSMVBAPB1(7, 0) == nil {
		t.Fatal("failed to create pre-retirement component")
	}

	node.retireMVBAEpoch(7)

	if !node.mvbaRetired[7] {
		t.Fatal("MVBA retirement tombstone missing")
	}
	if _, ok := node.mvbaInstances[7]; ok {
		t.Fatal("MVBA instance survived retirement")
	}
	if node.getOrCreateMVBAInstance(7) != nil || node.getOrCreateSMVBAPB1(7, 1) != nil {
		t.Fatal("late access recreated retired MVBA state")
	}
	if inst.pb1LockReceived != nil || len(inst.PB1Values) != 0 || !inst.IsRetired() {
		t.Fatal("retired instance retained protocol payload state")
	}

	node.handleFinishMsg(&FINISHMsg{Proposer: "node0", ID: 7})
	if _, ok := node.mvbaInstances[7]; ok {
		t.Fatal("late FINISH recreated a retired MVBA instance")
	}
}

func TestCertifiedVectorReferencesPreviousPayload(t *testing.T) {
	first := &Block{
		Proposer:     "node0",
		ProposerID:   0,
		Epoch:        1,
		Transactions: [][]byte{{1, 2, 3}},
	}
	certificate := []byte{9, 8, 7}
	second := &Block{
		Proposer:         "node0",
		ProposerID:       0,
		Epoch:            2,
		Transactions:     [][]byte{{4, 5, 6}},
		PrevThresholdSig: certificate,
	}
	node := &Node{
		BaseNode: &base.BaseNode{Logger: hclog.NewNullLogger()},
		receivedBlocks: map[uint64]map[uint64]*Block{
			1: {0: first},
			2: {0: second},
		},
		currentCertVector: make(CertVector),
	}

	node.updateCertifiedVector(0, 2)

	entry := node.currentCertVector[0]
	if entry == nil || entry.Current != 1 {
		t.Fatalf("certified current = %+v, want slot 1", entry)
	}
	if !bytes.Equal(entry.ThresholdSig, certificate) {
		t.Fatalf("threshold signature = %v, want %v", entry.ThresholdSig, certificate)
	}
	expectedDigest := utils.GenMsgHashSum([]byte{1, 2, 3})
	if !bytes.Equal(entry.Digest, expectedDigest) {
		t.Fatalf("digest = %x, want previous payload digest %x", entry.Digest, expectedDigest)
	}
}

func TestDumboNGExactWindowWithSilentFault(t *testing.T) {
	const (
		nodes     = 4
		faults    = 1
		rounds    = 10
		batchSize = 4
	)
	cluster := setupDumboNGNodes(3, nodes, faults, batchSize, rounds, true, 32)
	defer cleanupDumboNG(cluster)

	for nodeID := faults; nodeID < nodes; nodeID++ {
		go cluster[nodeID].Start()
	}

	deadline := time.After(60 * time.Second)
	for nodeID := faults; nodeID < nodes; nodeID++ {
		select {
		case <-cluster[nodeID].statisticsFinish:
		case <-deadline:
			t.Fatalf("node%d did not finish the exact Dumbo-NG measurement window", nodeID)
		}
		metrics := cluster[nodeID].stats.CalculateMetrics(batchSize)
		expected := rounds * (nodes - faults)
		if metrics.BlockNum != expected || metrics.ValidBlockNum != expected {
			t.Fatalf("node%d total/valid blocks = %d/%d, want %d/%d",
				nodeID, metrics.BlockNum, metrics.ValidBlockNum, expected, expected)
		}
	}
}

// TestDumboNG4NodesBasic tests basic functionality with 4 nodes for 1 round
func TestDumboNG4NodesBasic(t *testing.T) {
	txSize := 200              // Size of each transaction in bytes
	batchSize := 1000          // Number of transactions per block
	rounds := 100              // Number of consensus rounds to run (Total blocks = rounds * numNodes)
	useThresholdCrypto := true // Whether to use threshold signatures
	f := 3                     // Max faulty nodes
	n := 3*f + 1               // Number of nodes

	logLevel := 3 // Log level for nodes: see https://pkg.go.dev/github.com/hashicorp/go-hclog@v1.6.3#Level
	nodes := setupDumboNGNodes(logLevel, n, f, batchSize, rounds, useThresholdCrypto, txSize)
	faulty := make(map[int]bool, f)
	for nodeID := 0; nodeID < f; nodeID++ {
		faulty[nodeID] = true
	}
	t.Logf("dumbo-ng faulty node indices: [0,%d)", f)
	statsNode := -1

	// Start all nodes
	for i := 0; i < n; i++ {
		if faulty[i] {
			fmt.Printf("dumbo-ng node%d is faulty\n", i)
			nodes[i].IsFaulty = true
			_ = nodes[i].Trans.Close()
		} else {
			if statsNode == -1 {
				statsNode = i
			}
			fmt.Printf("dumbo-ng node%d starting loops\n", i)
			go nodes[i].Start()
		}
	}

	for i := 0; i < n; i++ {
		if !faulty[i] {
			<-nodes[i].statisticsFinish
		}
	}

	// Create stats directory if it doesn't exist
	_, errDir := exec.Command("mkdir", "-p", "./stats").Output()
	if errDir != nil {
		t.Logf("Warning: Failed to create stats directory: %v", errDir)
	}
	// Export timing data to CSV
	csvFile := fmt.Sprintf("./stats/dumbo_data_node%d.csv", statsNode)
	err := nodes[statsNode].stats.ExportTimingDataToCSV(csvFile)
	logFile := fmt.Sprintf("./stats/dumbo_data_node%d.log", statsNode)
	errLog := nodes[statsNode].stats.ExportMetricsToLog(logFile, batchSize)
	if err != nil || errLog != nil {
		t.Logf("Warning: Failed to export timing or metrics data: %v, %v", err, errLog)
	} else {
		fmt.Printf("Timing data exported to %s and metrics data exported to %s\n", csvFile, logFile)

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

	cleanupDumboNG(nodes)
}
