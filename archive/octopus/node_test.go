package octopus

import (
	"crypto/ed25519"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"testing"
	"time"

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
