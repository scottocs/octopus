package dumbong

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
	faulty := testutil.RandomFaultySet(n, f)
	t.Logf("dumbo-ng faulty node indices: %v", testutil.FaultyIndices(faulty))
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
