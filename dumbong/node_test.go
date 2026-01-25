package dumbong

import (
	"crypto/ed25519"
	"fmt"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/sign"
)

// Cluster definitions for testing
var testClusterIndex = map[string]int{
	"node0": 0,
	"node1": 1,
	"node2": 2,
	"node3": 3,
}

var testClusterAddr = map[string]string{
	"node0": "127.0.0.1",
	"node1": "127.0.0.1",
	"node2": "127.0.0.1",
	"node3": "127.0.0.1",
}

var testClusterPort = map[string]int{
	"node0": 9200,
	"node1": 9210,
	"node2": 9220,
	"node3": 9230,
}

// setupDumboNGNodes initializes nodes and networking for Dumbo-NG
func setupDumboNGNodes(logLevel int, batchSize int, rounds int, useThresholdCrypto bool, txSize int) []*Node {
	names := make([]string, 4)
	clusterAddrWithPorts := make(map[string]uint8)
	for name, addr := range testClusterAddr {
		rn := []rune(name)
		i, _ := strconv.Atoi(string(rn[4:]))
		names[i] = name
		clusterAddrWithPorts[addr+":"+strconv.Itoa(testClusterPort[name])] = uint8(i)
	}

	// Generate ED25519 keys
	privKeys := make([]ed25519.PrivateKey, 4)
	pubKeys := make([]ed25519.PublicKey, 4)
	for i := 0; i < 4; i++ {
		privKeys[i], pubKeys[i] = sign.GenED25519Keys()
	}
	pubKeyMap := make(map[string]ed25519.PublicKey)
	for i := 0; i < 4; i++ {
		pubKeyMap[names[i]] = pubKeys[i]
	}

	// Threshold signature keys (t = 3, n = 4)
	shares, pubPoly := sign.GenTSKeys(3, 4)

	// Configs and nodes
	confs := make([]*config.Config, 4)
	nodes := make([]*Node, 4)
	for i := 0; i < 4; i++ {
		confs[i] = config.New(
			names[i],
			10, // maxPool
			testClusterIndex,
			testClusterAddr,
			testClusterPort,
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
	for i := 0; i < 4; i++ {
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
	rounds := 500              // Number of consensus rounds to run (Total blocks = rounds * numNodes)
	useThresholdCrypto := true // Whether to use threshold signatures

	logLevel := 3 // Log level for nodes: see https://pkg.go.dev/github.com/hashicorp/go-hclog@v1.6.3#Level
	nodes := setupDumboNGNodes(logLevel, batchSize, rounds, useThresholdCrypto, txSize)

	// Start all nodes
	for i := 0; i < 4; i++ {
		fmt.Printf("dumbo-ng node%d starting\n", i)
		go nodes[i].Start()
	}

	// Wait for all nodes to finish with timeout
	done := make(chan bool, 1)
	go func() {
		for i := 0; i < 4; i++ {
			<-nodes[i].statisticsFinish
		}
		done <- true
	}()

	select {
	case <-done:
		// Test completed successfully
	case <-time.After(120 * time.Second):
		t.Fatal("Test timed out after 120 seconds")
	}

	// Create stats directory if it doesn't exist
	_, errDir := exec.Command("mkdir", "-p", "./stats").Output()
	if errDir != nil {
		t.Logf("Warning: Failed to create stats directory: %v", errDir)
	}
	// Export timing data to CSV
	csvFile := "./stats/dumbo_data_node0.csv"
	err := nodes[0].stats.ExportTimingDataToCSV(csvFile)
	logFile := "./stats/dumbo_data_node0.log"
	errLog := nodes[0].stats.ExportMetricsToLog(logFile, batchSize)
	if err != nil || errLog != nil {
		t.Logf("Warning: Failed to export timing or metrics data: %v, %v", err, errLog)
	} else {
		fmt.Printf("Timing data exported to %s and metrics data exported to %s\n", csvFile, logFile)

		// Automatically run Python plotting script
		cmd := exec.Command("python", "../scripts/plot_timing.py", csvFile)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("Warning: Failed to run plotting script: %v\n%s", err, string(output))
		} else {
			fmt.Printf("Plot generated successfully:\n%s\n", string(output))
		}
	}

	cleanupDumboNG(nodes)
}
