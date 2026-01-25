package octopus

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

// Cluster definitions mirroring the wahoo test pattern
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
	"node0": 8100,
	"node1": 8110,
	"node2": 8120,
	"node3": 8130,
}

// setupOctopusNodes initializes nodes, networking, CBC, and ABA
func setupOctopusNodes(logLevel int, batchSize int, rounds int, useThresholdCrypto bool, txSize int, abaRowThreshold int, producerSpace uint64) []*Node {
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
	for i := 0; i < 4; i++ {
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

// func TestOctopus4NodesBasic(t *testing.T) {
// 	// logLevel=1 (Debug) so we can see VAL receive logs (Info also shows)
// 	nodes := setupOctopusNodes(3, 100, 100, true)
// 	// Start core loops
// 	for i := 0; i < 4; i++ {
// 		fmt.Printf("octopus node%d starting loops\n", i)

// 		go nodes[i].HandleMsgLoop()
// 		go nodes[i].RunLoopBlockEveryHeight()
// 	}

// 	for i := 0; i < 4; i++ {
// 		<-nodes[i].statisticsFinish
// 	}

// 	cleanupOctopus(nodes)
// }

func TestOctopus4NodesWithSpaceLogic(t *testing.T) {
	txSize := 200							// Size of each transaction in bytes
	batchSize := 1000						// Number of transactions per block
	rounds := 1000							// Number of consensus rounds to run (Total blocks = rounds * numNodes)
	useThresholdCrypto := true				// Whether to use threshold signatures
	abaRowThreshold := 20					// How many rounds for 1 ABA instance (ABA blocks = abaRowThreshold * numNodes)
	producerSpace := abaRowThreshold + 10	// Producer space in number of blocks

	logLevel := 3							// Log level for nodes: see https://pkg.go.dev/github.com/hashicorp/go-hclog@v1.6.3#Level
	nodes := setupOctopusNodes(logLevel, batchSize, rounds, useThresholdCrypto, txSize, abaRowThreshold, uint64(producerSpace))
	// Start core loops
	for i := 0; i < 4; i++ {
		fmt.Printf("octopus node%d starting loops\n", i)

		go nodes[i].HandleMsgLoop()
		go nodes[i].RunLoop()
	}

	for i := 0; i < 4; i++ {
		<-nodes[i].statisticsFinish
	}

	// Create stats directory if it doesn't exist
	_, errDir := exec.Command("mkdir", "-p", "./stats").Output()
	if errDir != nil {
		t.Logf("Warning: Failed to create stats directory: %v", errDir)
	}
	// Export timing data to CSV and generate plots
	csvFile := "./stats/octopus_data_node0.csv"
	err := nodes[0].stats.ExportTimingDataToCSV(csvFile)
	logFile := "./stats/octopus_data_node0.log"
	errLog := nodes[0].stats.ExportMetricsToLog(logFile, batchSize)
	if err != nil || errLog != nil {
		t.Logf("Warning: Failed to export to %s or %s: %v, %v", csvFile, logFile, err, errLog)
	} else {
		fmt.Printf("Timing data exported to %s and metrics exported to %s\n", csvFile, logFile)

		// Automatically run Python plotting script
		cmd := exec.Command("python", "../scripts/plot_timing.py", csvFile)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("Warning: Failed to run plotting script: %v\n%s", err, string(output))
		} else {
			fmt.Printf("Plot generated successfully:\n%s\n", string(output))
		}
	}

	cleanupOctopus(nodes)
}
