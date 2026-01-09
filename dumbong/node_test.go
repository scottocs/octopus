package dumbong

import (
	"crypto/ed25519"
	"fmt"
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
func setupDumboNGNodes(logLevel int, batchSize int, rounds int) []*Node {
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
	// logLevel=1 (Debug level) to see protocol execution details
	rounds := 2
	nodes := setupDumboNGNodes(1, 10, rounds)

	// Start all nodes
	for i := 0; i < 4; i++ {
		fmt.Printf("dumbo-ng node%d starting\n", i)
		go nodes[i].Start()
	}

	// Wait for rounds to complete
	// Monitor each node until they have decided at least 'rounds' epochs
	// Each epoch needs n-f blocks from different nodes
	targetEpochs := rounds
	done := make(chan bool, 1)

	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()

		for {
			<-ticker.C
			allNodesReady := true

			for i := 0; i < 4; i++ {
				nodes[i].mvbaLock.RLock()
				decidedCount := 0
				for _, mvba := range nodes[i].mvbaInstances {
					if mvba.status == MVBAStatusDecided {
						decidedCount++
					}
				}
				nodes[i].mvbaLock.RUnlock()

				if decidedCount < targetEpochs {
					allNodesReady = false
					break
				}
			}

			if allNodesReady {
				done <- true
				return
			}
		}
	}()

	// Wait for completion or timeout
	select {
	case <-done:
		fmt.Printf("All nodes completed %d epochs\n", targetEpochs)
	case <-time.After(60 * time.Second):
		t.Fatal("Test timed out after 60 seconds")
	}

	// Print statistics for each node
	for i := 0; i < 4; i++ {
		nodes[i].mvbaLock.RLock()
		decidedCount := 0
		for _, mvba := range nodes[i].mvbaInstances {
			if mvba.status == MVBAStatusDecided {
				decidedCount++
			}
		}
		nodes[i].mvbaLock.RUnlock()

		nodes[i].lock.RLock()
		committedBlocks := len(nodes[i].stats.blockLatencies)
		nodes[i].lock.RUnlock()

		fmt.Printf("Node %d: %d epochs decided, %d blocks committed\n", i, decidedCount, committedBlocks)

		if decidedCount < targetEpochs {
			t.Errorf("Node %d: Expected at least %d decided epochs, got %d", i, targetEpochs, decidedCount)
		}
	}

	cleanupDumboNG(nodes)
}
