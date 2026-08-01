package aleabft

import (
	"crypto/ed25519"
	"strconv"
	"testing"
	"time"

	"github.com/scottocs/octopus/common/testutil"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/sign"
)

func setupAleaNodes(logLevel int, n int, f int, batchSize int, rounds int, useThresholdCrypto bool, txSize int) []*Node {
	const basePort = 8300

	names := make([]string, n)
	clusterAddrWithPorts := make(map[string]uint8)
	clusterIndex := make(map[string]int)
	clusterAddr := make(map[string]string)
	clusterPort := make(map[string]int)

	for i := 0; i < n; i++ {
		name := "node" + strconv.Itoa(i)
		addr := "127.0.0.1"
		port := basePort + i

		names[i] = name
		clusterAddrWithPorts[addr+":"+strconv.Itoa(port)] = uint8(i)
		clusterIndex[name] = i
		clusterAddr[name] = addr
		clusterPort[name] = port
	}

	privKeys := make([]ed25519.PrivateKey, n)
	pubKeys := make([]ed25519.PublicKey, n)
	for i := 0; i < n; i++ {
		privKeys[i], pubKeys[i] = sign.GenED25519Keys()
	}
	pubKeyMap := make(map[string]ed25519.PublicKey)
	for i := 0; i < n; i++ {
		pubKeyMap[names[i]] = pubKeys[i]
	}

	shares, pubPoly := sign.GenTSKeys(n-f, n)

	confs := make([]*config.Config, n)
	nodes := make([]*Node, n)
	for i := 0; i < n; i++ {
		confs[i] = config.New(
			names[i],
			10,
			clusterIndex,
			clusterAddr,
			clusterPort,
			nil,
			clusterAddrWithPorts,
			nil,
			pubKeyMap,
			privKeys[i],
			pubPoly,
			shares[i],
			logLevel,
			false,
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

	for i := 0; i < n; i++ {
		go nodes[i].EstablishP2PConns()
	}
	time.Sleep(2 * time.Second)

	return nodes
}

func cleanupAleaNodes(nodes []*Node) {
	for _, n := range nodes {
		if n != nil && n.Trans != nil {
			_ = n.Trans.Close()
		}
	}
}

func TestAleaBFT4NodesBasic(t *testing.T) {
	txSize := 250
	batchSize := 1000
	rounds := 100
	useThresholdCrypto := true
	f := 1
	n := 3*f + 1
	logLevel := 3

	nodes := setupAleaNodes(logLevel, n, f, batchSize, rounds, useThresholdCrypto, txSize)
	defer cleanupAleaNodes(nodes)

	faulty := testutil.RandomFaultySet(n, f)
	t.Logf("aleabft faulty node indices: %v", testutil.FaultyIndices(faulty))
	for i := 0; i < n; i++ {
		if faulty[i] {
			nodes[i].IsFaulty = true
			_ = nodes[i].Trans.Close()
			continue
		}
		go nodes[i].Start()
	}

	finished := make(map[int]bool)
	deadline := time.Now().Add(300 * time.Second)
	lastUpdate := time.Now()
	for len(finished) < n-f && time.Now().Before(deadline) {
		for i := 0; i < n; i++ {
			if faulty[i] {
				continue
			}
			if finished[i] {
				continue
			}
			select {
			case <-nodes[i].statisticsFinish:
				finished[i] = true
			default:
			}
		}

		// Log progress every 10 seconds
		if time.Since(lastUpdate) > 10*time.Second {
			t.Logf("Progress: %d/%d nodes finished", len(finished), n-f)
			lastUpdate = time.Now()
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(finished) < n-f {
		var unfinished []int
		for i := 0; i < n; i++ {
			if faulty[i] {
				continue
			}
			if !finished[i] {
				unfinished = append(unfinished, i)
			}
		}
		t.Fatalf("timeout waiting for at least %d nodes to finish, got %d. Unfinished nodes: %v", n-f, len(finished), unfinished)
	}

	for i := range finished {
		if len(nodes[i].vcbcInstances) == 0 {
			t.Fatalf("node %d should have created VCBC instances", i)
		}
		if len(nodes[i].abaInstances) == 0 {
			t.Fatalf("node %d should have created ABA instances", i)
		}
		if nodes[i].stats.CommittedBlockCount() == 0 {
			t.Fatalf("node %d should commit at least one block", i)
		}
	}
}
