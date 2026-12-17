package aleabft

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"strconv"
	"testing"
	"time"

	"octopus/broadcast_primitive/aba"
	"octopus/common/base"
	"octopus/common/testutil"
	"octopus/config"
	"octopus/sign"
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

func TestAgreementRoundCountMatchesConfiguredRounds(t *testing.T) {
	node := &Node{
		BaseNode:    &base.BaseNode{NodeNum: 8},
		roundNumber: 200,
	}

	if got, want := node.agreementRoundCount(), uint64(1600); got != want {
		t.Fatalf("agreement rounds = %d, want %d", got, want)
	}
}

func TestNewNodeFiltersConfiguredSilentFaultsFromNetworkPeers(t *testing.T) {
	conf := &config.Config{
		Name: "node1",
		ClusterIndex: map[string]int{
			"node0": 0,
			"node1": 1,
			"node2": 2,
			"node3": 3,
		},
		ClusterAddr: map[string]string{
			"node0": "10.0.0.1",
			"node1": "10.0.0.2",
			"node2": "10.0.0.3",
			"node3": "10.0.0.4",
		},
		ClusterPort: map[string]int{
			"node0": 9000,
			"node1": 9000,
			"node2": 9000,
			"node3": 9000,
		},
		ClusterAddrWithPorts: map[string]uint8{
			"10.0.0.1:9000": 0,
			"10.0.0.2:9000": 1,
			"10.0.0.3:9000": 2,
			"10.0.0.4:9000": 3,
		},
		FaultyNumber:  1,
		FaultyNodes:   []int{0},
		Round:         1,
		AleaQueueSize: 1,
	}

	node := NewNode(conf)
	if node.NodeNum != 4 || node.QuorumNum != 3 {
		t.Fatalf("committee/quorum = %d/%d, want 4/3", node.NodeNum, node.QuorumNum)
	}
	if _, ok := node.ClusterAddr["node0"]; ok {
		t.Fatal("silent node0 must be removed from Alea outbound peers")
	}
	if len(node.ClusterAddr) != 3 || len(node.ClusterAddrWithPorts) != 3 {
		t.Fatalf(
			"active peer maps = %d/%d, want 3/3",
			len(node.ClusterAddr),
			len(node.ClusterAddrWithPorts),
		)
	}
	if len(node.ClusterIndex) != 4 {
		t.Fatalf("logical membership = %d, want 4", len(node.ClusterIndex))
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

	var reference []delivery
	for i := range finished {
		node := nodes[i]
		node.vcbcLock.RLock()
		count := len(node.vcbcInstances)
		node.vcbcLock.RUnlock()
		if count == 0 || node.stats.CommittedBlockCount() == 0 {
			t.Fatalf("node %d did not broadcast or commit a block", i)
		}
		if reference == nil {
			reference = node.delivered
		}
		if !slices.Equal(node.delivered, reference) {
			t.Fatalf("node %d disagrees on ordered block IDs or payload hashes", i)
		}
		a := node.agreement
		if a.current != node.agreementRoundCount() || len(a.rounds) != 0 || len(a.early) != 0 {
			t.Fatalf("node %d cursor=%d, live rounds=%d, buffered rounds=%d", i, a.current, len(a.rounds), len(a.early))
		}
	}
}

func TestReleaseRoundDropsABAObjectAndRejectsLateRecreation(t *testing.T) {
	n, _ := windowNode(4)
	a := n.agreement
	n.queues.Enqueue(1, 0, []byte("ready"))
	a.advance()
	core := a.rounds[0].core
	for i := 0; i < 3; i++ {
		a.receive(0, aba.FINISHMsg{Sender: n.ClusterName[uint64(i)]})
	}
	a.advance()
	a.receive(0, aba.INITMsg{Sender: n.Name})
	a.receive(0, aba.BVALMsg{Sender: n.Name})
	if !core.IsReleased(0, 0) || a.current != 1 || a.rounds[0] != nil || len(a.early[0]) != 0 {
		t.Fatal("late message recreated a completed round")
	}
}

func TestRecoveryCacheRetainsOnlyBoundedDeliveredWindow(t *testing.T) {
	node := &Node{
		BaseNode:          &base.BaseNode{Name: "node0"},
		recovery:          make(map[string]FillerMsg),
		recoveryFloor:     make(map[uint64]uint64),
		recoveryRetention: 2,
	}
	defer node.CloseArchive()
	if got := calculateRecoveryRetention(1, 120); got != 8 {
		t.Fatalf("calculateRecoveryRetention(1, 120) = %d, want 8", got)
	}
	payload := make([]byte, 1024*1024)
	for slot := uint64(0); slot < 5; slot++ {
		payload[0] = byte(slot + 1)
		node.rememberRecoveryProof(0, slot, []byte("proof"))
		if got := len(node.recovery[node.recoveryKey(0, slot)].Value); got != 0 {
			t.Fatalf("pending slot %d duplicated %d payload bytes in recovery", slot, got)
		}
		node.rememberDeliveredRecovery(0, slot, payload)
	}

	node.pruneRecovery(0, 5)
	for slot := uint64(0); slot < 3; slot++ {
		if _, ok := node.recovery[node.recoveryKey(0, slot)]; ok {
			t.Fatalf("slot %d survived recovery cutoff", slot)
		}
		archived, ok := node.loadArchivedRecovery(0, slot)
		if !ok || len(archived.Value) != len(payload) || archived.Value[0] != byte(slot+1) || !bytes.Equal(archived.FinalSig, []byte("proof")) {
			t.Fatalf("slot %d missing or corrupted in recovery archive", slot)
		}
	}
	for slot := uint64(3); slot < 5; slot++ {
		if got := len(node.recovery[node.recoveryKey(0, slot)].Value); got != len(payload) {
			t.Fatalf("retained slot %d payload bytes = %d, want %d", slot, got, len(payload))
		}
	}
}
