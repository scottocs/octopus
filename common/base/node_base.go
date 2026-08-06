package base

import (
	"crypto/ed25519"
	"fmt"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/common/quorum"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/share"
)

// BaseNode contains common fields shared across all BFT protocol implementations
type BaseNode struct {
	Name   string
	Lock   sync.RWMutex
	Logger hclog.Logger

	NodeNum   int
	QuorumNum int

	Index                uint64            // node/proposer index
	ClusterIndex         map[string]uint64 // map from name to node index
	ClusterName          map[uint64]string // map from index to node name
	ClusterAddr          map[string]string // map from name to address
	ClusterPort          map[string]int    // map from name to p2pPort
	ClusterAddrWithPorts map[string]uint8  // map from addr:port to index
	IsFaulty             bool              // true indicates this node is faulty
	ConfiguredFaults     int               // explicit silent faults in this run
	FaultyNodes          map[uint64]bool   // logical nodes omitted from networking

	MaxPool                 int
	MaxActiveConnsPerTarget int
	Trans                   *conn.NetworkTransport
	BatchSize               int
	TxSize                  int // Transaction size in bytes

	// ED25519 signature
	PublicKeyMap map[string]ed25519.PublicKey
	PrivateKey   ed25519.PrivateKey

	// Threshold signature
	TsPublicKey  *share.PubPoly
	TsPrivateKey *share.PriShare

	ReflectedTypesMap map[uint8]reflect.Type
}

// ConfigureSilentFaults keeps the full committee size and cryptographic
// membership while removing silent nodes from outbound connection maps. This
// models crash faults without dialing nonexistent ECS instances.
func (n *BaseNode) ConfigureSilentFaults(faults int, faultyNodes []int) {
	if faults < 0 || faults >= n.NodeNum || len(faultyNodes) != faults {
		panic("invalid configured silent fault set")
	}
	n.ConfiguredFaults = faults
	n.FaultyNodes = make(map[uint64]bool, faults)
	for _, nodeID := range faultyNodes {
		if nodeID < 0 || nodeID >= n.NodeNum || n.FaultyNodes[uint64(nodeID)] {
			panic("invalid configured silent fault node")
		}
		n.FaultyNodes[uint64(nodeID)] = true
	}

	activeAddr := make(map[string]string, n.NodeNum-faults)
	activePort := make(map[string]int, n.NodeNum-faults)
	activeAddrWithPorts := make(map[string]uint8, n.NodeNum-faults)
	for name, addr := range n.ClusterAddr {
		nodeID, ok := n.ClusterIndex[name]
		if !ok || n.FaultyNodes[nodeID] {
			continue
		}
		activeAddr[name] = addr
		activePort[name] = n.ClusterPort[name]
		activeAddrWithPorts[addr+":"+strconv.Itoa(n.ClusterPort[name])] = uint8(nodeID)
	}
	n.ClusterAddr = activeAddr
	n.ClusterPort = activePort
	n.ClusterAddrWithPorts = activeAddrWithPorts
}

// ActiveNodeCount returns the number of provisioned, correct logical nodes.
func (n *BaseNode) ActiveNodeCount() int {
	return n.NodeNum - n.ConfiguredFaults
}

// GetQuorumSize returns the quorum size (n - f)
func (n *BaseNode) GetQuorumSize() int {
	return n.QuorumNum
}

// GetNodeNum returns the total number of nodes
func (n *BaseNode) GetNodeNum() int {
	return n.NodeNum
}

// GetFaultyNum returns the maximum number of faulty nodes
func (n *BaseNode) GetFaultyNum() int {
	return quorum.MaxFaults(n.NodeNum)
}

// PrepareBaseNodeParams prepares common parameters for BaseNode creation from config
func PrepareBaseNodeParams(conf *config.Config) (
	newClusterIndex map[string]uint64,
	nodeNum int,
	quorumNum int,
	index uint64,
) {
	// Convert cluster index to uint64
	newClusterIndex = make(map[string]uint64)
	for k, v := range conf.ClusterIndex {
		newClusterIndex[k] = uint64(v)
	}

	// Calculate nodeNum and quorumNum
	nodeNum = len(conf.ClusterAddr)
	quorumNum = quorum.Size(nodeNum)

	// Get this node's index
	index = newClusterIndex[conf.Name]

	return
}

// NewBaseNode creates and initializes a BaseNode with common fields
func NewBaseNode(
	name string,
	index uint64,
	nodeNum int,
	quorumNum int,
	clusterIndex map[string]uint64,
	clusterAddr map[string]string,
	clusterPort map[string]int,
	clusterAddrWithPorts map[string]uint8,
	publicKeyMap map[string]ed25519.PublicKey,
	privateKey ed25519.PrivateKey,
	tsPublicKey *share.PubPoly,
	tsPrivateKey *share.PriShare,
	isFaulty bool,
	maxPool int,
	batchSize int,
	txSize int,
	logLevel int,
	protocolName string,
) *BaseNode {
	// Create reverse mapping from index to name
	clusterName := make(map[uint64]string)
	for name, idx := range clusterIndex {
		clusterName[idx] = name
	}

	// Create logger
	logger := hclog.New(&hclog.LoggerOptions{
		Name:   protocolName + "-" + name,
		Output: hclog.DefaultOutput,
		Level:  hclog.Level(logLevel),
	})

	return &BaseNode{
		Name:                 name,
		Index:                index,
		NodeNum:              nodeNum,
		QuorumNum:            quorumNum,
		ClusterIndex:         clusterIndex,
		ClusterName:          clusterName,
		ClusterAddr:          clusterAddr,
		ClusterPort:          clusterPort,
		ClusterAddrWithPorts: clusterAddrWithPorts,
		PublicKeyMap:         publicKeyMap,
		PrivateKey:           privateKey,
		TsPublicKey:          tsPublicKey,
		TsPrivateKey:         tsPrivateKey,
		IsFaulty:             isFaulty,
		MaxPool:              maxPool,
		BatchSize:            batchSize,
		TxSize:               txSize,
		Logger:               logger,
	}
}

// VerifySigED25519 verifies ED25519 signature from a peer
func (n *BaseNode) VerifySigED25519(peer string, data interface{}, sig []byte) bool {
	pubKey, ok := n.PublicKeyMap[peer]
	if !ok {
		n.Logger.Error("node is unknown", "node", peer)
		return false
	}
	dataAsBytes, err := utils.Encode(data)
	if err != nil {
		n.Logger.Error("fail to encode the data", "error", err)
		return false
	}
	ok, err = sign.VerifySignEd25519(pubKey, dataAsBytes, sig)
	if err != nil {
		n.Logger.Error("fail to verify the ED25519 signature", "error", err)
		return false
	}
	return ok
}

// StartNetwork initializes the network transport
func (n *BaseNode) StartNetwork() error {
	trans, err := conn.NewTCPTransport(":"+strconv.Itoa(n.ClusterPort[n.Name]), 30*time.Second,
		nil, n.MaxPool, n.ReflectedTypesMap)
	if err != nil {
		return err
	}
	trans.SetMaxActivePerTarget(n.MaxActiveConnsPerTarget)
	n.Trans = trans
	return nil
}

// StartP2PListen starts the node to listen for P2P connections
func (n *BaseNode) StartP2PListen() error {
	return n.StartNetwork()
}

// EstablishP2PConns establishes P2P connections with other nodes
func (n *BaseNode) EstablishP2PConns() error {
	if n.Trans == nil {
		return fmt.Errorf("networkTransport has not been created")
	}
	for addrWithPort := range n.ClusterAddrWithPorts {
		connect, err := n.Trans.GetConn(addrWithPort)
		if err != nil {
			n.Logger.Debug("connection could not be established", "sender", n.Name, "receiver", addrWithPort, "error", err)
			continue
		}
		err = n.Trans.ReturnConn(connect)
		if err != nil {
			n.Logger.Debug("connection could not be returned to pool", "sender", n.Name, "receiver", addrWithPort, "error", err)
			continue
		}
		n.Logger.Debug("connection has been established", "sender", n.Name, "receiver", addrWithPort)
	}
	return nil
}

// IsFaultyNode returns whether this node is configured as faulty
func (n *BaseNode) IsFaultyNode() bool {
	return n.IsFaulty
}

// WaitUntilCondition waits until a condition is met, checking periodically
// conditionFn: function that checks if the condition is met
// logProgressFn: optional function called periodically to log progress (can be nil)
// checkInterval: how often to check the condition (default 100ms)
// logInterval: how often to log progress (default 5s)
func (n *BaseNode) WaitUntilCondition(
	conditionFn func() bool,
	logProgressFn func(),
	checkInterval time.Duration,
	logInterval time.Duration,
) {
	if checkInterval == 0 {
		checkInterval = 100 * time.Millisecond
	}
	if logInterval == 0 {
		logInterval = 10 * time.Second
	}

	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	lastLog := time.Now()
	for {
		if conditionFn() {
			return
		}

		// Log progress if a log function is provided
		if logProgressFn != nil && time.Since(lastLog) > logInterval {
			logProgressFn()
			lastLog = time.Now()
		}

		<-ticker.C
	}
}

// CalculateAndLogStatistics calculates and logs common performance metrics
// stats: Statistics structure containing performance data
// batchSize: number of transactions per block
// roundCount: total number of rounds/epochs completed
// statisticsFinish: optional channel to signal completion (can be nil)
// Returns metrics result for protocol-specific processing
func (n *BaseNode) CalculateAndLogStatistics(
	stats *Statistics,
	batchSize int,
	roundCount uint64,
	statisticsFinish chan bool,
) *MetricsResult {
	// Calculate statistics using common method
	metrics := stats.CalculateMetrics(batchSize)

	if metrics.BlockNum == 0 {
		n.Logger.Warn("no committed blocks; skipping metrics", "rounds", roundCount)
		return metrics
	}
	var broadcastPercent, waitPercent, agreementPercent float64
	if metrics.TotalCommitTime > 0 {
		broadcastPercent = (metrics.TotalBroadcastTime / metrics.TotalCommitTime) * 100
		waitPercent = (metrics.TotalWaitTime / metrics.TotalCommitTime) * 100
		agreementPercent = (metrics.TotalAgreementTime / metrics.TotalCommitTime) * 100
	}

	// Log comprehensive statistics with all timing details as a single atomic output
	statsOutput := fmt.Sprintf("\n============================================================\n"+
		"Performance Statistics\n"+
		"total committed blocks:\t\t\t%d\n"+
		"stats blocks (with complete timing):\t%d\n"+
		"throughput:\t\t\t\t\t%.2f tx/s\n"+
		"average latency:\t\t\t%.4f seconds\n"+
		"total commit time:\t\t\t%.4f seconds\n"+
		"total broadcast time:\t\t%.2f%%\n"+
		"total wait time:\t\t\t%.2f%%\n"+
		"total agreement time:\t\t%.2f%%\n"+
		"total run time:\t\t\t\t%.4f seconds\n"+
		"============================================================",
		metrics.BlockNum,
		metrics.ValidBlockNum,
		metrics.Throughput,
		metrics.Latency,
		metrics.TotalCommitTime,
		broadcastPercent,
		waitPercent,
		agreementPercent,
		metrics.TotalRunTime)
	n.Logger.Info(statsOutput)

	if statisticsFinish != nil {
		statisticsFinish <- true
	}

	return metrics
}
