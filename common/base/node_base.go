package base

import (
	"crypto/ed25519"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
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

	MaxPool   int
	Trans     *conn.NetworkTransport
	BatchSize int
	TxSize    int // Transaction size in bytes

	// ED25519 signature
	PublicKeyMap map[string]ed25519.PublicKey
	PrivateKey   ed25519.PrivateKey

	// Threshold signature
	TsPublicKey  *share.PubPoly
	TsPrivateKey *share.PriShare

	ReflectedTypesMap map[uint8]reflect.Type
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
	return (n.NodeNum - 1) / 3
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
	quorumNum = int(math.Ceil(float64(2*nodeNum) / 3.0))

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
	n.Lock.Lock()
	metrics := stats.CalculateMetrics(batchSize)
	n.Lock.Unlock()

	if metrics.BlockNum == 0 {
		n.Logger.Warn("no committed blocks; skipping metrics", "rounds", roundCount)
		return metrics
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
		(metrics.TotalBroadcastTime/metrics.TotalCommitTime)*100,
		(metrics.TotalWaitTime/metrics.TotalCommitTime)*100,
		(metrics.TotalAgreementTime/metrics.TotalCommitTime)*100,
		metrics.TotalRunTime)
	n.Logger.Info(statsOutput)

	if statisticsFinish != nil {
		statisticsFinish <- true
	}

	return metrics
}
