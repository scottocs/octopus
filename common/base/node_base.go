package base

import (
	"crypto/ed25519"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/common/utils"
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
