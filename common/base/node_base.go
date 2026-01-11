package base

import (
	"crypto/ed25519"
	"reflect"
	"sync"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/conn"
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
