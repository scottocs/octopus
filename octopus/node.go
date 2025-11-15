package octopus

import (
	"crypto/ed25519"
	"math"
	"reflect"
	"strconv"
	"sync"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/sign"
	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/conn"
	"go.dedis.ch/kyber/v3/share"
)

type Node struct {
	name          string
	lock          sync.RWMutex
	ledger        *Ledger
	pendingBlocks map[uint64]map[uint64]*Block // map from block height k to proposer i to block
	blockSend     map[uint64]map[uint64]bool   // mark whether have sent pending block at height k from proposer i
	logger        hclog.Logger

	nodeNum   int
	quorumNum int

	clusterIndex         map[string]uint64 // map from name to proposer index i
	clusterAddr          map[string]string // map from name to address
	clusterPort          map[string]int    // map from name to p2pPort
	clusterAddrWithPorts map[string]uint8  // map from addr:port to index
	isFaulty             bool              // true indicate this node is faulty node

	maxPool     int
	trans       *conn.NetworkTransport
	batchSize   int
	roundNumber uint64 // the number of rounds the protocol will run

	//Used for ED25519 signature
	publicKeyMap map[string]ed25519.PublicKey
	privateKey   ed25519.PrivateKey

	//Used for threshold signature
	tsPublicKey  *share.PubPoly
	tsPrivateKey *share.PriShare

	reflectedTypesMap map[uint8]reflect.Type

	nextHeight chan uint64 // inform that the protocol can enter to next height

	cbc *cbc.ConsistentBroadcaster
	aba *aba.AsynchronousBinaryAgreement
}

func NewNode(conf *config.Config) *Node {
	var n Node
	n.name = conf.Name

	n.ledger = &Ledger{
		blocks:      make(map[uint64]map[uint64]*Block),
		blockStatus: make(map[uint64]map[uint64]uint8),
		h:           0,
		hList:       make(map[uint64]uint64),
	}
	n.pendingBlocks = make(map[uint64]map[uint64]*Block)
	n.blockSend = make(map[uint64]map[uint64]bool)

	n.logger = hclog.New(&hclog.LoggerOptions{
		Name:   "octopus-node",
		Output: hclog.DefaultOutput,
		Level:  hclog.Level(conf.LogLevel),
	})

	newClusterIndex := make(map[string]uint64)
	for k, v := range conf.ClusterIndex {
		newClusterIndex[k] = uint64(v)
	}
	n.clusterIndex = newClusterIndex
	n.clusterAddr = conf.ClusterAddr
	n.clusterPort = conf.ClusterPort
	n.clusterAddrWithPorts = conf.ClusterAddrWithPorts
	n.nodeNum = len(n.clusterAddr)
	n.quorumNum = int(math.Ceil(float64(2*n.nodeNum) / 3.0))
	n.isFaulty = conf.IsFaulty
	n.maxPool = conf.MaxPool
	n.batchSize = conf.BatchSize
	n.roundNumber = uint64(conf.Round)
	n.publicKeyMap = conf.PublicKeyMap
	n.privateKey = conf.PrivateKey
	n.tsPrivateKey = conf.TsPrivateKey
	n.tsPublicKey = conf.TsPublicKey

	n.reflectedTypesMap = reflectedTypesMap
	n.nextHeight = make(chan uint64, 1)

	return &n
}

func (n *Node) InitCBC(conf *config.Config) {
	// Compute f, t parameters
	nVal := n.nodeNum
	f := nVal - n.quorumNum
	t := n.quorumNum // equals n - f

	// Build local addr:port
	local := n.clusterAddr[n.name] + ":" + strconv.Itoa(n.clusterPort[n.name])

	// Create CBC instance
	n.cbc = cbc.NewCBCer(
		n.name,
		"octo-cbc",
		local,
		n.clusterAddr,
		n.clusterPort,
		n.clusterAddrWithPorts,
		cbcMsgType,
		n.trans,
		f, nVal, t, conf.LogLevel,
		n.tsPublicKey,
		n.tsPrivateKey,
	)
}

func (n *Node) InitABA(conf *config.Config) {
	// Compute f, t parameters
	nVal := n.nodeNum
	f := nVal - n.quorumNum
	t := n.quorumNum

	// Build local addr:port
	local := n.clusterAddr[n.name] + ":" + strconv.Itoa(n.clusterPort[n.name])

	// Create ABA instance
	n.aba = aba.NewABA(
		n.name,
		"octo-aba",
		local,
		n.clusterAddr,
		n.clusterPort,
		n.trans,
		abaMsgType,
		f, nVal, t, conf.LogLevel,
		n.privateKey,
		n.tsPublicKey,
		n.tsPrivateKey,
	)
}

func (n *Node) verifySigED25519(peer string, data interface{}, sig []byte) bool {
	pubKey, ok := n.publicKeyMap[peer]
	if !ok {
		n.logger.Error("node is unknown", "node", peer)
		return false
	}
	dataAsBytes, err := encode(data)
	if err != nil {
		n.logger.Error("fail to encode the data", "error", err)
		return false
	}
	ok, err = sign.VerifySignEd25519(pubKey, dataAsBytes, sig)
	if err != nil {
		n.logger.Error("fail to verify the ED25519 signature", "error", err)
		return false
	}
	return ok
}

func (n *Node) IsFaultyNode() bool {
	return n.isFaulty
}