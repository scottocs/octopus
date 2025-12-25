package octopus

import (
	"crypto/ed25519"
	"math"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/share"
)

type Node struct {
	name                       string
	lock                       sync.RWMutex
	ledger                     *Ledger
	pendingBlocks              map[uint64]map[uint64]*Block // map from block height k to proposer i to block
	blockSend                  map[uint64]map[uint64]bool   // mark whether have sent pending block at height k from proposer i
	producerSpace              uint64                       // the maximum space that producer can use to generate new blocks
	producerBroadcastCurHeight uint64                       // the current height up to which producer will broadcast blocks
	producerBroadcastMaxHeight uint64                       // the height up to which producer can broadcast blocks
	logger                     hclog.Logger

	nodeNum   int
	quorumNum int

	index                uint64            // proposer index i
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

	evaluation       []int64 // store the latency of every blocks
	commitTime       []int64 // the time that the leader is committed
	statisticsFinish chan bool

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
	// FIXME - avoid magic number and make it configurable
	n.producerSpace = 20
	n.producerBroadcastCurHeight = 0
	n.producerBroadcastMaxHeight = 20

	n.logger = hclog.New(&hclog.LoggerOptions{
		Name:   "Octopus-" + n.name,
		Output: hclog.DefaultOutput,
		Level:  hclog.Level(conf.LogLevel),
	})

	newClusterIndex := make(map[string]uint64)
	for k, v := range conf.ClusterIndex {
		newClusterIndex[k] = uint64(v)
	}
	n.index = newClusterIndex[n.name]
	n.clusterIndex = newClusterIndex
	n.clusterAddr = conf.ClusterAddr
	n.clusterPort = conf.ClusterPort
	n.clusterAddrWithPorts = conf.ClusterAddrWithPorts
	n.nodeNum = len(n.clusterAddr)
	// REVIEW - threshold signature quorum number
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

	n.evaluation = make([]int64, 0)
	n.commitTime = make([]int64, 0)
	n.statisticsFinish = make(chan bool, 1)

	return &n
}

// NOTE - This is the runloop which Producer are blocked before Consumer finish current height
func (n *Node) RunLoopBlockEveryHeight() {
	var currentHeight uint64
	currentHeight = 0
	start := time.Now().UnixNano()
	for {
		if currentHeight > n.roundNumber {
			break
		}
		go n.broadcastBlock(currentHeight, n.index)
		select {
		case currentHeight = <-n.nextHeight:
		}
	}
	// wait until every proposer reaches the final height and all heights are filled
	n.waitUntilAllBlocksCommitted()
	n.statisticsFinish <- true

	n.lock.Lock()
	commitCount := len(n.commitTime)
	blockNum := len(n.evaluation)
	if commitCount == 0 || blockNum == 0 {
		n.lock.Unlock()
		n.logger.Warn("no committed blocks; skipping metrics", "rounds", n.roundNumber)
		return
	}
	end := n.commitTime[commitCount-1]
	totalTime := int64(0)
	for _, t := range n.evaluation {
		totalTime += t
	}
	n.lock.Unlock()

	pastTime := float64(end-start) / 1e9
	if pastTime <= 0 {
		pastTime = 1
	}
	throughPut := float64(blockNum*n.batchSize) / pastTime
	latency := float64(totalTime) / 1e9 / float64(blockNum)

	n.logger.Info("the average", "latency", latency, "throughput", throughPut)
	n.logger.Info("the total commit", "block number", blockNum, "time", pastTime)
}

// NOTE - Producer are blocked only when space is full
func (n *Node) RunLoop() {
	start := time.Now().UnixNano()
	// Producer goroutine: continuously tries to broadcast blocks
	producerDone := make(chan bool, 1)
	go func() {
		for {
			var nextHeight uint64
			var shouldBroadcast bool

			// Reserve the next height strictly under the lock to avoid duplicate broadcasts.
			n.lock.Lock()
			if n.producerBroadcastCurHeight <= n.producerBroadcastMaxHeight && n.producerBroadcastCurHeight <= n.roundNumber {
				nextHeight = n.producerBroadcastCurHeight
				n.producerBroadcastCurHeight++
				shouldBroadcast = true
			}
			n.lock.Unlock()

			if shouldBroadcast {
				n.broadcastBlock(nextHeight, n.index)
			} else {
				// No space available or all blocks broadcast, sleep briefly
				time.Sleep(10 * time.Millisecond)
				// Check if we've truly finished
				n.lock.RLock()
				done := n.producerBroadcastCurHeight > n.roundNumber
				n.lock.RUnlock()
				if done {
					producerDone <- true
					break
				}
			}
		}
	}()

	// Wait for producer to finish and all blocks to be committed
	<-producerDone
	n.waitUntilAllBlocksCommitted()
	n.statisticsFinish <- true

	n.lock.Lock()
	commitCount := len(n.commitTime)
	blockNum := len(n.evaluation)
	if commitCount == 0 || blockNum == 0 {
		n.lock.Unlock()
		n.logger.Warn("no committed blocks; skipping metrics", "rounds", n.roundNumber)
		return
	}
	end := n.commitTime[commitCount-1]
	totalTime := int64(0)
	for _, t := range n.evaluation {
		totalTime += t
	}
	n.lock.Unlock()

	pastTime := float64(end-start) / 1e9
	if pastTime <= 0 {
		pastTime = 1
	}
	throughPut := float64(blockNum*n.batchSize) / pastTime
	latency := float64(totalTime) / 1e9 / float64(blockNum)

	n.logger.Info("the average", "latency", latency, "throughput", throughPut)
	n.logger.Info("the total commit", "block number", blockNum, "time", pastTime)
}

func (n *Node) waitUntilAllBlocksCommitted() {
	if n.nodeNum == 0 {
		return
	}
	expectedBlocks := (n.roundNumber + 1) * uint64(n.nodeNum)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		if n.haveCommittedAllBlocks(expectedBlocks) {
			return
		}
		<-ticker.C
	}
}

func (n *Node) haveCommittedAllBlocks(expectedBlocks uint64) bool {
	n.lock.RLock()
	defer n.lock.RUnlock()
	n.logger.Info("committed blocks", "count", len(n.evaluation), "expected", expectedBlocks)
	return uint64(len(n.evaluation)) >= expectedBlocks
}

func (n *Node) FreeSpaceUpToHeight(h uint64) {
	n.lock.Lock()
	defer n.lock.Unlock()
	n.producerBroadcastMaxHeight = h
	n.logger.Info(n.name+"update producerBroadcastMaxHeight to", "height", h)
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
		"CBC-"+n.name,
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
		"ABA-"+n.name,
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

func (n *Node) NewBlock(k uint64, i uint64) *Block {
	var batch [][]byte
	tx := generateTX(20)
	for i := 0; i < n.batchSize; i++ {
		batch = append(batch, tx)
	}
	timestamp := time.Now().UnixNano()
	return &Block{
		Proposer:     n.name,
		Transactions: batch,
		Timestamp:    timestamp,

		BlockHeight_i: i,
		BlockHeight_k: k,
		BlockStatus:   Unknown,
		RQC:           nil,
		DQC:           nil,
	}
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
