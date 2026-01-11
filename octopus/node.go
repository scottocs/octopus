package octopus

import (
	"crypto/ed25519"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
	"github.com/scottocs/octopus/common/utils"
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

	// Statistics for ABA decide with all RQC received
	abaDecideTotal       uint64 // total number of ABA decide events
	abaDecideAllReceived uint64 // number of ABA decide events where all RQC were already received

	// CBC instances (one per block height)
	cbcInstances map[uint64]*cbc.ConsistentBroadcaster
	cbcLock      sync.RWMutex
	cbcListeners map[uint64]bool // track if listener is started

	// ABA instances (one per block height)
	abaInstances map[uint64]*aba.AsynchronousBinaryAgreement
	abaLock      sync.RWMutex
	abaListeners map[uint64]bool // track if listener is started
	abaStarted   map[uint64]bool // track if ABA has been started for this height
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
	n.producerBroadcastMaxHeight = 19 // producerSpace - 1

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

	n.cbcInstances = make(map[uint64]*cbc.ConsistentBroadcaster)
	n.cbcListeners = make(map[uint64]bool)
	n.abaInstances = make(map[uint64]*aba.AsynchronousBinaryAgreement)
	n.abaListeners = make(map[uint64]bool)
	n.abaStarted = make(map[uint64]bool)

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

	// Log ABA decide statistics
	if n.abaDecideTotal > 0 {
		rqcReceivedRate := float64(n.abaDecideAllReceived) / float64(n.abaDecideTotal) * 100
		n.logger.Info("ABA decide stats", "total", n.abaDecideTotal, "allRQCReceived", n.abaDecideAllReceived, "rate", fmt.Sprintf("%.2f%%", rqcReceivedRate))
	}
	n.statisticsFinish <- true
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

	// Log ABA decide statistics
	if n.abaDecideTotal > 0 {
		rqcReceivedRate := float64(n.abaDecideAllReceived) / float64(n.abaDecideTotal) * 100
		n.logger.Info("ABA decide stats", "total", n.abaDecideTotal, "allRQCReceived", n.abaDecideAllReceived, "rate", fmt.Sprintf("%.2f%%", rqcReceivedRate))
	}
}

func (n *Node) waitUntilAllBlocksCommitted() {
	if n.nodeNum == 0 {
		return
	}
	expectedBlocks := (n.roundNumber + 1) * uint64(n.nodeNum)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	lastLog := time.Now()
	for {
		n.lock.RLock()
		committed := uint64(len(n.evaluation))
		if n.haveCommittedAllBlocks(expectedBlocks) {
			n.lock.RUnlock()
			return
		}
		n.lock.RUnlock()

		// Log progress every 5 seconds
		if time.Since(lastLog) > 5*time.Second {
			n.lock.Lock()
			// Check which proposer has incomplete blocks
			proposerBlockCounts := make(map[uint64]int)
			for i := uint64(0); i < uint64(n.nodeNum); i++ {
				if _, ok := n.ledger.hList[i]; ok {
					// Count how many blocks this proposer has committed
					count := 0
					missBlockHeight := make([]uint64, 0)
					for k := uint64(0); k <= n.roundNumber; k++ {
						if blocks, ok := n.ledger.blocks[k]; ok {
							if _, ok := blocks[i]; ok {
								count++
							}
						} else {
							missBlockHeight = append(missBlockHeight, k)
						}
					}
					proposerBlockCounts[i] = count
					if count < int(n.roundNumber+1) {
						n.logger.Info("incomplete blocks",
							"committed", count,
							"proposer", i,
							"missBlockHeight", missBlockHeight,
						)
					}
				} else {
					proposerBlockCounts[i] = 0
				}
			}
			n.lock.Unlock()
			n.logger.Info("waiting for blocks to commit",
				"committed", committed,
				"expected", expectedBlocks)
			lastLog = time.Now()
		}
		<-ticker.C
	}
}

func (n *Node) haveCommittedAllBlocks(expectedBlocks uint64) bool {
	n.lock.RLock()
	defer n.lock.RUnlock()
	return uint64(len(n.evaluation)) == expectedBlocks
}

func (n *Node) FreeSpaceUpToHeight(h uint64) {
	n.lock.Lock()
	defer n.lock.Unlock()
	n.producerBroadcastMaxHeight = h
	n.logger.Info(n.name+"update producerBroadcastMaxHeight to", "height", h)
}

// getOrCreateCBCInstance returns or creates a CBC instance for the given block height
func (n *Node) getOrCreateCBCInstance(height uint64) *cbc.ConsistentBroadcaster {
	n.cbcLock.Lock()
	defer n.cbcLock.Unlock()

	if inst, exists := n.cbcInstances[height]; exists {
		return inst
	}

	// Compute f, t parameters
	nVal := n.nodeNum
	f := nVal - n.quorumNum
	t := n.quorumNum // equals n - f

	// Build local addr:port
	local := n.clusterAddr[n.name] + ":" + strconv.Itoa(n.clusterPort[n.name])

	// Create CBC instance
	inst := cbc.NewCBCer(
		n.name,
		"Octopus-r"+strconv.FormatUint(height, 10)+"-cbc-"+n.name,
		local,
		n.clusterAddr,
		n.clusterPort,
		n.clusterAddrWithPorts,
		cbcMsgType,
		n.trans,
		f, nVal, t, int(n.logger.GetLevel()),
		n.tsPublicKey,
		n.tsPrivateKey,
	)

	n.cbcInstances[height] = inst

	// Start listener for this instance
	if !n.cbcListeners[height] {
		n.cbcListeners[height] = true
		go n.startCBCListener(height, inst)
	}

	return inst
}

// getOrCreateABAInstance returns or creates an ABA instance for the given block height
func (n *Node) getOrCreateABAInstance(height uint64) *aba.AsynchronousBinaryAgreement {
	n.abaLock.Lock()
	defer n.abaLock.Unlock()

	if inst, exists := n.abaInstances[height]; exists {
		return inst
	}

	// Compute f, t parameters
	nVal := n.nodeNum
	f := nVal - n.quorumNum
	t := n.quorumNum

	// Build local addr:port
	local := n.clusterAddr[n.name] + ":" + strconv.Itoa(n.clusterPort[n.name])

	// Create ABA instance
	inst := aba.NewABA(
		n.name,
		"Octopus-r"+strconv.FormatUint(height, 10)+"-aba-"+n.name,
		local,
		n.clusterAddr,
		n.clusterPort,
		n.trans,
		abaMsgType,
		f, nVal, t, int(n.logger.GetLevel()),
		n.privateKey,
		n.tsPublicKey,
		n.tsPrivateKey,
	)

	n.abaInstances[height] = inst

	// Start listener for this instance
	if !n.abaListeners[height] {
		n.abaListeners[height] = true
		go n.startABAListener(height, inst)
	}

	return inst
}

func (n *Node) NewBlock(k uint64, i uint64) *Block {
	var batch [][]byte
	tx := utils.GenerateTX(20)
	for i := 0; i < n.batchSize; i++ {
		batch = append(batch, tx)
	}
	timestamp := time.Now().UnixNano()
	return &Block{
		Proposer:     n.name,
		Transactions: batch,
		Timestamp:    timestamp,

		ProposerID:  i,
		Epoch:       k,
		BlockStatus: Unknown,
		RQC:         nil,
		DQC:         nil,
	}
}

func (n *Node) verifySigED25519(peer string, data interface{}, sig []byte) bool {
	pubKey, ok := n.publicKeyMap[peer]
	if !ok {
		n.logger.Error("node is unknown", "node", peer)
		return false
	}
	dataAsBytes, err := utils.Encode(data)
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

// StartP2PListen starts the node to listen for P2P connections
func (n *Node) StartP2PListen() error {
	var err error
	n.trans, err = conn.NewTCPTransport(":"+strconv.Itoa(n.clusterPort[n.name]), 30*time.Second,
		nil, n.maxPool, n.reflectedTypesMap)
	if err != nil {
		return err
	}
	return nil
}

// EstablishP2PConns establishes P2P connections with other nodes
func (n *Node) EstablishP2PConns() error {
	if n.trans == nil {
		return fmt.Errorf("networkTransport has not been created")
	}
	for addrWithPort := range n.clusterAddrWithPorts {
		connect, err := n.trans.GetConn(addrWithPort)
		if err != nil {
			return err
		}
		err = n.trans.ReturnConn(connect)
		if err != nil {
			return err
		}
		n.logger.Debug("connection has been established", "sender", n.name, "receiver", addrWithPort)
	}
	return nil
}
