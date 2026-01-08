package dumbong

import (
	"crypto/ed25519"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/share"
)

// Node represents a Dumbo-NG node
// Key difference from sDumbo: broadcast and agreement are decoupled into separate processes
type Node struct {
	name   string
	lock   sync.RWMutex
	ledger *Ledger
	logger hclog.Logger

	nodeNum   int
	quorumNum int

	index                uint64            // node index
	clusterIndex         map[string]uint64 // map from name to node index
	clusterName          map[uint64]string // map from index to node name
	clusterAddr          map[string]string // map from name to address
	clusterPort          map[string]int    // map from name to p2pPort
	clusterAddrWithPorts map[string]uint8  // map from addr:port to index
	isFaulty             bool              // true indicates this node is faulty

	maxPool      int
	trans        *conn.NetworkTransport
	batchSize    int
	rounds       int    // number of blocks each node should produce
	blockCounter uint64 // counter for blocks produced by this node

	// ED25519 signature
	publicKeyMap map[string]ed25519.PublicKey
	privateKey   ed25519.PrivateKey

	// Threshold signature
	tsPublicKey  *share.PubPoly
	tsPrivateKey *share.PriShare

	reflectedTypesMap map[uint8]reflect.Type

	// Broadcast Process State
	broadcastLock    sync.RWMutex
	broadcastQueue   chan *Block                           // queue for blocks to broadcast
	receivedBlocks   map[uint64]map[uint64]*Block          // epoch -> proposer -> block
	broadcastVotes   map[uint64]map[uint64]map[string]bool // epoch -> proposer -> voter -> voted
	readyToBroadcast bool

	// Agreement Process State (SMVBA instances)
	mvbaInstances map[uint64]*MVBAInstance
	mvbaLock      sync.RWMutex

	// SMVBA components (epoch -> view -> instance)
	smvbaPB1Instances map[uint64]map[uint64]*pb.ProvableBroadcaster
	smvbaPB2Instances map[uint64]map[uint64]*pb.ProvableBroadcaster
	smvbaLEInstances  map[uint64]map[uint64]*le.LeaderElection
	smvbaLock         sync.RWMutex

	// Recovery
	recovery *RecoveryState

	// Statistics
	stats            *Statistics
	statisticsFinish chan bool

	// Control channels
	nextEpoch chan uint64
	stopChan  chan struct{} // signal to stop both processes
}

// NewNode creates a new Dumbo-NG node
func NewNode(conf *config.Config) *Node {
	var n Node
	n.name = conf.Name

	n.ledger = &Ledger{
		blocks:      make(map[uint64]map[uint64]*Block),
		blockStatus: make(map[uint64]map[uint64]uint8),
		h:           0,
		hList:       make(map[uint64]uint64),
	}

	n.logger = hclog.New(&hclog.LoggerOptions{
		Name:   "DumboNG-" + n.name,
		Output: hclog.DefaultOutput,
		Level:  hclog.Level(conf.LogLevel),
	})

	newClusterIndex := make(map[string]uint64)
	newClusterName := make(map[uint64]string)
	for k, v := range conf.ClusterIndex {
		idx := uint64(v)
		newClusterIndex[k] = idx
		newClusterName[idx] = k
	}
	n.index = newClusterIndex[n.name]
	n.clusterIndex = newClusterIndex
	n.clusterName = newClusterName
	n.clusterAddr = conf.ClusterAddr
	n.clusterPort = conf.ClusterPort
	n.clusterAddrWithPorts = conf.ClusterAddrWithPorts
	n.nodeNum = len(n.clusterAddr)
	n.quorumNum = int(math.Ceil(float64(2*n.nodeNum) / 3.0))

	n.isFaulty = conf.IsFaulty
	n.maxPool = conf.MaxPool
	n.batchSize = conf.BatchSize
	n.rounds = conf.Round
	n.blockCounter = 0
	n.publicKeyMap = conf.PublicKeyMap
	n.privateKey = conf.PrivateKey
	n.tsPrivateKey = conf.TsPrivateKey
	n.tsPublicKey = conf.TsPublicKey

	n.reflectedTypesMap = reflectedTypesMap

	// Initialize broadcast process state
	n.broadcastQueue = make(chan *Block, 100)
	n.receivedBlocks = make(map[uint64]map[uint64]*Block)
	n.broadcastVotes = make(map[uint64]map[uint64]map[string]bool)
	n.readyToBroadcast = false

	// Initialize agreement process state
	n.mvbaInstances = make(map[uint64]*MVBAInstance)
	n.smvbaPB1Instances = make(map[uint64]map[uint64]*pb.ProvableBroadcaster)
	n.smvbaPB2Instances = make(map[uint64]map[uint64]*pb.ProvableBroadcaster)
	n.smvbaLEInstances = make(map[uint64]map[uint64]*le.LeaderElection)

	n.recovery = &RecoveryState{
		callHelpSent:  make(map[uint64]bool),
		helpReceived:  make(map[uint64]map[string]*HELPMsg),
		missingEpochs: make([]uint64, 0),
	}

	n.stats = &Statistics{
		blockLatencies: make([]int64, 0),
		commitTimes:    make([]int64, 0),
	}
	n.statisticsFinish = make(chan bool, 1)
	n.nextEpoch = make(chan uint64, 100)
	n.stopChan = make(chan struct{})

	return &n
}

// Start starts both broadcast and agreement processes
func (n *Node) Start() {
	n.stats.startTime = time.Now()

	// Start message handling loop
	go n.HandleMsgLoop()

	// Start broadcast process (continuous broadcasting)
	go n.BroadcastProcess()

	// Start agreement process (SMVBA for each epoch)
	go n.AgreementProcess()
}

// BroadcastProcess runs the continuous broadcast process
// This is decoupled from the agreement process
func (n *Node) BroadcastProcess() {
	n.logger.Info("starting broadcast process")

	// Start continuous broadcasting after initial setup
	time.Sleep(1 * time.Second)
	n.broadcastLock.Lock()
	n.readyToBroadcast = true
	n.broadcastLock.Unlock()

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-n.stopChan:
			return
		case <-ticker.C:
			// Check if we've produced enough blocks
			n.lock.Lock()
			if n.rounds > 0 && n.blockCounter >= uint64(n.rounds) {
				n.lock.Unlock()
				return
			}
			epoch := n.blockCounter
			n.blockCounter++
			n.lock.Unlock()

			// Create and broadcast new block
			block := n.NewBlock(epoch)
			n.logger.Debug("broadcasting block", "epoch", epoch, "proposer", n.name)

			// Broadcast the block via BroadcastProposal message
			if err := n.broadcastProposal(block); err != nil {
				n.logger.Error("failed to broadcast proposal", "epoch", epoch, "error", err)
			}
		}
	}
}

// AgreementProcess runs the SMVBA agreement process for each epoch
// This runs independently from the broadcast process
func (n *Node) AgreementProcess() {
	n.logger.Info("starting agreement process")

	// Wait for some blocks to accumulate
	time.Sleep(2 * time.Second)

	epoch := uint64(0)
	maxEpochs := uint64(n.rounds) // Agreement should run for 'rounds' epochs

	for {
		select {
		case <-n.stopChan:
			n.statisticsFinish <- true
			return
		default:
			// Check if we've completed all expected epochs
			if n.rounds > 0 && epoch >= maxEpochs {
				n.logger.Info("completed all epochs", "totalEpochs", epoch)
				n.statisticsFinish <- true
				return
			}

			// Check if we have enough blocks for this epoch
			n.broadcastLock.RLock()
			epochBlocks, exists := n.receivedBlocks[epoch]
			n.broadcastLock.RUnlock()

			if exists && len(epochBlocks) >= n.quorumNum {
				n.logger.Debug("starting SMVBA for epoch", "epoch", epoch, "blocks", len(epochBlocks))
				n.startSMVBA(epoch)

				// Wait for this epoch to complete before moving to next
				<-n.nextEpoch
				epoch++
			} else {
				// If no more blocks are coming and we can't proceed, wait a bit or timeout
				if n.rounds > 0 && epoch < maxEpochs {
					// Still expecting more epochs, wait for blocks
					time.Sleep(50 * time.Millisecond)
				} else {
					// No more epochs expected, can exit
					time.Sleep(100 * time.Millisecond)
				}
			}
		}
	}
}

// Stop stops both processes
func (n *Node) Stop() {
	close(n.stopChan)
	if n.trans != nil {
		_ = n.trans.Close()
	}
}

// receiveBlock stores a received block
func (n *Node) receiveBlock(epoch uint64, block *Block) {
	n.lock.Lock()
	defer n.lock.Unlock()

	if _, exists := n.ledger.blocks[epoch]; !exists {
		n.ledger.blocks[epoch] = make(map[uint64]*Block)
		n.ledger.blockStatus[epoch] = make(map[uint64]uint8)
	}

	proposerID := n.clusterIndex[block.Proposer]
	n.ledger.blocks[epoch][proposerID] = block
	n.ledger.blockStatus[epoch][proposerID] = BlockStatusReceived
}

// commitBlock commits a block to the ledger
func (n *Node) commitBlock(epoch uint64, block *Block) {
	n.lock.Lock()
	defer n.lock.Unlock()

	if _, exists := n.ledger.blocks[epoch]; !exists {
		n.ledger.blocks[epoch] = make(map[uint64]*Block)
		n.ledger.blockStatus[epoch] = make(map[uint64]uint8)
	}

	proposerID := n.clusterIndex[block.Proposer]
	n.ledger.blocks[epoch][proposerID] = block
	n.ledger.blockStatus[epoch][proposerID] = BlockStatusCommitted

	// Update statistics
	latency := time.Now().UnixNano() - block.Timestamp
	n.stats.blockLatencies = append(n.stats.blockLatencies, latency)
	n.stats.commitTimes = append(n.stats.commitTimes, time.Now().UnixNano())

	n.logger.Info("committed block", "epoch", epoch, "proposer", block.Proposer)
}

// getOrCreateMVBAInstance returns or creates an MVBA instance for the given epoch
func (n *Node) getOrCreateMVBAInstance(epoch uint64) *MVBAInstance {
	n.mvbaLock.Lock()
	defer n.mvbaLock.Unlock()

	if inst, exists := n.mvbaInstances[epoch]; exists {
		return inst
	}

	inst := &MVBAInstance{
		ID:               epoch,
		view:             0,
		status:           MVBAStatusInit,
		pb1ValueReceived: make(map[string]bool),
		pb1LockReceived:  make(map[string]*BroadcastVoteMsg),
		pb1Values:        make(map[string][]byte),
		pb2ValueReceived: make(map[string]*FINISHMsg),
		pb2LockReceived:  make(map[string]bool),
		doneReceived:     make(map[string]bool),
		prevoteReceived:  make(map[string]*PREVOTEMsg),
		voteReceived:     make(map[string]*VOTEMsg),
		stage2Shares:     make(map[string][]byte),
		haltReceived:     make(map[string]*HALTMsg),
	}

	n.mvbaInstances[epoch] = inst
	return inst
}

// getOrCreateSMVBAPB1 returns or creates a PB1 instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBAPB1(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	n.smvbaLock.Lock()
	defer n.smvbaLock.Unlock()

	if _, exists := n.smvbaPB1Instances[epoch]; !exists {
		n.smvbaPB1Instances[epoch] = make(map[uint64]*pb.ProvableBroadcaster)
	}

	if inst, exists := n.smvbaPB1Instances[epoch][view]; exists {
		return inst
	}

	f := n.nodeNum - n.quorumNum
	local := n.clusterAddr[n.name] + ":" + strconv.Itoa(n.clusterPort[n.name])

	inst := pb.NewPBer(
		n.name,
		"DumboNG-r"+strconv.FormatUint(epoch, 10)+"-v"+strconv.FormatUint(view, 10)+"-smvba-pb1-"+n.name,
		local,
		n.clusterAddr,
		n.clusterPort,
		n.clusterAddrWithPorts,
		smvbaPb1MsgType,
		n.trans,
		f, n.nodeNum, int(n.logger.GetLevel()),
		n.tsPublicKey,
		n.tsPrivateKey,
	)

	n.smvbaPB1Instances[epoch][view] = inst
	return inst
}

// getOrCreateSMVBAPB2 returns or creates a PB2 instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBAPB2(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	n.smvbaLock.Lock()
	defer n.smvbaLock.Unlock()

	if _, exists := n.smvbaPB2Instances[epoch]; !exists {
		n.smvbaPB2Instances[epoch] = make(map[uint64]*pb.ProvableBroadcaster)
	}

	if inst, exists := n.smvbaPB2Instances[epoch][view]; exists {
		return inst
	}

	f := n.nodeNum - n.quorumNum
	local := n.clusterAddr[n.name] + ":" + strconv.Itoa(n.clusterPort[n.name])

	inst := pb.NewPBer(
		n.name,
		"DumboNG-r"+strconv.FormatUint(epoch, 10)+"-v"+strconv.FormatUint(view, 10)+"-smvba-pb2-"+n.name,
		local,
		n.clusterAddr,
		n.clusterPort,
		n.clusterAddrWithPorts,
		smvbaPb2MsgType,
		n.trans,
		f, n.nodeNum, int(n.logger.GetLevel()),
		n.tsPublicKey,
		n.tsPrivateKey,
	)

	n.smvbaPB2Instances[epoch][view] = inst
	return inst
}

// getOrCreateSMVBALE returns or creates a leader election instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBALE(epoch uint64, view uint64) *le.LeaderElection {
	n.smvbaLock.Lock()
	defer n.smvbaLock.Unlock()

	if _, exists := n.smvbaLEInstances[epoch]; !exists {
		n.smvbaLEInstances[epoch] = make(map[uint64]*le.LeaderElection)
	}

	if inst, exists := n.smvbaLEInstances[epoch][view]; exists {
		return inst
	}

	f := n.nodeNum - n.quorumNum
	local := n.clusterAddr[n.name] + ":" + strconv.Itoa(n.clusterPort[n.name])

	inst := le.NewLeaderElection(
		n.name,
		"DumboNG-r"+strconv.FormatUint(epoch, 10)+"-v"+strconv.FormatUint(view, 10)+"-smvba-le-"+n.name,
		local,
		n.clusterAddr,
		n.clusterPort,
		n.clusterAddrWithPorts,
		smvbaLeMsgType,
		n.trans,
		f, n.nodeNum, int(n.logger.GetLevel()),
		n.tsPublicKey,
		n.tsPrivateKey,
	)

	n.smvbaLEInstances[epoch][view] = inst
	return inst
}

// NewBlock creates a new block for the given epoch
// Each block contains TX with format "TX_nodeIndex_blockIndex"
func (n *Node) NewBlock(epoch uint64) *Block {
	var batch [][]byte
	// Generate TX with format: TX_nodeIndex_blockIndex
	txName := fmt.Sprintf("TX_%d_%d", n.index, epoch)
	for i := 0; i < n.batchSize; i++ {
		batch = append(batch, []byte(txName))
	}
	timestamp := time.Now().UnixNano()
	return &Block{
		Proposer:     n.name,
		Transactions: batch,
		Timestamp:    timestamp,
		Epoch:        epoch,
		ProposerID:   n.index,
	}
}

// verifySigED25519 verifies an ED25519 signature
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

// IsFaultyNode returns whether this node is faulty
func (n *Node) IsFaultyNode() bool {
	return n.isFaulty
}

// extractEpochViewFromPBName extracts epoch and view from PB name
func extractEpochViewFromPBName(pbname string) (epoch uint64, view uint64, err error) {
	const prefix = "DumboNG-r"
	idx := 0
	for idx <= len(pbname)-len(prefix) {
		if pbname[idx:idx+len(prefix)] == prefix {
			break
		}
		idx++
	}

	if idx > len(pbname)-len(prefix) {
		return 0, 0, fmt.Errorf("invalid PB name format: %s", pbname)
	}

	if _, err := fmt.Sscanf(pbname[idx+len(prefix):], "%d-v%d", &epoch, &view); err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch and view from PB name %s: %v", pbname, err)
	}

	return epoch, view, nil
}

// extractEpochViewFromLEName extracts epoch and view from LE name
func extractEpochViewFromLEName(lename string) (epoch uint64, view uint64, err error) {
	const prefix = "DumboNG-r"
	idx := 0
	for idx <= len(lename)-len(prefix) {
		if lename[idx:idx+len(prefix)] == prefix {
			break
		}
		idx++
	}

	if idx > len(lename)-len(prefix) {
		return 0, 0, fmt.Errorf("invalid LE name format: %s", lename)
	}

	if _, err := fmt.Sscanf(lename[idx+len(prefix):], "%d-v%d", &epoch, &view); err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch and view from LE name %s: %v", lename, err)
	}

	return epoch, view, nil
}

// resetViewState resets the view-specific state when entering a new view
func (n *Node) resetViewState(mvbaInst *MVBAInstance) {
	mvbaInst.pb1ValueReceived = make(map[string]bool)
	mvbaInst.pb1LockReceived = make(map[string]*BroadcastVoteMsg)
	mvbaInst.pb1Values = make(map[string][]byte)
	mvbaInst.pb2ValueReceived = make(map[string]*FINISHMsg)
	mvbaInst.pb2LockReceived = make(map[string]bool)

	mvbaInst.lockedValue = nil
	mvbaInst.lockedSigma1 = nil

	mvbaInst.doneReceived = make(map[string]bool)
	mvbaInst.leaderDecided = false
	mvbaInst.electedLeader = 0

	mvbaInst.prevoteReceived = make(map[string]*PREVOTEMsg)
	mvbaInst.prevoteYesCount = 0
	mvbaInst.prevoteNoCount = 0

	mvbaInst.voteReceived = make(map[string]*VOTEMsg)
	mvbaInst.voteYesCount = 0
	mvbaInst.voteNoCount = 0
	mvbaInst.stage2Shares = make(map[string][]byte)

	mvbaInst.haltReceived = make(map[string]*HALTMsg)
	mvbaInst.halted = false
	mvbaInst.haltSent = false

	mvbaInst.status = MVBAStatusFinish

	n.logger.Debug("reset view state for new view", "epoch", mvbaInst.ID, "newView", mvbaInst.view)
}
