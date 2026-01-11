package sdumbo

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
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/share"
)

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

	maxPool     int
	trans       *conn.NetworkTransport
	batchSize   int
	roundNumber uint64 // the number of rounds (epochs) the protocol will run

	// ED25519 signature
	publicKeyMap map[string]ed25519.PublicKey
	privateKey   ed25519.PrivateKey

	// Threshold signature
	tsPublicKey  *share.PubPoly
	tsPrivateKey *share.PriShare

	reflectedTypesMap map[uint8]reflect.Type

	// MVBA instances
	mvbaInstances map[uint64]*MVBAInstance
	mvbaLock      sync.RWMutex

	// Provable Broadcast instances (one per epoch, for main broadcast)
	pbInstances map[uint64]*pb.ProvableBroadcaster
	pbLock      sync.RWMutex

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

	n.logger = hclog.New(&hclog.LoggerOptions{
		Name:   "sDumbo-" + n.name,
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
	n.roundNumber = uint64(conf.Round)
	n.publicKeyMap = conf.PublicKeyMap
	n.privateKey = conf.PrivateKey
	n.tsPrivateKey = conf.TsPrivateKey
	n.tsPublicKey = conf.TsPublicKey

	n.reflectedTypesMap = reflectedTypesMap

	n.mvbaInstances = make(map[uint64]*MVBAInstance)
	n.pbInstances = make(map[uint64]*pb.ProvableBroadcaster)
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
	n.nextEpoch = make(chan uint64, 1)

	return &n
}

// RunLoop is the main execution loop
func (n *Node) RunLoop() {
	n.stats.startTime = time.Now()
	start := n.stats.startTime.UnixNano()

	for epoch := uint64(0); epoch <= n.roundNumber; epoch++ {
		n.logger.Debug("starting epoch", "epoch", epoch)

		// Broadcast this node's block
		go n.broadcastBlock(epoch, n.index)

		// Start listeners for this epoch's PB instance
		go n.startPBListeners(epoch)

		// Wait for epoch to complete
		<-n.nextEpoch
	}

	// Wait for all blocks to commit
	n.waitUntilAllBlocksCommitted()

	// Calculate statistics
	n.lock.Lock()
	commitCount := len(n.stats.commitTimes)
	blockNum := len(n.stats.blockLatencies)
	if commitCount == 0 || blockNum == 0 {
		n.lock.Unlock()
		n.logger.Warn("no committed blocks; skipping metrics", "rounds", n.roundNumber)
		return
	}
	end := n.stats.commitTimes[commitCount-1]
	totalTime := int64(0)
	for _, t := range n.stats.blockLatencies {
		totalTime += t
	}
	n.lock.Unlock()

	pastTime := float64(end-start) / 1e9
	if pastTime <= 0 {
		pastTime = 1
	}
	throughput := float64(blockNum*n.batchSize) / pastTime
	latency := float64(totalTime) / 1e9 / float64(blockNum)

	n.logger.Info("the average", "latency", latency, "throughput", throughput)
	n.logger.Info("the total commit", "block number", blockNum, "time", pastTime)

	n.statisticsFinish <- true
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

func (n *Node) waitUntilAllBlocksCommitted() {
	if n.nodeNum == 0 {
		return
	}
	// Note: We no longer wait for all blocks since only leader's Wi blocks are committed
	// Wait for all epochs to decide instead
	expectedEpochs := n.roundNumber + 1
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	lastLog := time.Now()
	for {
		// Check if all epochs have been decided
		n.mvbaLock.RLock()
		decidedCount := uint64(0)
		for epoch := uint64(0); epoch < expectedEpochs; epoch++ {
			if mvba, exists := n.mvbaInstances[epoch]; exists {
				if mvba.status == MVBAStatusDecided {
					decidedCount++
				}
			}
		}
		n.mvbaLock.RUnlock()

		if decidedCount >= expectedEpochs {
			return
		}

		// Get committed count with lock protection
		n.lock.RLock()
		committed := uint64(len(n.stats.blockLatencies))
		n.lock.RUnlock()

		// Log progress every 5 seconds
		if time.Since(lastLog) > 5*time.Second {
			n.lock.Lock()
			// Check which proposer has incomplete blocks
			proposerBlockCounts := make(map[uint64]int)
			for i := uint64(0); i < uint64(n.nodeNum); i++ {
				if h, ok := n.ledger.hList[i]; ok {
					// Count how many blocks this proposer has committed
					count := 0
					for epoch := uint64(0); epoch <= n.roundNumber; epoch++ {
						if blocks, ok := n.ledger.blocks[epoch]; ok {
							if _, ok := blocks[i]; ok {
								count++
							}
						}
					}
					proposerBlockCounts[i] = count
					if count < int(n.roundNumber+1) {
						n.logger.Info("incomplete proposer blocks",
							"proposer", i,
							"lastEpoch", h,
							"count", count,
							"expected", n.roundNumber+1)
					}
				} else {
					proposerBlockCounts[i] = 0
				}
			}
			n.lock.Unlock()
			n.logger.Info("waiting for epochs to decide",
				"decidedEpochs", decidedCount,
				"expectedEpochs", expectedEpochs,
				"committed", committed,
				"node", n.name,
				"perProposer", proposerBlockCounts)
			lastLog = time.Now()
		}
		<-ticker.C
	}
}

func (n *Node) haveCommittedAllBlocks(expectedBlocks uint64) bool {
	n.lock.RLock()
	defer n.lock.RUnlock()
	return uint64(len(n.stats.blockLatencies)) >= expectedBlocks
}

// getOrCreatePBInstance returns or creates a PB instance for the given epoch
func (n *Node) getOrCreatePBInstance(epoch uint64) *pb.ProvableBroadcaster {
	n.pbLock.Lock()
	defer n.pbLock.Unlock()

	if inst, exists := n.pbInstances[epoch]; exists {
		return inst
	}

	// Compute f parameter
	f := n.nodeNum - n.quorumNum

	// Build local addr:port
	local := n.clusterAddr[n.name] + ":" + strconv.Itoa(n.clusterPort[n.name])

	// Create new PB instance
	inst := pb.NewPBer(
		n.name,
		"sDumbo-r"+strconv.FormatUint(epoch, 10)+"-pb-"+n.name,
		local,
		n.clusterAddr,
		n.clusterPort,
		n.clusterAddrWithPorts,
		pbMsgType,
		n.trans,
		f, n.nodeNum, int(n.logger.GetLevel()),
		n.tsPublicKey,
		n.tsPrivateKey,
	)

	n.pbInstances[epoch] = inst
	return inst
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
		pb1LockReceived:  make(map[string]*FINALMsg),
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

// resetViewState resets the view-specific state when entering a new view
// This should be called when view change occurs (after receiving 2f+1 Vote-No)
// NOTE: Leader election is per-view, so we reset leaderDecided as well
func (n *Node) resetViewState(mvbaInst *MVBAInstance) {
	// Reset PB state (new PB instances will be created for new view)
	mvbaInst.pb1ValueReceived = make(map[string]bool)
	mvbaInst.pb1LockReceived = make(map[string]*FINALMsg)
	mvbaInst.pb1Values = make(map[string][]byte)
	mvbaInst.pb2ValueReceived = make(map[string]*FINISHMsg)
	mvbaInst.pb2LockReceived = make(map[string]bool)

	// Reset locked value for new view (will be set based on new view's input)
	mvbaInst.lockedValue = nil
	mvbaInst.lockedSigma1 = nil

	// Reset leader election state (each view needs new election)
	mvbaInst.doneReceived = make(map[string]bool)
	mvbaInst.leaderDecided = false
	mvbaInst.electedLeader = 0

	// Reset PreVote state
	mvbaInst.prevoteReceived = make(map[string]*PREVOTEMsg)
	mvbaInst.prevoteYesCount = 0
	mvbaInst.prevoteNoCount = 0

	// Reset Vote state
	mvbaInst.voteReceived = make(map[string]*VOTEMsg)
	mvbaInst.voteYesCount = 0
	mvbaInst.voteNoCount = 0
	mvbaInst.stage2Shares = make(map[string][]byte)

	// Reset Halt state
	mvbaInst.haltReceived = make(map[string]*HALTMsg)
	mvbaInst.halted = false
	mvbaInst.haltSent = false

	// Reset status to Finish (waiting for n-f FINISH messages)
	mvbaInst.status = MVBAStatusFinish

	n.logger.Debug("reset view state for new view",
		"epoch", mvbaInst.ID,
		"newView", mvbaInst.view)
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
		"sDumbo-r"+strconv.FormatUint(epoch, 10)+"-v"+strconv.FormatUint(view, 10)+"-smvba-pb1-"+n.name,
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
		"sDumbo-r"+strconv.FormatUint(epoch, 10)+"-v"+strconv.FormatUint(view, 10)+"-smvba-pb2-"+n.name,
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
		"sDumbo-r"+strconv.FormatUint(epoch, 10)+"-v"+strconv.FormatUint(view, 10)+"-smvba-le-"+n.name,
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

// extractEpochViewFromPBName extracts epoch and view from PB name
// Expected format: "sDumbo-r{epoch}-v{view}-smvba-pb1-{nodeName}"
// or "sDumbo-r{epoch}-v{view}-smvba-pb2-{nodeName}"
func extractEpochViewFromPBName(pbname string) (epoch uint64, view uint64, err error) {
	const prefix = "sDumbo-r"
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

	// Parse "r{epoch}-v{view}"
	if _, err := fmt.Sscanf(pbname[idx+len(prefix):], "%d-v%d", &epoch, &view); err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch and view from PB name %s: %v", pbname, err)
	}

	return epoch, view, nil
}

// extractEpochViewFromLEName extracts epoch and view from LE name
// Expected format: "sDumbo-r{epoch}-v{view}-smvba-le-{nodeName}"
func extractEpochViewFromLEName(lename string) (epoch uint64, view uint64, err error) {
	const prefix = "sDumbo-r"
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

	// Parse "r{epoch}-v{view}"
	if _, err := fmt.Sscanf(lename[idx+len(prefix):], "%d-v%d", &epoch, &view); err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch and view from LE name %s: %v", lename, err)
	}

	return epoch, view, nil
}

// NewBlock creates a new block for the given epoch
func (n *Node) NewBlock(epoch uint64) *Block {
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

// IsFaultyNode returns whether this node is faulty
func (n *Node) IsFaultyNode() bool {
	return n.isFaulty
}

// startPBListeners starts listeners for PB outputs for a given epoch
func (n *Node) startPBListeners(epoch uint64) {
	pbInst := n.getOrCreatePBInstance(epoch)
	valueCh := pbInst.ReturnValueChan()
	lockCh := pbInst.ReturnLockChan()

	// Use separate goroutines to read value and lock channels continuously
	go func() {
		for value := range valueCh {
			n.onPBValueReceived(epoch, value.Proposer, value.Data)
		}
	}()

	go func() {
		for lock := range lockCh {
			n.onPBLockReceived(epoch, lock.Proposer, lock.ValueHash, lock.LockSig)
		}
	}()
}

// onPBValueReceived is called when a PB value output is received (moved from msg_handle.go)
func (n *Node) onPBValueReceived(epoch uint64, proposer string, data []byte) {
	// Decode and store the received block
	var block Block
	if err := utils.Decode(data, &block); err != nil {
		n.logger.Error("failed to decode block from PB value", "epoch", epoch, "proposer", proposer, "error", err)
		return
	}

	// Store the block as received
	n.receiveBlock(epoch, &block)

	// Get or create MVBA instance (this function has its own lock)
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Now acquire lock to update the instance
	n.mvbaLock.Lock()
	mvbaInst.pb1ValueReceived[proposer] = true
	//receivedCount := len(mvbaInst.pb1ValueReceived)
	n.mvbaLock.Unlock()

	// // Check if we have n-f values
	// if receivedCount >= n.quorumNum {
	// 	n.logger.Debug("received n-f PB values, ready for SMVBA", "epoch", epoch)
	// }
}

// onPBLockReceived is called when a PB lock output is received (moved from msg_handle.go)
func (n *Node) onPBLockReceived(epoch uint64, proposer string, hash []byte, sig []byte) {
	// Send FINAL message
	finalMsg := FINALMsg{
		Proposer: proposer,
		ID:       epoch,
		H_i:      hash,
		Sigma_i:  sig,
	}

	if err := n.broadcastFinalMsg(&finalMsg); err != nil {
		n.logger.Error("failed to broadcast FINAL", "epoch", epoch, "error", err)
	}

	//n.logger.Debug("broadcasted FINAL message", "epoch", epoch, "proposer", proposer)
}
