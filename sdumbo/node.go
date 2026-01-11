package sdumbo

import (
	"strconv"
	"sync"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/smvba"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/conn"
)

type Node struct {
	*base.BaseNode // Embedded base node with common fields

	ledger      *Ledger
	roundNumber uint64 // the number of rounds (epochs) the protocol will run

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

	// SMVBA component factory for managing PB1/PB2/LE instances
	smvbaFactory *smvba.SMVBAComponentFactory

	// Statistics
	stats            *Statistics
	statisticsFinish chan bool

	// Control channels
	nextEpoch chan uint64
}

func NewNode(conf *config.Config) *Node {
	// Prepare common BaseNode parameters
	newClusterIndex, nodeNum, quorumNum, index := base.PrepareBaseNodeParams(conf)

	// Initialize BaseNode
	baseNode := base.NewBaseNode(
		conf.Name,
		index,
		nodeNum,
		quorumNum,
		newClusterIndex,
		conf.ClusterAddr,
		conf.ClusterPort,
		conf.ClusterAddrWithPorts,
		conf.PublicKeyMap,
		conf.PrivateKey,
		conf.TsPublicKey,
		conf.TsPrivateKey,
		conf.IsFaulty,
		conf.MaxPool,
		conf.BatchSize,
		conf.LogLevel,
		"sDumbo",
	)
	// Add reflectedTypesMap to BaseNode
	baseNode.ReflectedTypesMap = reflectedTypesMap

	n := Node{
		BaseNode: baseNode,
	}

	// Initialize protocol-specific fields
	n.ledger = base.NewCommonLedger()
	n.roundNumber = uint64(conf.Round)

	n.mvbaInstances = make(map[uint64]*MVBAInstance)
	n.pbInstances = make(map[uint64]*pb.ProvableBroadcaster)
	n.smvbaPB1Instances = make(map[uint64]map[uint64]*pb.ProvableBroadcaster)
	n.smvbaPB2Instances = make(map[uint64]map[uint64]*pb.ProvableBroadcaster)
	n.smvbaLEInstances = make(map[uint64]map[uint64]*le.LeaderElection)

	// Initialize SMVBA component factory
	smvbaConfig := &smvba.ComponentConfig{
		NodeName:             conf.Name,
		ProtocolName:         "sDumbo",
		ClusterAddr:          conf.ClusterAddr,
		ClusterPort:          conf.ClusterPort,
		ClusterAddrWithPorts: conf.ClusterAddrWithPorts,
		GetTransport:         func() *conn.NetworkTransport { return n.Trans },
		NodeNum:              nodeNum,
		QuorumNum:            quorumNum,
		LogLevel:             int(n.Logger.GetLevel()),
		TsPublicKey:          conf.TsPublicKey,
		TsPrivateKey:         conf.TsPrivateKey,
	}
	n.smvbaFactory = smvba.NewSMVBAComponentFactory(smvbaConfig, smvbaPb1MsgType, smvbaPb2MsgType, smvbaLeMsgType)

	n.stats = base.NewStatistics()
	n.statisticsFinish = make(chan bool, 1)
	n.nextEpoch = make(chan uint64, 1)

	return &n
}

// RunLoop is the main execution loop
func (n *Node) RunLoop() {
	n.stats.StartTime = time.Now()

	for epoch := uint64(0); epoch <= n.roundNumber; epoch++ {
		n.Logger.Debug("starting epoch", "epoch", epoch)

		// Broadcast this node's block
		go n.broadcastBlock(epoch, n.Index)

		// Start listeners for this epoch's PB instance
		go n.startPBListeners(epoch)

		// Wait for epoch to complete
		<-n.nextEpoch
	}

	// Wait for all blocks to commit
	n.waitUntilAllBlocksCommitted()

	// Calculate statistics using common method
	n.Lock.Lock()
	metrics := n.stats.CalculateMetrics(n.BatchSize)
	n.Lock.Unlock()

	if metrics.BlockNum == 0 {
		n.Logger.Warn("no committed blocks; skipping metrics", "rounds", n.roundNumber)
		return
	}

	n.Logger.Info("the average", "latency", metrics.Latency, "throughput", metrics.Throughput)
	n.Logger.Info("the total commit", "block number", metrics.BlockNum, "time", metrics.PastTime)

	n.statisticsFinish <- true
}

// verifySigED25519, IsFaultyNode, StartP2PListen, EstablishP2PConns are now inherited from BaseNode

func (n *Node) waitUntilAllBlocksCommitted() {
	if n.NodeNum == 0 {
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
				if mvba.Status == MVBAStatusDecided {
					decidedCount++
				}
			}
		}
		n.mvbaLock.RUnlock()

		if decidedCount >= expectedEpochs {
			return
		}

		// Get committed count with lock protection
		n.Lock.RLock()
		committed := uint64(len(n.stats.BlockLatencies))
		n.Lock.RUnlock()

		// Log progress every 5 seconds
		if time.Since(lastLog) > 5*time.Second {
			n.Lock.Lock()
			// Check which proposer has incomplete blocks
			proposerBlockCounts := make(map[uint64]int)
			for i := uint64(0); i < uint64(n.NodeNum); i++ {
				if h, ok := n.ledger.HList[i]; ok {
					// Count how many blocks this proposer has committed
					count := 0
					for epoch := uint64(0); epoch <= n.roundNumber; epoch++ {
						if blocks, ok := n.ledger.Blocks[epoch]; ok {
							if _, ok := blocks[i]; ok {
								count++
							}
						}
					}
					proposerBlockCounts[i] = count
					if count < int(n.roundNumber+1) {
						n.Logger.Info("incomplete proposer blocks",
							"proposer", i,
							"lastEpoch", h,
							"count", count,
							"expected", n.roundNumber+1)
					}
				} else {
					proposerBlockCounts[i] = 0
				}
			}
			n.Lock.Unlock()
			n.Logger.Info("waiting for epochs to decide",
				"decidedEpochs", decidedCount,
				"expectedEpochs", expectedEpochs,
				"committed", committed,
				"node", n.Name,
				"perProposer", proposerBlockCounts)
			lastLog = time.Now()
		}
		<-ticker.C
	}
}

func (n *Node) haveCommittedAllBlocks(expectedBlocks uint64) bool {
	n.Lock.RLock()
	defer n.Lock.RUnlock()
	return uint64(len(n.stats.BlockLatencies)) >= expectedBlocks
}

// getOrCreateMVBAInstance returns or creates an MVBA instance for the given epoch
func (n *Node) getOrCreateMVBAInstance(epoch uint64) *MVBAInstance {
	n.mvbaLock.Lock()
	defer n.mvbaLock.Unlock()

	if inst, exists := n.mvbaInstances[epoch]; exists {
		return inst
	}

	inst := NewMVBAInstance(epoch)
	n.mvbaInstances[epoch] = inst
	return inst
}

// resetViewState resets the view-specific state when entering a new view
// This should be called when view change occurs (after receiving 2f+1 Vote-No)
// NOTE: Leader election is per-view, so we reset leaderDecided as well
func (n *Node) resetViewState(mvbaInst *MVBAInstance) {
	// Use common reset logic from BaseMVBAInstance
	mvbaInst.BaseMVBAInstance.ResetViewState()

	// Reset protocol-specific fields
	mvbaInst.pb1LockReceived = make(map[string]*FINALMsg)

	n.Logger.Debug("reset view state for new view",
		"epoch", mvbaInst.ID,
		"newView", mvbaInst.View)
}

// getOrCreateSMVBAPB1 returns or creates a PB1 instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBAPB1(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	return n.smvbaFactory.GetOrCreatePB1(epoch, view)
}

// getOrCreateSMVBAPB2 returns or creates a PB2 instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBAPB2(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	return n.smvbaFactory.GetOrCreatePB2(epoch, view)
}

// getOrCreateSMVBALE returns or creates a leader election instance for SMVBA (epoch, view)
func (n *Node) getOrCreateSMVBALE(epoch uint64, view uint64) *le.LeaderElection {
	return n.smvbaFactory.GetOrCreateLE(epoch, view)
}

// getOrCreatePBInstance returns or creates a PB instance for the given epoch
func (n *Node) getOrCreatePBInstance(epoch uint64) *pb.ProvableBroadcaster {
	n.pbLock.Lock()
	defer n.pbLock.Unlock()

	if inst, exists := n.pbInstances[epoch]; exists {
		return inst
	}

	// Note: PB instances are now managed by factory, but this method is kept
	// for backward compatibility with startPBListeners
	// In future refactoring, consider moving this logic to use factory as well
	f := n.GetFaultyNum()
	local := n.ClusterAddr[n.Name] + ":" + strconv.Itoa(n.ClusterPort[n.Name])

	inst := pb.NewPBer(
		n.Name,
		"sDumbo-r"+strconv.FormatUint(epoch, 10)+"-pb-"+n.Name,
		local,
		n.ClusterAddr,
		n.ClusterPort,
		n.ClusterAddrWithPorts,
		pbMsgType,
		n.Trans,
		f, n.NodeNum, int(n.Logger.GetLevel()),
		n.TsPublicKey,
		n.TsPrivateKey,
	)

	n.pbInstances[epoch] = inst
	return inst
}

// NewBlock creates a new block for the given epoch
func (n *Node) NewBlock(epoch uint64) *Block {
	var batch [][]byte
	tx := utils.GenerateTX(20)
	for i := 0; i < n.BatchSize; i++ {
		batch = append(batch, tx)
	}
	timestamp := time.Now().UnixNano()
	return &Block{
		Proposer:     n.Name,
		Transactions: batch,
		Timestamp:    timestamp,
		Epoch:        epoch,
		ProposerID:   n.Index,
	}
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
		n.Logger.Error("failed to decode block from PB value", "epoch", epoch, "proposer", proposer, "error", err)
		return
	}

	// Store the block as received
	n.receiveBlock(epoch, &block)

	// Get or create MVBA instance (this function has its own lock)
	mvbaInst := n.getOrCreateMVBAInstance(epoch)

	// Now acquire lock to update the instance
	n.mvbaLock.Lock()
	mvbaInst.PB1ValueReceived[proposer] = true
	//receivedCount := len(mvbaInst.PB1ValueReceived)
	n.mvbaLock.Unlock()

	// // Check if we have n-f values
	// if receivedCount >= n.QuorumNum {
	// 	n.Logger.Debug("received n-f PB values, ready for SMVBA", "epoch", epoch)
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
		n.Logger.Error("failed to broadcast FINAL", "epoch", epoch, "error", err)
	}

	//n.Logger.Debug("broadcasted FINAL message", "epoch", epoch, "proposer", proposer)
}
