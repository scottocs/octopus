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

const defaultMVBADecisionTimeout = 2 * time.Second

type Node struct {
	*base.BaseNode // Embedded base node with common fields

	useThresholdCrypto bool // whether to use threshold crypto

	ledger      *Ledger
	roundNumber uint64 // the number of rounds (epochs) the protocol will run

	// MVBA instances
	mvbaInstances map[uint64]*MVBAInstance
	mvbaLock      sync.RWMutex

	// Provable Broadcast instances (one per epoch, for main broadcast)
	pbInstances map[uint64]*pb.ProvableBroadcaster
	pbLock      sync.RWMutex
	pbListeners map[uint64]bool // track if listener is started for each epoch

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
	nextEpoch           chan uint64
	mvbaDecisionTimeout time.Duration // fail-safe timeout while waiting for nextEpoch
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
		conf.TxSize,
		conf.LogLevel,
		"sDumbo",
	)
	// Add reflectedTypesMap to BaseNode
	baseNode.ReflectedTypesMap = reflectedTypesMap

	n := Node{
		BaseNode:           baseNode,
		useThresholdCrypto: conf.UseThresholdCrypto,
	}

	// Initialize protocol-specific fields
	n.ledger = base.NewCommonLedger()
	n.roundNumber = uint64(conf.Round)

	n.mvbaInstances = make(map[uint64]*MVBAInstance)
	n.pbInstances = make(map[uint64]*pb.ProvableBroadcaster)
	n.pbListeners = make(map[uint64]bool)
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
		UseThresholdCrypto:   conf.UseThresholdCrypto,
	}
	n.smvbaFactory = smvba.NewSMVBAComponentFactory(smvbaConfig, smvbaPb1MsgType, smvbaPb2MsgType, smvbaLeMsgType)

	n.stats = base.NewStatistics()
	n.statisticsFinish = make(chan bool, 1)
	n.nextEpoch = make(chan uint64, 10)
	n.mvbaDecisionTimeout = defaultMVBADecisionTimeout
	if conf.MVBATimeoutSeconds > 0 {
		n.mvbaDecisionTimeout = time.Duration(conf.MVBATimeoutSeconds) * time.Second
	}

	return &n
}

// RunLoop is the main execution loop
func (n *Node) RunLoop() {
	n.stats.StartTime = time.Now()

	for epoch := uint64(0); epoch <= n.roundNumber; {
		n.Logger.Debug("starting epoch", "epoch", epoch)

		// Broadcast this node's block
		go n.broadcastBlock(epoch, n.Index)

		// Fail-safe: never block forever waiting for SMVBA completion signal.
		nextEpoch := epoch + 1
		select {
		case signaledEpoch := <-n.nextEpoch:
			nextEpoch = signaledEpoch
		case <-time.After(n.mvbaDecisionTimeout):
			n.Logger.Warn("SMVBA decision timeout, forcing epoch advance",
				"epoch", epoch,
				"timeout", n.mvbaDecisionTimeout)
		}

		// Monotonic progression: ignore stale nextEpoch signals.
		if nextEpoch <= epoch {
			nextEpoch = epoch + 1
		}

		epoch = nextEpoch
	}

	// Wait for all blocks to commit
	n.waitUntilAllBlocksCommitted()

	n.calculateAndLogStatistics()
}

// waitUntilAllBlocksCommitted waits until all expected blocks are committed
// For sDumbo, we wait for all epochs to be decided (each epoch commits leader's block)
func (n *Node) waitUntilAllBlocksCommitted() {
	if n.NodeNum == 0 {
		return
	}
	expectedBlocks := float64(n.roundNumber) * float64(n.QuorumNum) * 0.9 // 90% of total blocks

	// Condition check function
	conditionFn := func() bool {
		n.Lock.RLock()
		defer n.Lock.RUnlock()
		return n.stats.CommittedBlockCount() >= int(expectedBlocks)
	}

	// Progress logging function
	logProgressFn := func() {
		n.Lock.RLock()
		committed := n.stats.CommittedBlockCount()
		n.Lock.RUnlock()

		n.Logger.Info("waiting for blocks to commit",
			"committed", committed,
			"expected", expectedBlocks)
	}

	// Use common wait logic
	n.WaitUntilCondition(conditionFn, logProgressFn, 100*time.Millisecond, 5*time.Second)
}

// calculateAndLogStatistics calculates and logs performance metrics
func (n *Node) calculateAndLogStatistics() {
	// Call base method for common statistics
	n.BaseNode.CalculateAndLogStatistics(n.stats, n.BatchSize, n.roundNumber, n.statisticsFinish)
}

// NewBlock creates a new block for the given epoch
func (n *Node) NewBlock(epoch uint64) *Block {
	var batch [][]byte
	tx := utils.GenerateTX(n.TxSize)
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

// receiveBlock marks a block as received (via PB)
func (n *Node) receiveBlock(epoch uint64, block *Block) {
	n.Lock.Lock()
	defer n.Lock.Unlock()

	// Ensure maps exist for this epoch
	if _, exists := n.ledger.Blocks[epoch]; !exists {
		n.ledger.Blocks[epoch] = make(map[uint64]*Block)
	}
	if _, exists := n.ledger.BlockStatus[epoch]; !exists {
		n.ledger.BlockStatus[epoch] = make(map[uint64]uint8)
	}

	proposerID := block.ProposerID

	// Store as received if not already stored
	if _, exists := n.ledger.Blocks[epoch][proposerID]; !exists {
		n.ledger.Blocks[epoch][proposerID] = block
		n.ledger.BlockStatus[epoch][proposerID] = BlockStatusReceived
		//n.Logger.Debug("received block", "epoch", epoch, "proposer", block.Proposer, "proposerID", proposerID)
	}
}

// commitBlock commits a block to the ledger
func (n *Node) commitBlock(epoch uint64, block *Block) {
	n.Lock.Lock()
	defer n.Lock.Unlock()

	// Ensure maps exist for this epoch
	if _, exists := n.ledger.Blocks[epoch]; !exists {
		n.ledger.Blocks[epoch] = make(map[uint64]*Block)
	}
	if _, exists := n.ledger.BlockStatus[epoch]; !exists {
		n.ledger.BlockStatus[epoch] = make(map[uint64]uint8)
	}

	proposerID := block.ProposerID

	// Check if already committed
	if status, exists := n.ledger.BlockStatus[epoch][proposerID]; exists && status == BlockStatusCommitted {
		return
	}

	// Store the block
	n.ledger.Blocks[epoch][proposerID] = block
	n.ledger.BlockStatus[epoch][proposerID] = BlockStatusCommitted

	// Update ledger heights
	if n.ledger.HList[proposerID] < epoch+1 {
		n.ledger.HList[proposerID] = epoch + 1
	}

	// Update global height to current epoch
	if n.ledger.H < epoch+1 {
		n.ledger.H = epoch + 1
	}

	commitTime := time.Now().UnixNano()
	// Record final commit time
	dataSN := epoch*uint64(n.NodeNum) + proposerID
	n.stats.SetFinalCommitTime(dataSN, commitTime)
	// set MVBA decision timeout based on last agreement time (for next MVBA epoch)
	n.mvbaDecisionTimeout = time.Duration(n.stats.FinalCommitTimes[dataSN]-n.stats.AgreementStartTimes[dataSN])*2 + 1*time.Second

	n.Logger.Debug("committed block", "epoch", epoch, "proposer", block.Proposer, "proposerID", proposerID)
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
		n.useThresholdCrypto,
	)

	n.pbInstances[epoch] = inst

	// Start listeners for this instance if not already started
	if !n.pbListeners[epoch] {
		n.pbListeners[epoch] = true
		valueCh := inst.ReturnValueChan()
		lockCh := inst.ReturnLockChan()

		// Start listener goroutines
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

	return inst
}

// Stats returns the statistics object for external access
func (n *Node) Stats() *base.Statistics {
	return n.stats
}

// StatisticsFinish returns the channel that signals when statistics are ready
func (n *Node) StatisticsFinish() chan bool {
	return n.statisticsFinish
}
