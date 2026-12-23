package octopus

import (
	"fmt"
	"octopus/common/control"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"octopus/broadcast_primitive/aba"
	"octopus/broadcast_primitive/cbc"
	"octopus/common/base"
	"octopus/common/utils"
	"octopus/config"
)

const rootOnlyMaxActiveConnsPerTarget = 4

// ABAInputZeroDelay is the grace period before a missing-certificate input can
// become 0. Configure it before constructing nodes; each node snapshots it so
// running timers do not race with a later configuration change. Nonpositive
// values disable the wait. A ready input 1 is always submitted immediately.
var ABAInputZeroDelay = 15 * time.Millisecond

type octopusDiagnostics struct {
	rootInputTrue         atomic.Uint64
	rootInputFalse        atomic.Uint64
	rootDecisionTrue      atomic.Uint64
	rootDecisionFalse     atomic.Uint64
	payloadRecoveries     atomic.Uint64
	certificateRecoveries atomic.Uint64
	rowABAStarts          atomic.Uint64
	refinementABAStarts   atomic.Uint64
	dqcBlocks             atomic.Uint64
	missingAfterTrue      atomic.Uint64
	pullAttempts          atomic.Uint64
}

// seen includes verified certificates arriving before or after a dummy.
// pending counts only live certified slots, the predicate for root input 1.
type columnRQCs struct {
	seen, pending int
}

type Node struct {
	orderedResolutions []resolutionEntry
	*base.BaseNode     // Embedded base node with common fields

	useThresholdCrypto bool // whether to use threshold crypto
	lookahead          uint64
	abaRowThreshold    int           // number of consecutive columns covered by one root ABA batch
	rootOnlyBestCase   bool          // experiment mode: force eligible root ABAs true and disable row ABAs
	abaInputZeroDelay  time.Duration // snapshot of ABAInputZeroDelay

	ledger                     *Ledger
	pendingBlocks              map[uint64]map[uint64]*Block // map from block height k to proposer i to block
	decodedVALs                map[uint64]decodedVAL        // VAL prevalidation, guarded by Lock
	payloads                   map[uint64]verifiedPayload   // until dummy or successful archive, guarded by Lock
	rqcByColumn                map[uint64]*columnRQCs       // guarded by Lock
	rqcDigests                 map[uint64][]byte            // verified CBC payload hash by dataSN
	resolvedBlocks             map[uint64]uint8             // decided status by dataSN, pending ordered delivery
	consumerView               uint64                       // length of the consecutively delivered dataSN prefix
	blockSend                  map[uint64]map[uint64]bool   // mark whether have sent pending block at height k from proposer i
	producerSpace              uint64                       // window in columns beyond the delivered prefix
	producerBroadcastCurHeight uint64                       // the current height up to which producer will broadcast blocks
	producerBroadcastLimit     uint64                       // exclusive upper bound, advanced only by fully delivered columns
	payloadRetention           uint64                       // committed columns whose payloads stay resident in RAM
	payloadArchiveFloor        uint64                       // lowest committed column not yet scheduled for spillover
	archiveMu                  sync.Mutex                   // guards payloadArchiveDir, archiveClosed, and archiveWG.Add
	archiveIOMu                sync.Mutex                   // serializes atomic archive writes in payloadArchiveDir
	archiveWG                  sync.WaitGroup               // tracks active background spillover goroutines
	payloadArchiveDir          string                       // lazily created TMPDIR directory for spilled payloads
	archiveClosed              bool                         // set by CloseArchive
	pullRecoveries             map[uint64]chan struct{}     // cancel once a lookup succeeds or becomes obsolete
	certWaiters                map[uint64]map[string]bool   // peers whose certificate requests arrived early

	roundNumber uint64 // the number of rounds the protocol will run

	// Statistics
	stats            *Statistics
	statisticsFinish chan bool
	abaInstanceNum   int

	// CBC instances (one per block height)
	cbcInstances map[uint64]*cbc.ConsistentBroadcaster
	cbcLock      sync.RWMutex
	cbcListeners map[uint64]bool // track if listener is started

	// ABA containers keyed by the first dataSN of a root batch or row segment.
	// Each container may host multiple [start,end] refinement instances.
	abaInstances    map[uint64]*aba.AsynchronousBinaryAgreement
	abaLock         sync.RWMutex
	abaListeners    map[uint64]bool                 // track if listener is started
	abaStarted      map[uint64]bool                 // track blocks whose root batch ABA has been started
	abaTimings      []base.AgreementTiming          // completed local decisions, protected by abaLock
	agreementRanges map[aba.ABAInstanceID]time.Time // timing initialized once per ABA range
	abaLocalInputs  map[aba.ABAInstanceID]bool      // reserved local inputs, including pending timers; protected by abaLock
	zeroDelay       *adaptiveZeroDelay              // adaptive tentative-0 grace period controller
	diagnostics     octopusDiagnostics
	abaTransport    *control.Transport
}

func NewNode(conf *config.Config, producerSpace uint64) *Node {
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
		"Octopus",
	)
	baseNode.ConfigureSilentFaults(conf.FaultyNumber, conf.FaultyNodes)
	// Add reflectedTypesMap to BaseNode
	baseNode.ReflectedTypesMap = reflectedTypesMap

	n := Node{
		BaseNode:           baseNode,
		useThresholdCrypto: conf.UseThresholdCrypto,
		abaRowThreshold:    conf.AbaRowThreshold,
		rootOnlyBestCase:   conf.OctopusRootOnlyBestCase,
		abaInputZeroDelay:  ABAInputZeroDelay,
	}
	if n.rootOnlyBestCase {
		n.MaxActiveConnsPerTarget = rootOnlyMaxActiveConnsPerTarget
	}
	if n.abaRowThreshold <= 0 {
		n.abaRowThreshold = config.DefaultOctopusBatchWidth
	}

	n.lookahead = uint64(max(1, conf.OctopusLookahead))
	if conf.OctopusZeroDelayMS != nil {
		n.abaInputZeroDelay = time.Duration(*conf.OctopusZeroDelayMS) * time.Millisecond
	}

	// Initialize protocol-specific fields
	n.ledger = base.NewCommonLedger()
	n.pendingBlocks = make(map[uint64]map[uint64]*Block)
	n.rqcDigests = make(map[uint64][]byte)
	n.rqcByColumn = make(map[uint64]*columnRQCs)
	n.decodedVALs = make(map[uint64]decodedVAL)
	n.payloads = make(map[uint64]verifiedPayload)
	n.resolvedBlocks = make(map[uint64]uint8)
	n.consumerView = 0
	n.blockSend = make(map[uint64]map[uint64]bool)
	n.roundNumber = uint64(conf.Round)
	n.producerSpace = producerSpace
	n.payloadRetention = max(uint64(8), 2*n.producerSpace)
	n.producerBroadcastCurHeight = 0
	n.producerBroadcastLimit = min(n.producerSpace, n.producerEnd())
	n.pullRecoveries = make(map[uint64]chan struct{})
	n.certWaiters = make(map[uint64]map[string]bool)

	n.stats = base.NewStatistics()
	n.statisticsFinish = make(chan bool, 1)
	n.abaInstanceNum = 0

	n.cbcInstances = make(map[uint64]*cbc.ConsistentBroadcaster)
	n.cbcListeners = make(map[uint64]bool)
	n.abaInstances = make(map[uint64]*aba.AsynchronousBinaryAgreement)
	n.abaListeners = make(map[uint64]bool)
	n.abaStarted = make(map[uint64]bool)
	n.agreementRanges = make(map[aba.ABAInstanceID]time.Time)
	n.abaLocalInputs = make(map[aba.ABAInstanceID]bool)
	n.zeroDelay = newAdaptiveZeroDelay()

	n.abaTransport = control.New(n.BaseNode, "Octopus", reflectedTypesMap, func(tag uint8, _ interface{}) bool { return tag >= ABA_BVALTag && tag <= ABA_FINISHTag })
	return &n
}

// producerEnd is exclusive. Complete the final batch even if the measurement
// ends partway through it, then produce the look-ahead columns (one by default).
func (n *Node) producerEnd() uint64 {
	if n.roundNumber == 0 {
		return 0
	}
	width := uint64(n.abaRowThreshold)
	return ((n.roundNumber-1)/width+1)*width + n.lookaheadColumns()
}

func (n *Node) lookaheadColumns() uint64 {
	return max(1, n.lookahead)
}

// RunLoop broadcasts within the producer window and waits for ordered delivery.
func (n *Node) RunLoop() {
	// Producer goroutine: continuously tries to broadcast blocks
	producerDone := make(chan bool, 1)
	go func() {
		for {
			var nextHeight uint64
			var shouldBroadcast bool

			// Reserve the next height strictly under the lock to avoid duplicate broadcasts.
			// Fast-forward past heights already finalized (e.g. decided DQC while lagging)
			// so a transiently slow proposer rejoins the live frontier immediately instead
			// of spending uplink bandwidth on already-committed dummy slots.
			n.Lock.Lock()
			if n.producerBroadcastCurHeight < n.ledger.H {
				n.producerBroadcastCurHeight = n.ledger.H
			}
			for n.producerBroadcastCurHeight < n.producerBroadcastLimit &&
				n.NodeNum > 0 &&
				n.finishedLocked(
					n.producerBroadcastCurHeight*uint64(n.NodeNum)+n.Index,
					n.producerBroadcastCurHeight,
					n.Index,
				) {
				n.producerBroadcastCurHeight++
			}
			if n.producerBroadcastCurHeight < n.producerBroadcastLimit {
				nextHeight = n.producerBroadcastCurHeight
				n.producerBroadcastCurHeight++
				shouldBroadcast = true
			}
			n.Lock.Unlock()

			if shouldBroadcast {
				n.broadcastBlock(nextHeight, n.Index)
			} else {
				// No space available or all blocks broadcast, sleep briefly
				time.Sleep(10 * time.Millisecond)
				// Check if we've truly finished
				n.Lock.RLock()
				done := n.producerBroadcastCurHeight >= n.producerEnd()
				n.Lock.RUnlock()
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

	n.calculateAndLogStatistics()
}

// waitUntilAllBlocksCommitted waits until every logical decision in the exact
// measurement window is resolved. A correct proposer's late payload may still
// resolve to DQC, so completion cannot be based on the number of RQC payloads.
// Look-ahead columns only decide the final batch and are not measured.
func (n *Node) waitUntilAllBlocksCommitted() {
	if n.NodeNum == 0 {
		return
	}
	expectedDecisions := n.roundNumber * uint64(n.NodeNum)

	// Condition check function
	conditionFn := func() bool {
		n.Lock.RLock()
		defer n.Lock.RUnlock()
		return n.consumerView >= expectedDecisions
	}

	// Progress logging function
	logProgressFn := func() {
		n.Lock.RLock()
		consumerView := n.consumerView
		n.Lock.RUnlock()
		committed := n.stats.CommittedBlockCount()

		n.Logger.Info("waiting for measurement decisions",
			"consumerView", consumerView,
			"expectedDecisions", expectedDecisions,
			"payloadBlocks", committed)
	}

	// Use common wait logic
	n.WaitUntilCondition(conditionFn, logProgressFn, 100*time.Millisecond, 5*time.Second)
}

// calculateAndLogStatistics calculates and logs performance metrics
func (n *Node) calculateAndLogStatistics() {
	// Call base method for common statistics
	metrics := n.BaseNode.CalculateAndLogStatistics(n.stats, n.BatchSize, n.roundNumber, n.statisticsFinish)

	if metrics.BlockNum == 0 {
		return
	}

	// Log the DQC share over the same exact measurement window. Look-ahead
	// decisions must not affect the paper metric.
	dqcNum := 0
	resolvedNum := 0
	n.Lock.RLock()
	for height, statusMap := range n.ledger.BlockStatus {
		if height >= n.roundNumber {
			continue
		}
		for _, status := range statusMap {
			switch status {
			case ResolvedRQC:
				resolvedNum++
			case ResolvedDQC:
				dqcNum++
				resolvedNum++
			}
		}
	}
	n.Lock.RUnlock()
	dqcRate := 0.0
	if resolvedNum > 0 {
		dqcRate = float64(dqcNum) / float64(resolvedNum) * 100
	}
	n.abaLock.RLock()
	count := n.abaInstanceNum
	n.abaLock.RUnlock()
	n.Logger.Info(fmt.Sprintf("ABA Instance count: %d", count))
	n.Logger.Info(fmt.Sprintf("DQC rate: %.2f%% (%d/%d)", dqcRate, dqcNum, resolvedNum))

	var cbcDiagnostics cbc.Diagnostics
	n.cbcLock.RLock()
	for _, inst := range n.cbcInstances {
		snapshot := inst.DiagnosticsSnapshot()
		cbcDiagnostics.FinalBeforeValueCount += snapshot.FinalBeforeValueCount
		cbcDiagnostics.FinalBeforeValueWaitTime += snapshot.FinalBeforeValueWaitTime
		cbcDiagnostics.VALSendFailures += snapshot.VALSendFailures
		cbcDiagnostics.FINALSendFailures += snapshot.FINALSendFailures
	}
	n.cbcLock.RUnlock()
	if n.abaTransport != nil {
		n.Logger.Info("ABA transport diagnostics", "counters", n.abaTransport.Snapshot())
	}
	var coinAttempts, coinSent, coinDuplicates uint64
	n.abaLock.RLock()
	for _, inst := range n.abaInstances {
		a, b, c := inst.CoinShareDiagnostics()
		coinAttempts += a
		coinSent += b
		coinDuplicates += c
	}
	n.abaLock.RUnlock()
	n.Logger.Info("ABA coin-share diagnostics", "attempts", coinAttempts, "signed", coinSent, "duplicates", coinDuplicates, "suppressed", coinAttempts-coinSent)
	n.Logger.Info("Octopus diagnostics",
		"rootInputTrue", n.diagnostics.rootInputTrue.Load(),
		"rootInputFalse", n.diagnostics.rootInputFalse.Load(),
		"rootDecisionFalse", n.diagnostics.rootDecisionFalse.Load(),
		"rowABAStarts", n.diagnostics.rowABAStarts.Load(),
		"refinementABAStarts", n.diagnostics.refinementABAStarts.Load(),
		"dqcBlocks", n.diagnostics.dqcBlocks.Load(),
		"missingAfterTrue", n.diagnostics.missingAfterTrue.Load(),
		"pullAttempts", n.diagnostics.pullAttempts.Load(),
		"cbcFinalBeforeVAL", cbcDiagnostics.FinalBeforeValueCount,
		"cbcFinalBeforeVALWaitMs", float64(cbcDiagnostics.FinalBeforeValueWaitTime)/float64(time.Millisecond),
		"cbcVALSendFailures", cbcDiagnostics.VALSendFailures,
		"cbcFINALSendFailures", cbcDiagnostics.FINALSendFailures,
	)
}

// NewBlock creates a new block for the given height and proposer index
func (n *Node) NewBlock(height uint64, proposerIndex uint64) *Block {
	batch := [][]byte{}
	tx := utils.GenerateTX(n.TxSize)
	for i := 0; i < n.BatchSize; i++ {
		batch = append(batch, tx)
	}
	timestamp := time.Now().UnixNano()
	return &Block{
		Proposer:     n.Name,
		Transactions: batch,
		Timestamp:    timestamp,
		ProposerID:   proposerIndex,
		Epoch:        height,
		BlockStatus:  Unknown,
		RQC:          nil,
		DQC:          nil,
	}
}

// receiveBlock marks a block as received in pendingBlocks
func (n *Node) receiveBlock(height uint64, block *Block) {
	n.Lock.Lock()
	defer n.Lock.Unlock()

	n.receiveBlockLocked(height, block)
}

func (n *Node) receiveBlockLocked(height uint64, block *Block) {
	// Ensure maps exist for this height
	if _, exists := n.pendingBlocks[height]; !exists {
		n.pendingBlocks[height] = make(map[uint64]*Block)
	}

	proposerID := block.ProposerID

	// A delayed payload must never replace a terminal decision.
	dataSN := height*uint64(n.NodeNum) + proposerID
	if n.finishedLocked(dataSN, height, proposerID) {
		return
	}
	n.cancelPullLocked(dataSN)
	n.pendingBlocks[height][proposerID] = block
	// CBC and PULL use the same immutable producer timestamp.
	if block.Timestamp > 0 {
		n.stats.SetBroadcastStartTime(dataSN, block.Timestamp)
	}
	n.stats.SetBroadcastEndTimeIfAbsent(dataSN, time.Now().UnixNano())

	// An ABA true decision may arrive before this node has the certified
	// payload. Preserve ordered delivery until CBC or PULL supplies the real
	// block, then atomically promote the unresolved slot and release its prefix.
	if n.resolvedBlocks[dataSN] == UnresolvedRQC && hasRQCPayload(block) {
		block.BlockStatus = ResolvedRQC
		n.resolvedBlocks[dataSN] = ResolvedRQC
		n.advanceViewLocked()
	}

}

// commitBlockLocked commits a block to the ledger (caller must hold lock)
func (n *Node) commitBlockLocked(height uint64, block *Block) {

	// Ensure ledger maps exist for this height
	if n.ledger.Blocks[height] == nil {
		n.ledger.Blocks[height] = make(map[uint64]*Block)
		n.ledger.BlockStatus[height] = make(map[uint64]uint8)
	}

	proposerID := block.ProposerID

	// Check if already committed
	if status, exists := n.ledger.BlockStatus[height][proposerID]; exists && status == block.BlockStatus {
		return
	}

	// Store the block in ledger
	n.ledger.Blocks[height][proposerID] = block
	n.ledger.BlockStatus[height][proposerID] = block.BlockStatus

	// Update ledger heights
	if n.ledger.HList[proposerID] < height+1 {
		n.ledger.HList[proposerID] = height + 1
	}

	// Paper metrics count only real payload blocks proposed by provisioned
	// correct nodes. DQC blocks contain no transactions and must not be credited
	// with a full batch.
	if block.Timestamp > 0 &&
		len(block.Transactions) > 0 &&
		block.BlockStatus == ResolvedRQC &&
		!n.FaultyNodes[proposerID] &&
		height < n.roundNumber {
		commitAt := time.Now().UnixNano()
		// Record final commit time
		dataSN := uint64(n.NodeNum)*height + proposerID
		n.stats.SetFinalCommitTime(dataSN, commitAt)
	}

	n.Logger.Debug("committed block", "height", height, "proposer", block.Proposer, "proposerID", proposerID, "status", block.BlockStatus)
}

// getOrCreateCBCInstance returns or creates a CBC instance for the given block height
func (n *Node) getOrCreateCBCInstance(height uint64) *cbc.ConsistentBroadcaster {
	n.cbcLock.Lock()
	defer n.cbcLock.Unlock()

	if inst, exists := n.cbcInstances[height]; exists {
		return inst
	}

	// Compute f, t parameters
	nVal := n.NodeNum
	f := n.GetFaultyNum()
	t := n.QuorumNum // equals n - f

	// Build local addr:port
	local := n.ClusterAddr[n.Name] + ":" + strconv.Itoa(n.ClusterPort[n.Name])

	// Create CBC instance
	inst := cbc.NewCBCer(
		n.Name,
		"Octopus-r"+strconv.FormatUint(height, 10)+"-cbc-"+n.Name,
		local,
		n.ClusterAddr,
		n.ClusterPort,
		n.ClusterAddrWithPorts,
		cbcMsgType,
		n.Trans,
		f, nVal, t, int(n.Logger.GetLevel()),
		n.TsPublicKey,
		n.TsPrivateKey,
		n.useThresholdCrypto,
	)

	n.cbcInstances[height] = inst

	// Start listener for this instance
	if !n.cbcListeners[height] {
		n.cbcListeners[height] = true
		go n.startCBCListener(height, inst)
	}

	return inst
}

// getOrCreateABAInstance returns or creates an ABA container keyed by the range's first dataSN.
func (n *Node) getOrCreateABAInstance(abaKey uint64) *aba.AsynchronousBinaryAgreement {
	n.abaLock.Lock()
	defer n.abaLock.Unlock()

	if inst, exists := n.abaInstances[abaKey]; exists {
		return inst
	}

	// Compute f, t parameters
	nVal := n.NodeNum
	f := n.GetFaultyNum()
	t := n.QuorumNum

	// Build local addr:port
	local := n.ClusterAddr[n.Name] + ":" + strconv.Itoa(n.ClusterPort[n.Name])

	// Create ABA instance
	inst := aba.NewABA(
		n.Name,
		"Octopus-r"+strconv.FormatUint(abaKey, 10)+"-aba-"+n.Name,
		local,
		n.ClusterAddr,
		n.ClusterPort,
		n.Trans,
		abaMsgType,
		f, nVal, t, int(n.Logger.GetLevel()),
		n.PrivateKey,
		n.TsPublicKey,
		n.TsPrivateKey,
		n.useThresholdCrypto,
	)

	if n.abaTransport != nil {
		inst.SetBroadcaster(n.abaTransport.Broadcast)
	}
	n.abaInstances[abaKey] = inst

	// Start listener for this instance
	if !n.abaListeners[abaKey] {
		n.abaListeners[abaKey] = true
		go n.startABAListener(abaKey, inst)
	}

	return inst
}

// startCBCListener starts listening to CBC output for a specific block height
func (n *Node) startCBCListener(height uint64, cbcInst *cbc.ConsistentBroadcaster) {
	cbcDataCh := cbcInst.ReturnDataChan()
	cbcCertificateCh := cbcInst.ReturnCertificateChan()
	for {
		select {
		case cert, ok := <-cbcCertificateCh:
			if !ok {
				cbcCertificateCh = nil
				continue
			}
			n.onCBCCertified(cert)
		case data, ok := <-cbcDataCh:
			if !ok {
				cbcDataCh = nil
				continue
			}
			n.onCBCDelivered(data)
			cbcInst.Release(data.DataSN)
		}
		if cbcDataCh == nil && cbcCertificateCh == nil {
			return
		}
	}
}

// startABAListener starts listening to ABA output for a specific block height
func (n *Node) startABAListener(height uint64, abaInst *aba.AsynchronousBinaryAgreement) {
	abaDecideCh := abaInst.ReturnDecisionChan()
	for decision := range abaDecideCh {
		abaInst.ReleaseInstance(decision.Start, decision.End)
		n.onABADecided(decision)
	}
}

// Stats returns the statistics object for external access
func (n *Node) Stats() *base.Statistics {
	return n.stats
}

// StatisticsFinish returns the channel that signals when statistics are ready
func (n *Node) StatisticsFinish() chan bool {
	return n.statisticsFinish
}

// SetAbaRowThreshold sets the number of columns covered by one root ABA batch.
func (n *Node) SetAbaRowThreshold(threshold int) {
	if threshold <= 0 {
		threshold = config.DefaultOctopusBatchWidth
	}
	n.Lock.Lock()
	defer n.Lock.Unlock()
	n.abaRowThreshold = threshold
	n.producerBroadcastLimit = max(n.producerBroadcastCurHeight, min(n.ledger.H+n.producerSpace, n.producerEnd()))
}

// EnsurePendingBlocksMap ensures the pendingBlocks sub-map for a given height exists
func (n *Node) EnsurePendingBlocksMap(height uint64) {
	if n.pendingBlocks[height] == nil {
		n.pendingBlocks[height] = make(map[uint64]*Block)
	}
}
