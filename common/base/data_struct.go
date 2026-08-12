package base

import (
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/scottocs/octopus/common/utils"
)

// Block represents a transaction block used across all BFT protocols
type Block struct {
	Proposer     string   // node name that proposed this block
	Transactions [][]byte // batch of transactions
	Timestamp    int64    // block creation timestamp

	Epoch      uint64 // epoch/round/slot number
	ProposerID uint64 // proposer index

	// Protocol-specific fields (optional, may be empty/nil)
	BlockStatus      uint8  // for all protocols
	RQC              []byte // for octopus (Round Quorum Certificate)
	DQC              []byte // for octopus (Decide Quorum Certificate)
	PrevThresholdSig []byte // for dumbong (threshold signature from previous epoch)
}

// GetHash returns the SHA256 hash of a block
func (b *Block) GetHash() ([]byte, error) {
	encodedBlock, err := utils.Encode(b)
	if err != nil {
		return nil, err
	}
	return utils.GenMsgHashSum(encodedBlock), nil
}

// GetHashAsString returns the hash of the block as a hex string
func (b *Block) GetHashAsString() (string, error) {
	hash, err := b.GetHash()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hash), nil
}

// Block status constants (used by octopus)
const (
	BlockStatusUnknown       uint8 = iota // unknown status
	BlockStatusUnresolvedRQC              // normal block determined with RQC (octopus)
	BlockStatusResolvedRQC                // a block appended to the ledger with RQC (octopus)
	BlockStatusResolvedDQC                // a dummy block generated with DQC (octopus)
	BlockStatusReceived                   // block received but not yet fixed (dumbong/sdumbo)
	BlockStatusFixed                      // block fixed (confirmed by quorum) (dumbong)
	BlockStatusCommitted                  // block committed via SMVBA (dumbong/sdumbo)
)

// CommonLedger tracks committed blocks across all BFT protocols
type CommonLedger struct {
	Blocks      map[uint64]map[uint64]*Block // map from epoch to proposer ID to block
	BlockStatus map[uint64]map[uint64]uint8  // map from epoch to proposer ID to block status
	H           uint64                       // current ledger height
	HList       map[uint64]uint64            // map from proposer ID to its ledger height
}

// NewCommonLedger creates a new CommonLedger instance
func NewCommonLedger() *CommonLedger {
	return &CommonLedger{
		Blocks:      make(map[uint64]map[uint64]*Block),
		BlockStatus: make(map[uint64]map[uint64]uint8),
		H:           0,
		HList:       make(map[uint64]uint64),
	}
}

// Statistics for performance measurement (used by dumbong and sdumbo)
type Statistics struct {
	StartTime time.Time

	// Detailed timing information for each block (keyed by dataSN)
	BroadcastStartTimes map[uint64]int64 // dataSN -> broadcast start time (block creation)
	BroadcastEndTimes   map[uint64]int64 // dataSN -> broadcast end time (CBC/PB completion)
	AgreementStartTimes map[uint64]int64 // dataSN -> agreement start time (ABA/SMVBA start)
	FinalCommitTimes    map[uint64]int64 // dataSN -> final commit time

	mu sync.RWMutex // protects all map fields
}

// NewStatistics creates a new Statistics instance
func NewStatistics() *Statistics {
	return &Statistics{
		StartTime:           time.Now(),
		BroadcastStartTimes: make(map[uint64]int64),
		BroadcastEndTimes:   make(map[uint64]int64),
		AgreementStartTimes: make(map[uint64]int64),
		FinalCommitTimes:    make(map[uint64]int64),
	}
}

// CommittedBlockCount returns the number of committed blocks
func (s *Statistics) CommittedBlockCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.FinalCommitTimes)
}

// HasReachedExpectedBlocks checks if committed blocks have reached the expected count
func (s *Statistics) HasReachedExpectedBlocks(expected int) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.FinalCommitTimes) >= expected
}

// SetBroadcastStartTime sets the broadcast start time for a block
func (s *Statistics) SetBroadcastStartTime(dataSN uint64, timestamp int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.BroadcastStartTimes[dataSN] = timestamp
}

// SetBroadcastEndTime sets the broadcast end time for a block
func (s *Statistics) SetBroadcastEndTime(dataSN uint64, timestamp int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.BroadcastEndTimes[dataSN] = timestamp
}

// SetBroadcastEndTimeIfAbsent records the first locally verified broadcast
// certificate. A later payload arrival must not move this phase boundary.
func (s *Statistics) SetBroadcastEndTimeIfAbsent(dataSN uint64, timestamp int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.BroadcastEndTimes[dataSN]; !exists {
		s.BroadcastEndTimes[dataSN] = timestamp
	}
}

// SetAgreementStartTime sets the agreement start time for a block (only if not already set)
func (s *Statistics) SetAgreementStartTime(dataSN uint64, timestamp int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.AgreementStartTimes[dataSN]; !exists {
		s.AgreementStartTimes[dataSN] = timestamp
	}
}

// SetFinalCommitTime sets the final commit time for a block
func (s *Statistics) SetFinalCommitTime(dataSN uint64, timestamp int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.FinalCommitTimes[dataSN] = timestamp
}

// BlockLatency returns a synchronized broadcast-to-commit duration.
func (s *Statistics) BlockLatency(dataSN uint64) (time.Duration, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	start, hasStart := s.BroadcastStartTimes[dataSN]
	commit, hasCommit := s.FinalCommitTimes[dataSN]
	if !hasStart || !hasCommit || commit <= start {
		return 0, false
	}
	return time.Duration(commit - start), true
}

// MetricsResult holds the calculated performance metrics
type MetricsResult struct {
	BlockNum           int     // number of committed blocks
	ValidBlockNum      int     // number of blocks with complete timing information
	Throughput         float64 // transactions per second
	Latency            float64 // average latency in seconds
	TotalCommitTime    float64 // total commit time (sum of all block latencies) in seconds
	TotalBroadcastTime float64 // total time from broadcast start to end (seconds)
	TotalWaitTime      float64 // total time from broadcast end to agreement start (seconds)
	TotalAgreementTime float64 // total time from agreement start to commit (seconds)
	TotalRunTime       float64 // total time from first broadcast start to last commit (seconds)
}

// CalculateMetrics calculates performance metrics from collected statistics
// batchSize: number of transactions per block
// Returns MetricsResult with throughput, latency, and other metrics
func (s *Statistics) CalculateMetrics(batchSize int) *MetricsResult {
	s.mu.RLock()
	defer s.mu.RUnlock()

	blockNum := len(s.FinalCommitTimes)

	result := &MetricsResult{
		BlockNum: blockNum,
	}

	if blockNum == 0 {
		return result
	}

	// Calculate detailed timing metrics from the new timing data
	var totalBroadcast, totalWait, totalAgreement, totalLatency int64
	var lastCommitTime int64
	var firstBroadcastTime int64 = -1
	validBlockCount := 0

	for dataSN, commitTime := range s.FinalCommitTimes {
		broadcastStart, hasBroadcastStart := s.BroadcastStartTimes[dataSN]
		broadcastEnd, hasBroadcastEnd := s.BroadcastEndTimes[dataSN]
		agreementStart, hasAgreementStart := s.AgreementStartTimes[dataSN]

		// Every exported and aggregated sample must use the same complete,
		// positive broadcast-to-commit interval. This prevents partial timing
		// records from inflating the throughput numerator.
		if !hasBroadcastStart || !hasBroadcastEnd || !hasAgreementStart || commitTime <= broadcastStart {
			continue
		}
		validBlockCount++
		totalLatency += commitTime - broadcastStart

		if firstBroadcastTime == -1 || broadcastStart < firstBroadcastTime {
			firstBroadcastTime = broadcastStart
		}
		if commitTime > lastCommitTime {
			lastCommitTime = commitTime
		}

		broadcastTime, waitTime, agreementTime := partitionTiming(
			broadcastStart, broadcastEnd, agreementStart, commitTime,
		)
		totalBroadcast += broadcastTime
		totalWait += waitTime
		totalAgreement += agreementTime

	}

	// Set valid block count in result
	result.ValidBlockNum = validBlockCount

	// Convert to seconds and store in result
	if validBlockCount > 0 {
		// Latency: average time from each block's broadcast start to its commit
		result.Latency = float64(totalLatency) / 1e9 / float64(validBlockCount)

		result.TotalBroadcastTime = float64(totalBroadcast) / 1e9
		result.TotalWaitTime = float64(totalWait) / 1e9
		result.TotalAgreementTime = float64(totalAgreement) / 1e9
		// Total commit time equals total latency (sum of all block latencies)
		result.TotalCommitTime = result.TotalBroadcastTime + result.TotalWaitTime + result.TotalAgreementTime

		// Throughput: based on protocol start time to last commit time
		timeSpan := float64(lastCommitTime-firstBroadcastTime) / 1e9
		result.TotalRunTime = timeSpan
		if timeSpan > 0 {
			result.Throughput = float64(validBlockCount*batchSize) / timeSpan
		}
	}

	return result
}

// ExportTimingDataToCSV exports detailed timing data for each block to a CSV file
// filename: path to the output CSV file
func (s *Statistics) ExportTimingDataToCSV(filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create CSV file: %w", err)
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Write header
	header := []string{"DataSN", "BroadcastTime_ms", "WaitTime_ms", "AgreementTime_ms"}
	if err := writer.Write(header); err != nil {
		return fmt.Errorf("failed to write CSV header: %w", err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	// Collect all dataSNs and sort them
	dataSNs := make([]uint64, 0, len(s.FinalCommitTimes))
	for dataSN := range s.FinalCommitTimes {
		dataSNs = append(dataSNs, dataSN)
	}
	sort.Slice(dataSNs, func(i, j int) bool { return dataSNs[i] < dataSNs[j] })

	// Write data for each block
	for _, dataSN := range dataSNs {
		commitTime := s.FinalCommitTimes[dataSN]
		broadcastStart, hasBroadcastStart := s.BroadcastStartTimes[dataSN]
		broadcastEnd, hasBroadcastEnd := s.BroadcastEndTimes[dataSN]
		agreementStart, hasAgreementStart := s.AgreementStartTimes[dataSN]

		// Match CalculateMetrics' complete-sample gate exactly.
		if !hasBroadcastStart || !hasBroadcastEnd || !hasAgreementStart || commitTime <= broadcastStart {
			continue
		}

		// Calculate mutually exclusive phase times in milliseconds.
		broadcastDuration, waitDuration, agreementDuration := partitionTiming(
			broadcastStart, broadcastEnd, agreementStart, commitTime,
		)
		broadcastTime := float64(broadcastDuration) / 1e6
		waitTime := float64(waitDuration) / 1e6
		agreementTime := float64(agreementDuration) / 1e6

		// Write row
		row := []string{
			fmt.Sprintf("%d", dataSN),
			fmt.Sprintf("%.2f", broadcastTime),
			fmt.Sprintf("%.2f", waitTime),
			fmt.Sprintf("%.2f", agreementTime),
		}
		if err := writer.Write(row); err != nil {
			return fmt.Errorf("failed to write CSV row: %w", err)
		}
	}

	return nil
}

// partitionTiming converts possibly overlapping protocol timestamps into a
// mutually exclusive end-to-end decomposition. Agreement cannot consume time
// before this node has the payload, and every boundary is clamped to commit.
func partitionTiming(broadcastStart, broadcastEnd, agreementStart, commitTime int64) (int64, int64, int64) {
	if commitTime <= broadcastStart {
		return 0, 0, 0
	}
	broadcastBoundary := broadcastEnd
	if broadcastBoundary < broadcastStart {
		broadcastBoundary = broadcastStart
	}
	if broadcastBoundary > commitTime {
		broadcastBoundary = commitTime
	}
	agreementBoundary := agreementStart
	if agreementBoundary < broadcastBoundary {
		agreementBoundary = broadcastBoundary
	}
	if agreementBoundary > commitTime {
		agreementBoundary = commitTime
	}
	return broadcastBoundary - broadcastStart,
		agreementBoundary - broadcastBoundary,
		commitTime - agreementBoundary
}

// ExportMetricsToLog exports performance metrics to a log file
// filename: path to the output log file
// metrics: the calculated metrics result
func (s *Statistics) ExportMetricsToLog(filename string, batchSize int) error {
	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create log file: %w", err)
	}
	defer file.Close()

	metrics := s.CalculateMetrics(batchSize) // assuming batch size of 1000 for logging

	// Calculate percentages
	var broadcastPercent, waitPercent, agreementPercent float64
	if metrics.TotalCommitTime > 0 {
		broadcastPercent = (metrics.TotalBroadcastTime / metrics.TotalCommitTime) * 100
		waitPercent = (metrics.TotalWaitTime / metrics.TotalCommitTime) * 100
		agreementPercent = (metrics.TotalAgreementTime / metrics.TotalCommitTime) * 100
	}

	// Format the statistics output
	statsOutput := fmt.Sprintf("============================================================\n"+
		"Performance Statistics\n"+
		"============================================================\n"+
		"Total committed blocks:\t\t\t%d\n"+
		"Stats blocks (with complete timing):\t%d\n"+
		"Throughput:\t\t\t\t\t%.2f tx/s\n"+
		"Average latency:\t\t\t%.4f seconds\n"+
		"Total commit time:\t\t\t%.4f seconds\n"+
		"Total broadcast time:\t\t%.2f%%\n"+
		"Total wait time:\t\t\t%.2f%%\n"+
		"Total agreement time:\t\t%.2f%%\n"+
		"Total run time:\t\t\t\t%.4f seconds\n"+
		"============================================================\n",
		metrics.BlockNum,
		metrics.ValidBlockNum,
		metrics.Throughput,
		metrics.Latency,
		metrics.TotalCommitTime,
		broadcastPercent,
		waitPercent,
		agreementPercent,
		metrics.TotalRunTime,
	)

	// Write to file
	_, err = file.WriteString(statsOutput)
	if err != nil {
		return fmt.Errorf("failed to write to log file: %w", err)
	}

	return nil
}

// RecoveryState tracks recovery information (used by dumbong and sdumbo)
type RecoveryState struct {
	CallHelpSent  map[uint64]bool
	HelpReceived  map[uint64]map[string]interface{} // HELPMsg type varies by protocol
	MissingEpochs []uint64
}

// NewRecoveryState creates a new RecoveryState instance
func NewRecoveryState() *RecoveryState {
	return &RecoveryState{
		CallHelpSent:  make(map[uint64]bool),
		HelpReceived:  make(map[uint64]map[string]interface{}),
		MissingEpochs: make([]uint64, 0),
	}
}
