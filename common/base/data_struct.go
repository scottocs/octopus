package base

import (
	"encoding/hex"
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
	return utils.GenMsgHashSum(encodedBlock)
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
	BlockLatencies []int64
	CommitTimes    []int64
	StartTime      time.Time
}

// NewStatistics creates a new Statistics instance
func NewStatistics() *Statistics {
	return &Statistics{
		BlockLatencies: make([]int64, 0),
		CommitTimes:    make([]int64, 0),
		StartTime:      time.Now(),
	}
}

// CommittedBlockCount returns the number of committed blocks
func (s *Statistics) CommittedBlockCount() int {
	return len(s.BlockLatencies)
}

// HasReachedExpectedBlocks checks if committed blocks have reached the expected count
func (s *Statistics) HasReachedExpectedBlocks(expected int) bool {
	return len(s.BlockLatencies) >= expected
}

// MetricsResult holds the calculated performance metrics
type MetricsResult struct {
	Throughput  float64 // transactions per second
	Latency     float64 // average latency in seconds
	PastTime    float64 // total elapsed time in seconds
	BlockNum    int     // number of committed blocks
	CommitCount int     // number of commit events
}

// CalculateMetrics calculates performance metrics from collected statistics
// batchSize: number of transactions per block
// Returns MetricsResult with throughput, latency, and other metrics
func (s *Statistics) CalculateMetrics(batchSize int) *MetricsResult {
	startTime := s.StartTime.UnixNano()
	commitCount := len(s.CommitTimes)
	blockNum := len(s.BlockLatencies)

	result := &MetricsResult{
		CommitCount: commitCount,
		BlockNum:    blockNum,
	}

	if commitCount == 0 || blockNum == 0 {
		return result
	}

	end := s.CommitTimes[commitCount-1]
	totalTime := int64(0)
	for _, t := range s.BlockLatencies {
		totalTime += t
	}

	pastTime := float64(end-startTime) / 1e9
	if pastTime <= 0 {
		pastTime = 1
	}

	result.PastTime = pastTime
	result.Throughput = float64(blockNum*batchSize) / pastTime
	result.Latency = float64(totalTime) / 1e9 / float64(blockNum)

	return result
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
