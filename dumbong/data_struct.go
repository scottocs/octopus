package dumbong

import (
	"time"

	"github.com/scottocs/octopus/common/utils"
)

// Block represents a transaction block in Dumbo-NG
type Block struct {
	Proposer         string
	Transactions     [][]byte
	Timestamp        int64
	Epoch            uint64 // epoch number (renamed from Slot)
	ProposerID       uint64 // proposer index
	PrevThresholdSig []byte // Σ_{s-1}: threshold signature from previous epoch
}

// GetHash returns the SHA256 hash of a block
func (b *Block) GetHash() ([]byte, error) {
	encodedBlock, err := utils.Encode(b)
	if err != nil {
		return nil, err
	}
	return utils.GenMsgHashSum(encodedBlock)
}

// Ledger tracks committed blocks
type Ledger struct {
	blocks      map[uint64]map[uint64]*Block // map from Epoch s to proposer i to block
	blockStatus map[uint64]map[uint64]uint8  // map from Epoch s to proposer i to block status
	h           uint64                       // current ledger height (number of committed slots/epochs)
	hList       map[uint64]uint64            // map from proposer i to its ledger height
}

// Block status constants
const (
	BlockStatusUnknown   uint8 = iota // unknown status
	BlockStatusReceived               // block received but not yet fixed
	BlockStatusFixed                  // block fixed (confirmed by quorum via Σ_{s-1})
	BlockStatusCommitted              // block committed via SMVBA
)

// MVBAInstance represents state for one SMVBA instance (one epoch)
type MVBAInstance struct {
	ID               uint64
	view             uint64 // current view number
	status           MVBAStatus
	currentViewInput []byte // v_i: input for current view (from previous view or initial value)
	lockedValue      []byte // locked value in current view
	lockedSigma1     []byte // sigma1 for locked value in current view
	decidedValue     []byte // final decided value
	decidedSigma2    []byte // final decided sigma2

	// PB1 state (current view)
	pb1ValueReceived map[string]bool
	pb1LockReceived  map[string]*BroadcastVoteMsg // Note: using BroadcastVoteMsg for consistency
	pb1Values        map[string][]byte            // Store Wi data from PB1 value outputs

	// PB2 state (current view)
	pb2ValueReceived map[string]*FINISHMsg // Store FINISH messages with full information
	pb2LockReceived  map[string]bool

	// Leader election (shared across views)
	leaderDecided bool
	electedLeader uint64

	// DONE messages (shared across views)
	doneReceived map[string]bool

	// PreVote state (current view)
	prevoteReceived map[string]*PREVOTEMsg
	prevoteYesCount int
	prevoteNoCount  int

	// Vote state (current view)
	voteReceived map[string]*VOTEMsg
	voteYesCount int
	voteNoCount  int
	stage2Shares map[string][]byte // Store Stage2Share from Vote-Yes messages for aggregating σ_2

	// Halt state (current view)
	haltReceived map[string]*HALTMsg
	halted       bool
	haltSent     bool // Track if we already sent HALT to avoid duplication
}

// MVBAStatus indicates the current stage of an SMVBA instance
type MVBAStatus int

const (
	MVBAStatusInit MVBAStatus = iota
	MVBAStatusPB1
	MVBAStatusFinish
	MVBAStatusPB2
	MVBAStatusDone
	MVBAStatusPreVote
	MVBAStatusVote
	MVBAStatusHalt
	MVBAStatusDecided
)

// RecoveryState tracks help requests and responses
type RecoveryState struct {
	callHelpSent  map[uint64]bool
	helpReceived  map[uint64]map[string]*HELPMsg
	missingEpochs []uint64
}

// Statistics for performance measurement
type Statistics struct {
	blockLatencies []int64
	commitTimes    []int64
	startTime      time.Time
}

// CertEntry represents a certificate entry in current-cert vector
// Corresponds to (Epoch, digest, Σ) in the PDF
type CertEntry struct {
	Epoch        uint64 // Epoch index (s-1)
	Digest       []byte // hash of TX_{j,s-1}
	ThresholdSig []byte // Σ_{s-1}: threshold signature
}
