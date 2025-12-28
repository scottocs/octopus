package sdumbo

import "time"

// Block represents a transaction block in sDumbo
type Block struct {
	Proposer     string
	Transactions [][]byte
	Timestamp    int64
	Epoch        uint64 // epoch/round number
	ProposerID   uint64 // proposer index
}

// Ledger tracks committed blocks
type Ledger struct {
	blocks      map[uint64]map[uint64]*Block // map from epoch k to proposer i to block
	blockStatus map[uint64]map[uint64]uint8  // map from epoch k to proposer i to block status
	h           uint64                       // current ledger height (number of committed epochs)
	hList       map[uint64]uint64            // map from proposer i to its ledger height
}

// Block status constants
const (
	BlockStatusUnknown   uint8 = iota // unknown status
	BlockStatusReceived               // block received via PB
	BlockStatusCommitted              // block committed via SMVBA
)

// MVBAInstance represents state for one SMVBA instance
type MVBAInstance struct {
	ID            uint64
	view          uint64
	status        MVBAStatus
	lockedValue   []byte
	lockedSigma1  []byte
	decidedValue  []byte
	decidedSigma2 []byte

	// PB1 state
	pb1ValueReceived map[string]bool
	pb1LockReceived  map[string]*FINALMsg // Store FINAL messages with lock proofs
	pb1Values        map[string][]byte    // Store Wi data from PB1 value outputs

	// PB2 state (after FINISH)
	pb2ValueReceived map[string]*FINISHMsg // Store FINISH messages with full information
	pb2LockReceived  map[string]bool

	// Leader election
	leaderDecided bool
	electedLeader uint64

	// DONE messages
	doneReceived map[string]bool

	// PreVote state
	prevoteReceived map[string]*PREVOTEMsg
	prevoteYesCount int
	prevoteNoCount  int

	// Vote state
	voteReceived map[string]*VOTEMsg
	voteYesCount int
	voteNoCount  int
	stage2Shares map[string][]byte // Store Stage2Share from Vote-Yes messages for aggregating σ_2

	// Halt state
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
