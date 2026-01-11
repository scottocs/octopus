package dumbong

import "github.com/scottocs/octopus/common/base"

// Block is an alias for base.Block
type Block = base.Block

// Ledger is an alias for base.CommonLedger
type Ledger = base.CommonLedger

// Statistics is an alias for base.Statistics
type Statistics = base.Statistics

// RecoveryState is an alias for base.RecoveryState
type RecoveryState = base.RecoveryState

// Block status constants
const (
	BlockStatusUnknown   = base.BlockStatusUnknown
	BlockStatusReceived  = base.BlockStatusReceived
	BlockStatusFixed     = base.BlockStatusFixed
	BlockStatusCommitted = base.BlockStatusCommitted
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
	stage2Shares map[string][]byte // Store Stage2Share from Vote-Yes messages for aggregating 锜絖2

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

// CertEntry represents a certificate entry in current-cert vector
// Corresponds to (Epoch, digest, 鍗? in the PDF
type CertEntry struct {
	Epoch        uint64 // Epoch index (s-1)
	Digest       []byte // hash of TX_{j,s-1}
	ThresholdSig []byte // 鍗盻{s-1}: threshold signature
}
