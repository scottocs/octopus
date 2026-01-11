package dumbong

import (
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/smvba"
)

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
// Embeds BaseMVBAInstance for common SMVBA functionality
type MVBAInstance struct {
	*smvba.BaseMVBAInstance

	// Protocol-specific: PB1 lock received (Dumbo-NG uses BroadcastVoteMsg)
	pb1LockReceived map[string]*BroadcastVoteMsg
}

// NewMVBAInstance creates a new MVBAInstance with initialized state
func NewMVBAInstance(id uint64) *MVBAInstance {
	return &MVBAInstance{
		BaseMVBAInstance: smvba.NewBaseMVBAInstance(id),
		pb1LockReceived:  make(map[string]*BroadcastVoteMsg),
	}
}

// MVBAStatus is an alias for smvba.MVBAStatus
type MVBAStatus = smvba.MVBAStatus

// MVBAStatus constants
const (
	MVBAStatusInit    = smvba.MVBAStatusInit
	MVBAStatusPB1     = smvba.MVBAStatusPB1
	MVBAStatusFinish  = smvba.MVBAStatusFinish
	MVBAStatusPB2     = smvba.MVBAStatusPB2
	MVBAStatusDone    = smvba.MVBAStatusDone
	MVBAStatusPreVote = smvba.MVBAStatusPreVote
	MVBAStatusVote    = smvba.MVBAStatusVote
	MVBAStatusHalt    = smvba.MVBAStatusHalt
	MVBAStatusDecided = smvba.MVBAStatusDecided
)

// CertEntry represents a certificate entry in current-cert vector
// Corresponds to (Epoch, digest, σ) in the PDF
type CertEntry struct {
	Epoch        uint64 // Epoch index (s-1)
	Digest       []byte // hash of TX_{j,s-1}
	ThresholdSig []byte // σ_{s-1}: threshold signature
}
