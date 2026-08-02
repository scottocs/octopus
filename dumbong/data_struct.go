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

	// Agreement start time (when SMVBA starts for this epoch)
	AgreementStartTime int64
}

// NewMVBAInstance creates a new MVBAInstance with initialized state
func NewMVBAInstance(id uint64) *MVBAInstance {
	return &MVBAInstance{
		BaseMVBAInstance: smvba.NewBaseMVBAInstance(id),
		pb1LockReceived:  make(map[string]*BroadcastVoteMsg),
	}
}

// Retire drops both shared SMVBA state and Dumbo-NG-specific epoch state.
// The node calls it while holding mvbaLock.
func (m *MVBAInstance) Retire() {
	m.BaseMVBAInstance.Retire()
	m.pb1LockReceived = nil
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
// Corresponds to (current_j, digest_j, Σ_j)
// NOTE: 'Current' field represents slot index, not MVBA epoch
type CertEntry struct {
	Current      uint64 // current_j: slot index of last TX received from sender j
	Digest       []byte // digest_j: hash of TX_{j,current_j}
	ThresholdSig []byte // Σ_j: threshold signature for TX_{j,current_j}
}

// CertVector represents the current-cert vector
// Maps proposer ID to their certificate entry
type CertVector map[uint64]*CertEntry

// FixedTXRecord tracks fixed transaction batches
// Maps proposer ID -> slot index -> block
// NOTE: The second key is slot index (Block.Epoch), not MVBA epoch
type FixedTXRecord map[uint64]map[uint64]*Block
