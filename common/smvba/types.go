package smvba

import "sync"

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

// FINISHMsg represents a FINISH message in SMVBA
type FINISHMsg struct {
	Proposer string
	ID       uint64
	View     uint64
	V        []byte
	Sigma    []byte
}

// DONEMsg represents a DONE message in SMVBA
type DONEMsg struct {
	Proposer string
	ID       uint64
	View     uint64
	Share    []byte
}

// PREVOTEMsg represents a PREVOTE message in SMVBA
type PREVOTEMsg struct {
	Proposer string
	ID       uint64
	View     uint64
	Leader   uint64
	Yes      bool
	V        []byte
	Sigma    []byte
	NoShare  []byte
}

// VOTEMsg represents a VOTE message in SMVBA
type VOTEMsg struct {
	Proposer      string
	ID            uint64
	View          uint64
	Leader        uint64
	Yes           bool
	V             []byte
	Sigma1        []byte
	Stage2Share   []byte
	SigmaPN       []byte
	UnlockedShare []byte
}

// HALTMsg represents a HALT message in SMVBA
type HALTMsg struct {
	Proposer string
	ID       uint64
	View     uint64
	Leader   uint64
	V        []byte
	Sigma2   []byte
}

// BaseMVBAInstance contains all common SMVBA state shared by different protocols
type BaseMVBAInstance struct {
	ID               uint64
	View             uint64     // current view number
	Status           MVBAStatus // current SMVBA status
	CurrentViewInput []byte     // v_i: input for current view
	OriginalWiData   []byte     // original Wi data from view 0 (preserved across view changes)

	// Locked/Decided values
	LockedValue   []byte
	LockedSigma1  []byte
	DecidedValue  []byte
	DecidedSigma2 []byte

	// Commit tracking to prevent duplicate processing
	CommittedToLedger bool // true if CommitBlocksFromWi has already been called for this epoch

	// PB1 state
	PB1ValueReceived map[string]bool
	PB1Values        map[string][]byte // Store Wi data from PB1 value outputs

	// PB2 state
	PB2ValueReceived map[string]*FINISHMsg
	PB2LockReceived  map[string]bool

	// Leader election
	LeaderDecided bool
	ElectedLeader uint64

	// DONE messages
	DoneReceived map[string]bool

	// PreVote state
	PrevoteReceived map[string]*PREVOTEMsg
	PrevoteYesCount int
	PrevoteNoCount  int

	// Vote state
	VoteReceived map[string]*VOTEMsg
	VoteYesCount int
	VoteNoCount  int
	Stage2Shares map[string][]byte

	// Halt state
	HaltReceived map[string]*HALTMsg
	Halted       bool
	HaltSent     bool

	// PB2 started flag (independent of status to avoid race condition)
	PB2Started bool

	done     chan struct{}
	doneOnce sync.Once
}

// NewBaseMVBAInstance creates a new BaseMVBAInstance with initialized maps
func NewBaseMVBAInstance(id uint64) *BaseMVBAInstance {
	return &BaseMVBAInstance{
		ID:               id,
		Status:           MVBAStatusInit,
		PB1ValueReceived: make(map[string]bool),
		PB1Values:        make(map[string][]byte),
		PB2ValueReceived: make(map[string]*FINISHMsg),
		PB2LockReceived:  make(map[string]bool),
		DoneReceived:     make(map[string]bool),
		PrevoteReceived:  make(map[string]*PREVOTEMsg),
		VoteReceived:     make(map[string]*VOTEMsg),
		Stage2Shares:     make(map[string][]byte),
		HaltReceived:     make(map[string]*HALTMsg),
		done:             make(chan struct{}),
	}
}

// Done is closed when the enclosing protocol has committed or abandoned this
// MVBA epoch, allowing PB/LE listener goroutines to terminate.
func (b *BaseMVBAInstance) Done() <-chan struct{} { return b.done }

func (b *BaseMVBAInstance) IsRetired() bool {
	select {
	case <-b.done:
		return true
	default:
		return false
	}
}

// Retire releases all message payloads while leaving fresh empty maps so an
// already-running late handler cannot panic before it observes Done().
func (b *BaseMVBAInstance) Retire() {
	b.doneOnce.Do(func() {
		close(b.done)
		b.CurrentViewInput = nil
		b.OriginalWiData = nil
		b.LockedValue = nil
		b.LockedSigma1 = nil
		b.DecidedValue = nil
		b.DecidedSigma2 = nil
		b.PB1ValueReceived = make(map[string]bool)
		b.PB1Values = make(map[string][]byte)
		b.PB2ValueReceived = make(map[string]*FINISHMsg)
		b.PB2LockReceived = make(map[string]bool)
		b.DoneReceived = make(map[string]bool)
		b.PrevoteReceived = make(map[string]*PREVOTEMsg)
		b.VoteReceived = make(map[string]*VOTEMsg)
		b.Stage2Shares = make(map[string][]byte)
		b.HaltReceived = make(map[string]*HALTMsg)
	})
}

func (b *BaseMVBAInstance) ResetViewState() {
	// Reset PB state
	b.PB1ValueReceived = make(map[string]bool)
	// Do NOT clear PB1Values across view changes: the leader's Wi data may be
	// needed by HandleHaltMsg after a view change (HALT can arrive after view
	// change, but leaderWiData must still be available to CommitBlocksFromWi).
	b.PB2ValueReceived = make(map[string]*FINISHMsg)
	b.PB2LockReceived = make(map[string]bool)

	// Keep locked value across views so the next view can continue using lock proof.
	// A newer lock can still overwrite these fields when PB1/PREVOTE evidence arrives.

	// Reset leader election state (each view needs new election)
	b.DoneReceived = make(map[string]bool)
	b.LeaderDecided = false
	b.ElectedLeader = 0

	// Reset PreVote state
	b.PrevoteReceived = make(map[string]*PREVOTEMsg)
	b.PrevoteYesCount = 0
	b.PrevoteNoCount = 0

	// Reset Vote state
	b.VoteReceived = make(map[string]*VOTEMsg)
	b.VoteYesCount = 0
	b.VoteNoCount = 0
	b.Stage2Shares = make(map[string][]byte)

	// Reset Halt state
	b.HaltReceived = make(map[string]*HALTMsg)
	b.Halted = false
	b.HaltSent = false

	// Reset PB2 started flag
	b.PB2Started = false

	// Reset status to Finish (waiting for n-f FINISH messages)
	b.Status = MVBAStatusFinish
}
