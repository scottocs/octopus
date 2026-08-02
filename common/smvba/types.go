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

// MVBAInstanceInterface defines the interface for accessing MVBA instance state
// This allows the common SMVBA logic to work with different implementations
type MVBAInstanceInterface interface {
	// Status getters and setters
	GetStatus() MVBAStatus
	SetStatus(status MVBAStatus)

	// View getters and setters
	GetView() uint64
	IncrementView()

	// Locked value getters and setters
	GetLockedValue() []byte
	SetLockedValue(value []byte)
	GetLockedSigma1() []byte
	SetLockedSigma1(sigma []byte)

	// Decided value getters and setters
	GetDecidedValue() []byte
	SetDecidedValue(value []byte)
	GetDecidedSigma2() []byte
	SetDecidedSigma2(sigma []byte)

	// PB1 value operations
	SetPB1Value(proposer string, data []byte)
	GetPB1Value(proposer string) []byte

	// PB2 value operations
	SetPB2ValueReceived(proposer string, msg *FINISHMsg)
	GetPB2ValueReceived(proposer string) *FINISHMsg
	GetPB2ValueReceivedCount() int
	GetPB2ValueReceivedProposers() []string

	// Leader election getters and setters
	GetLeaderDecided() bool
	SetLeaderDecided(decided bool)
	GetElectedLeader() uint64
	SetElectedLeader(leader uint64)

	// DONE message operations
	SetDoneReceived(proposer string, received bool)
	GetDoneReceivedCount() int

	// PreVote operations
	SetPreVoteReceived(proposer string, msg *PREVOTEMsg)
	GetPreVoteReceived(proposer string) *PREVOTEMsg
	GetAllPreVoteReceived() []*PREVOTEMsg
	GetPreVoteYesCount() int
	IncrementPreVoteYesCount()
	GetPreVoteNoCount() int
	IncrementPreVoteNoCount()

	// Vote operations
	SetVoteReceived(proposer string, msg *VOTEMsg)
	GetVoteReceived(proposer string) *VOTEMsg
	GetAllVoteReceived() []*VOTEMsg
	GetVoteYesCount() int
	IncrementVoteYesCount()
	GetVoteNoCount() int
	IncrementVoteNoCount()

	// Stage2 share operations
	SetStage2Share(proposer string, share []byte)
	GetAllStage2Shares() map[string][]byte

	// Halt operations
	SetHaltReceived(proposer string, msg *HALTMsg)
	GetHaltReceived(proposer string) *HALTMsg
	GetHaltReceivedCount() int
	GetHalted() bool
	SetHalted(halted bool)
	GetHaltSent() bool
	SetHaltSent(sent bool)

	// PB2 started tracking
	GetPB2Started() bool
	SetPB2Started(started bool)

	// View state reset
	ResetViewState()

	// Current view input
	GetCurrentViewInput() []byte
	SetCurrentViewInput(input []byte)

	// Original Wi data
	GetOriginalWiData() []byte
	SetOriginalWiData(data []byte)

	// Lifetime management for per-epoch listener goroutines.
	Done() <-chan struct{}
	IsRetired() bool
}

// ============================================================================
// Digest Types for Threshold Signatures
// ============================================================================

// PreVoteNoDigest is the digest structure for PreVote-No threshold signature
type PreVoteNoDigest struct {
	MsgType string
	Epoch   uint64
	View    uint64
	Leader  uint64
}

// Stage2Digest is the digest structure for Stage2 (Vote-Yes) threshold signature
type Stage2Digest struct {
	Epoch  uint64
	View   uint64
	Leader uint64
	Stage  uint64
	VHash  []byte
}

// UnlockedDigest is the digest structure for Unlocked threshold signature
type UnlockedDigest struct {
	MsgType string
	Epoch   uint64
	View    uint64
	Leader  uint64
}

// ============================================================================
// Base MVBA Instance - Common implementation for all protocols
// ============================================================================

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

// ============================================================================
// MVBAInstanceInterface implementation for BaseMVBAInstance
// ============================================================================

func (b *BaseMVBAInstance) GetStatus() MVBAStatus        { return b.Status }
func (b *BaseMVBAInstance) SetStatus(status MVBAStatus)  { b.Status = status }
func (b *BaseMVBAInstance) GetView() uint64              { return b.View }
func (b *BaseMVBAInstance) IncrementView()               { b.View++ }
func (b *BaseMVBAInstance) GetLockedValue() []byte       { return b.LockedValue }
func (b *BaseMVBAInstance) SetLockedValue(v []byte)      { b.LockedValue = v }
func (b *BaseMVBAInstance) GetLockedSigma1() []byte      { return b.LockedSigma1 }
func (b *BaseMVBAInstance) SetLockedSigma1(s []byte)     { b.LockedSigma1 = s }
func (b *BaseMVBAInstance) GetDecidedValue() []byte      { return b.DecidedValue }
func (b *BaseMVBAInstance) SetDecidedValue(v []byte)     { b.DecidedValue = v }
func (b *BaseMVBAInstance) GetDecidedSigma2() []byte     { return b.DecidedSigma2 }
func (b *BaseMVBAInstance) SetDecidedSigma2(s []byte)    { b.DecidedSigma2 = s }
func (b *BaseMVBAInstance) GetCurrentViewInput() []byte  { return b.CurrentViewInput }
func (b *BaseMVBAInstance) SetCurrentViewInput(v []byte) { b.CurrentViewInput = v }
func (b *BaseMVBAInstance) GetOriginalWiData() []byte    { return b.OriginalWiData }
func (b *BaseMVBAInstance) SetOriginalWiData(v []byte)   { b.OriginalWiData = v }

func (b *BaseMVBAInstance) SetPB1Value(proposer string, data []byte) { b.PB1Values[proposer] = data }
func (b *BaseMVBAInstance) GetPB1Value(proposer string) []byte       { return b.PB1Values[proposer] }

func (b *BaseMVBAInstance) SetPB2ValueReceived(proposer string, msg *FINISHMsg) {
	b.PB2ValueReceived[proposer] = msg
}
func (b *BaseMVBAInstance) GetPB2ValueReceived(proposer string) *FINISHMsg {
	return b.PB2ValueReceived[proposer]
}
func (b *BaseMVBAInstance) GetPB2ValueReceivedCount() int { return len(b.PB2ValueReceived) }
func (b *BaseMVBAInstance) GetPB2ValueReceivedProposers() []string {
	proposers := make([]string, 0, len(b.PB2ValueReceived))
	for p := range b.PB2ValueReceived {
		proposers = append(proposers, p)
	}
	return proposers
}

func (b *BaseMVBAInstance) GetLeaderDecided() bool           { return b.LeaderDecided }
func (b *BaseMVBAInstance) SetLeaderDecided(d bool)          { b.LeaderDecided = d }
func (b *BaseMVBAInstance) GetElectedLeader() uint64         { return b.ElectedLeader }
func (b *BaseMVBAInstance) SetElectedLeader(l uint64)        { b.ElectedLeader = l }
func (b *BaseMVBAInstance) SetDoneReceived(p string, r bool) { b.DoneReceived[p] = r }
func (b *BaseMVBAInstance) GetDoneReceivedCount() int        { return len(b.DoneReceived) }

func (b *BaseMVBAInstance) SetPreVoteReceived(proposer string, msg *PREVOTEMsg) {
	b.PrevoteReceived[proposer] = msg
}
func (b *BaseMVBAInstance) GetPreVoteReceived(proposer string) *PREVOTEMsg {
	return b.PrevoteReceived[proposer]
}
func (b *BaseMVBAInstance) GetAllPreVoteReceived() []*PREVOTEMsg {
	msgs := make([]*PREVOTEMsg, 0, len(b.PrevoteReceived))
	for _, m := range b.PrevoteReceived {
		msgs = append(msgs, m)
	}
	return msgs
}
func (b *BaseMVBAInstance) GetPreVoteYesCount() int   { return b.PrevoteYesCount }
func (b *BaseMVBAInstance) IncrementPreVoteYesCount() { b.PrevoteYesCount++ }
func (b *BaseMVBAInstance) GetPreVoteNoCount() int    { return b.PrevoteNoCount }
func (b *BaseMVBAInstance) IncrementPreVoteNoCount()  { b.PrevoteNoCount++ }

func (b *BaseMVBAInstance) SetVoteReceived(proposer string, msg *VOTEMsg) {
	b.VoteReceived[proposer] = msg
}
func (b *BaseMVBAInstance) GetVoteReceived(proposer string) *VOTEMsg { return b.VoteReceived[proposer] }
func (b *BaseMVBAInstance) GetAllVoteReceived() []*VOTEMsg {
	msgs := make([]*VOTEMsg, 0, len(b.VoteReceived))
	for _, m := range b.VoteReceived {
		msgs = append(msgs, m)
	}
	return msgs
}
func (b *BaseMVBAInstance) GetVoteYesCount() int                   { return b.VoteYesCount }
func (b *BaseMVBAInstance) IncrementVoteYesCount()                 { b.VoteYesCount++ }
func (b *BaseMVBAInstance) GetVoteNoCount() int                    { return b.VoteNoCount }
func (b *BaseMVBAInstance) IncrementVoteNoCount()                  { b.VoteNoCount++ }
func (b *BaseMVBAInstance) SetStage2Share(p string, s []byte)      { b.Stage2Shares[p] = s }
func (b *BaseMVBAInstance) GetAllStage2Shares() map[string][]byte  { return b.Stage2Shares }
func (b *BaseMVBAInstance) SetHaltReceived(p string, msg *HALTMsg) { b.HaltReceived[p] = msg }
func (b *BaseMVBAInstance) GetHaltReceived(p string) *HALTMsg      { return b.HaltReceived[p] }
func (b *BaseMVBAInstance) GetHaltReceivedCount() int              { return len(b.HaltReceived) }
func (b *BaseMVBAInstance) GetHalted() bool                        { return b.Halted }
func (b *BaseMVBAInstance) SetHalted(h bool)                       { b.Halted = h }
func (b *BaseMVBAInstance) GetHaltSent() bool                      { return b.HaltSent }
func (b *BaseMVBAInstance) SetHaltSent(s bool)                     { b.HaltSent = s }
func (b *BaseMVBAInstance) GetPB2Started() bool                    { return b.PB2Started }
func (b *BaseMVBAInstance) SetPB2Started(s bool)                   { b.PB2Started = s }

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
