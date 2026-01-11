package smvba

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

	// View state reset
	ResetViewState()

	// Current view input
	GetCurrentViewInput() []byte
	SetCurrentViewInput(input []byte)
}
