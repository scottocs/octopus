package dumbong

import (
	"github.com/scottocs/octopus/common/smvba"
)

// MVBAInstanceWrapper wraps MVBAInstance to implement smvba.MVBAInstanceInterface
type MVBAInstanceWrapper struct {
	inst *MVBAInstance
}

// Wrap creates a new wrapper around MVBAInstance
func (m *MVBAInstance) Wrap() smvba.MVBAInstanceInterface {
	return &MVBAInstanceWrapper{inst: m}
}

// Status getters and setters
func (w *MVBAInstanceWrapper) GetStatus() smvba.MVBAStatus {
	return smvba.MVBAStatus(w.inst.status)
}

func (w *MVBAInstanceWrapper) SetStatus(status smvba.MVBAStatus) {
	w.inst.status = MVBAStatus(status)
}

// View getters and setters
func (w *MVBAInstanceWrapper) GetView() uint64 {
	return w.inst.view
}

func (w *MVBAInstanceWrapper) IncrementView() {
	w.inst.view++
}

// Locked value getters and setters
func (w *MVBAInstanceWrapper) GetLockedValue() []byte {
	return w.inst.lockedValue
}

func (w *MVBAInstanceWrapper) SetLockedValue(value []byte) {
	w.inst.lockedValue = value
}

func (w *MVBAInstanceWrapper) GetLockedSigma1() []byte {
	return w.inst.lockedSigma1
}

func (w *MVBAInstanceWrapper) SetLockedSigma1(sigma []byte) {
	w.inst.lockedSigma1 = sigma
}

// Decided value getters and setters
func (w *MVBAInstanceWrapper) GetDecidedValue() []byte {
	return w.inst.decidedValue
}

func (w *MVBAInstanceWrapper) SetDecidedValue(value []byte) {
	w.inst.decidedValue = value
}

func (w *MVBAInstanceWrapper) GetDecidedSigma2() []byte {
	return w.inst.decidedSigma2
}

func (w *MVBAInstanceWrapper) SetDecidedSigma2(sigma []byte) {
	w.inst.decidedSigma2 = sigma
}

// PB1 value operations
func (w *MVBAInstanceWrapper) SetPB1Value(proposer string, data []byte) {
	w.inst.pb1Values[proposer] = data
}

func (w *MVBAInstanceWrapper) GetPB1Value(proposer string) []byte {
	return w.inst.pb1Values[proposer]
}

// PB2 value operations
func (w *MVBAInstanceWrapper) SetPB2ValueReceived(proposer string, msg *smvba.FINISHMsg) {
	w.inst.pb2ValueReceived[proposer] = (*FINISHMsg)(msg)
}

func (w *MVBAInstanceWrapper) GetPB2ValueReceived(proposer string) *smvba.FINISHMsg {
	msg := w.inst.pb2ValueReceived[proposer]
	if msg == nil {
		return nil
	}
	return (*smvba.FINISHMsg)(msg)
}

func (w *MVBAInstanceWrapper) GetPB2ValueReceivedCount() int {
	return len(w.inst.pb2ValueReceived)
}

func (w *MVBAInstanceWrapper) GetPB2ValueReceivedProposers() []string {
	proposers := make([]string, 0, len(w.inst.pb2ValueReceived))
	for proposer := range w.inst.pb2ValueReceived {
		proposers = append(proposers, proposer)
	}
	return proposers
}

// Leader election getters and setters
func (w *MVBAInstanceWrapper) GetLeaderDecided() bool {
	return w.inst.leaderDecided
}

func (w *MVBAInstanceWrapper) SetLeaderDecided(decided bool) {
	w.inst.leaderDecided = decided
}

func (w *MVBAInstanceWrapper) GetElectedLeader() uint64 {
	return w.inst.electedLeader
}

func (w *MVBAInstanceWrapper) SetElectedLeader(leader uint64) {
	w.inst.electedLeader = leader
}

// DONE message operations
func (w *MVBAInstanceWrapper) SetDoneReceived(proposer string, received bool) {
	w.inst.doneReceived[proposer] = received
}

func (w *MVBAInstanceWrapper) GetDoneReceivedCount() int {
	return len(w.inst.doneReceived)
}

// PreVote operations
func (w *MVBAInstanceWrapper) SetPreVoteReceived(proposer string, msg *smvba.PREVOTEMsg) {
	w.inst.prevoteReceived[proposer] = (*PREVOTEMsg)(msg)
}

func (w *MVBAInstanceWrapper) GetPreVoteReceived(proposer string) *smvba.PREVOTEMsg {
	msg := w.inst.prevoteReceived[proposer]
	if msg == nil {
		return nil
	}
	return (*smvba.PREVOTEMsg)(msg)
}

func (w *MVBAInstanceWrapper) GetAllPreVoteReceived() []*smvba.PREVOTEMsg {
	msgs := make([]*smvba.PREVOTEMsg, 0, len(w.inst.prevoteReceived))
	for _, msg := range w.inst.prevoteReceived {
		msgs = append(msgs, (*smvba.PREVOTEMsg)(msg))
	}
	return msgs
}

func (w *MVBAInstanceWrapper) GetPreVoteYesCount() int {
	return w.inst.prevoteYesCount
}

func (w *MVBAInstanceWrapper) IncrementPreVoteYesCount() {
	w.inst.prevoteYesCount++
}

func (w *MVBAInstanceWrapper) GetPreVoteNoCount() int {
	return w.inst.prevoteNoCount
}

func (w *MVBAInstanceWrapper) IncrementPreVoteNoCount() {
	w.inst.prevoteNoCount++
}

// Vote operations
func (w *MVBAInstanceWrapper) SetVoteReceived(proposer string, msg *smvba.VOTEMsg) {
	w.inst.voteReceived[proposer] = (*VOTEMsg)(msg)
}

func (w *MVBAInstanceWrapper) GetVoteReceived(proposer string) *smvba.VOTEMsg {
	msg := w.inst.voteReceived[proposer]
	if msg == nil {
		return nil
	}
	return (*smvba.VOTEMsg)(msg)
}

func (w *MVBAInstanceWrapper) GetAllVoteReceived() []*smvba.VOTEMsg {
	msgs := make([]*smvba.VOTEMsg, 0, len(w.inst.voteReceived))
	for _, msg := range w.inst.voteReceived {
		msgs = append(msgs, (*smvba.VOTEMsg)(msg))
	}
	return msgs
}

func (w *MVBAInstanceWrapper) GetVoteYesCount() int {
	return w.inst.voteYesCount
}

func (w *MVBAInstanceWrapper) IncrementVoteYesCount() {
	w.inst.voteYesCount++
}

func (w *MVBAInstanceWrapper) GetVoteNoCount() int {
	return w.inst.voteNoCount
}

func (w *MVBAInstanceWrapper) IncrementVoteNoCount() {
	w.inst.voteNoCount++
}

// Stage2 share operations
func (w *MVBAInstanceWrapper) SetStage2Share(proposer string, share []byte) {
	w.inst.stage2Shares[proposer] = share
}

func (w *MVBAInstanceWrapper) GetAllStage2Shares() map[string][]byte {
	return w.inst.stage2Shares
}

// Halt operations
func (w *MVBAInstanceWrapper) SetHaltReceived(proposer string, msg *smvba.HALTMsg) {
	w.inst.haltReceived[proposer] = (*HALTMsg)(msg)
}

func (w *MVBAInstanceWrapper) GetHaltReceived(proposer string) *smvba.HALTMsg {
	msg := w.inst.haltReceived[proposer]
	if msg == nil {
		return nil
	}
	return (*smvba.HALTMsg)(msg)
}

func (w *MVBAInstanceWrapper) GetHaltReceivedCount() int {
	return len(w.inst.haltReceived)
}

func (w *MVBAInstanceWrapper) GetHalted() bool {
	return w.inst.halted
}

func (w *MVBAInstanceWrapper) SetHalted(halted bool) {
	w.inst.halted = halted
}

func (w *MVBAInstanceWrapper) GetHaltSent() bool {
	return w.inst.haltSent
}

func (w *MVBAInstanceWrapper) SetHaltSent(sent bool) {
	w.inst.haltSent = sent
}

// View state reset
func (w *MVBAInstanceWrapper) ResetViewState() {
	w.inst.pb1ValueReceived = make(map[string]bool)
	w.inst.pb2ValueReceived = make(map[string]*FINISHMsg)
	w.inst.prevoteReceived = make(map[string]*PREVOTEMsg)
	w.inst.prevoteYesCount = 0
	w.inst.prevoteNoCount = 0
	w.inst.voteReceived = make(map[string]*VOTEMsg)
	w.inst.voteYesCount = 0
	w.inst.voteNoCount = 0
	w.inst.stage2Shares = make(map[string][]byte)
	w.inst.haltReceived = make(map[string]*HALTMsg)
	w.inst.haltSent = false
}

// Current view input
func (w *MVBAInstanceWrapper) GetCurrentViewInput() []byte {
	return w.inst.currentViewInput
}

func (w *MVBAInstanceWrapper) SetCurrentViewInput(input []byte) {
	w.inst.currentViewInput = input
}
