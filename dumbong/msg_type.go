package dumbong

import (
	"reflect"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/smvba"
)

// Broadcast process messages
// BroadcastProposalMsg contains a proposed block
type BroadcastProposalMsg struct {
	Proposer         string
	Epoch            uint64 // Epoch index s (equivalent to epoch)
	Block            *Block
	PrevThresholdSig []byte // 鍗盻{s-1}: threshold signature from previous Epoch
}

// BroadcastVoteMsg is sent when a node receives and validates a block
type BroadcastVoteMsg struct {
	Proposer   string // voter
	Epoch      uint64 // Epoch index s (equivalent to epoch)
	ProposerID uint64 // proposer ID of the block being voted on
	SigShare   []byte // 锜絖s: threshold signature share on TX_{proposer,s}
}

// SMVBA message types - use type aliases to avoid redundant definitions
type FINISHMsg = smvba.FINISHMsg
type DONEMsg = smvba.DONEMsg
type PREVOTEMsg = smvba.PREVOTEMsg
type VOTEMsg = smvba.VOTEMsg
type HALTMsg = smvba.HALTMsg

// Recovery messages
type CALLHELPMsg struct {
	Proposer string
	ID       uint64
	HS       []uint64
}

type HELPMsgM struct {
	MT []byte   // merkle tree root
	B  [][]byte // branches
	M  []byte   // share
}

type HELPMsg struct {
	Proposer string
	ID       uint64
	M_i      map[uint64]HELPMsgM
}

const (
	// Broadcast Process
	BroadcastProposalTag uint8 = iota
	BroadcastVoteTag

	// SMVBA Process
	SMVBA_PB1_VALTag
	SMVBA_PB1_ECHOTag
	SMVBA_PB2_VALTag // i.e. PB1_FINAL
	SMVBA_PB2_ECHOTag
	SMVBA_FINISHTag   // i.e. PB2_FINAL
	SMVBA_LE_SHARETag // Leader Election SHARE message
	SMVBA_DONETag     // DONE message (after LE completes)
	SMVBA_PREVOTETag
	SMVBA_VOTETag
	SMVBA_HALTTag

	// Recovery phase
	CALLHELPTag
	HELPTag
)

// broadcast process
var broadcastProposalMsg BroadcastProposalMsg
var broadcastVoteMsg BroadcastVoteMsg

// smvba process
var smvbaPB1ValMsg pb.VALMsg
var smvbaPB1EchoMsg pb.ECHOMsg
var smvbaPB2ValMsg pb.VALMsg
var smvbaPB2EchoMsg pb.ECHOMsg
var smvbaFinishMsg FINISHMsg
var smvbaLeShareMsg le.SHAREMsg
var smvbaDoneMsg DONEMsg
var smvbaPrevoteMsg PREVOTEMsg
var smvbaVoteMsg VOTEMsg
var smvbaHaltMsg HALTMsg

var callHelpMsg CALLHELPMsg
var helpMsg HELPMsg

var reflectedTypesMap = map[uint8]reflect.Type{
	BroadcastProposalTag: reflect.TypeOf(broadcastProposalMsg),
	BroadcastVoteTag:     reflect.TypeOf(broadcastVoteMsg),

	SMVBA_PB1_VALTag:  reflect.TypeOf(smvbaPB1ValMsg),
	SMVBA_PB1_ECHOTag: reflect.TypeOf(smvbaPB1EchoMsg),
	SMVBA_PB2_VALTag:  reflect.TypeOf(smvbaPB2ValMsg),
	SMVBA_PB2_ECHOTag: reflect.TypeOf(smvbaPB2EchoMsg),
	SMVBA_FINISHTag:   reflect.TypeOf(smvbaFinishMsg),
	SMVBA_LE_SHARETag: reflect.TypeOf(smvbaLeShareMsg),
	SMVBA_DONETag:     reflect.TypeOf(smvbaDoneMsg),
	SMVBA_PREVOTETag:  reflect.TypeOf(smvbaPrevoteMsg),
	SMVBA_VOTETag:     reflect.TypeOf(smvbaVoteMsg),
	SMVBA_HALTTag:     reflect.TypeOf(smvbaHaltMsg),

	CALLHELPTag: reflect.TypeOf(callHelpMsg),
	HELPTag:     reflect.TypeOf(helpMsg),
}

var smvbaPb1MsgType = map[string]uint8{
	"VAL":  SMVBA_PB1_VALTag,
	"ECHO": SMVBA_PB1_ECHOTag,
}

var smvbaPb2MsgType = map[string]uint8{
	"VAL":  SMVBA_PB2_VALTag,
	"ECHO": SMVBA_PB2_ECHOTag,
}

var smvbaLeMsgType = map[string]uint8{
	"SHARE": SMVBA_LE_SHARETag,
}
