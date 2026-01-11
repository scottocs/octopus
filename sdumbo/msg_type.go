package sdumbo

import (
	"reflect"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/common/smvba"
)

// sDumbo-specific broadcast message
type FINALMsg struct {
	Proposer string
	ID       uint64
	H_i      []byte
	Sigma_i  []byte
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
	// Broadcast Phase
	PBVALTag uint8 = iota
	PBECHOTag
	FINALTAG

	// MVBA Phase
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

var pbValMsg pb.VALMsg
var pbEchoMsg pb.ECHOMsg
var finalMsg FINALMsg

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
	PBVALTag:  reflect.TypeOf(pbValMsg),
	PBECHOTag: reflect.TypeOf(pbEchoMsg),
	FINALTAG:  reflect.TypeOf(finalMsg),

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

var pbMsgType = map[string]uint8{
	"VAL":  PBVALTag,
	"ECHO": PBECHOTag,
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
