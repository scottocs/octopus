package sdumbo

import (
	"reflect"

	"github.com/scottocs/octopus/broadcast_primitive/pb"
)

const (
	// Broadcast Phase
	PBVALTag uint8 = iota
	PBECHOTag
	PBFINALTAG

	// MVBA Phase
	SMVBA_PB1_VALTag
	SMVBA_PB1_ECHOTag
	SMVBA_PB2_VALTag // i.e. PB1_FINAL
	SMVBA_PB2_ECHOTag
	SMVBA_FINTag  // i.e. PB2_FINAL
	SMVBA_DONETag // i.e. LE_SHARE
	SMVBA_PREVOTETag
	SMVBA_VOTETag
	SMVBA_HALTTag

	// Recovery phase
	CALLHELPTag
	HELPTag
)

type FINMsg struct {
}

type DONEMsg struct {
}

type PREVOTEMsg struct {
}

type VOTEMsg struct {
}

type HALTMsg struct {
}

type CALLHELPMsg struct {
}

type HELPMsg struct {
}

var pbValMsg pb.VALMsg
var pbEchoMsg pb.ECHOMsg
var pbFinalMsg pb.VALMsg

var smvbaPB1ValMsg pb.VALMsg
var smvbaPB1EchoMsg pb.ECHOMsg
var smvbaPB2ValMsg pb.VALMsg
var smvbaPB2EchoMsg pb.ECHOMsg
var smvbaFinMsg FINMsg
var smvbaDoneMsg DONEMsg
var smvbaPrevoteMsg PREVOTEMsg
var smvbaVoteMsg VOTEMsg
var smvbaHaltMsg HALTMsg

var callHelpMsg CALLHELPMsg
var helpMsg HELPMsg

var reflectedTypesMap = map[uint8]reflect.Type{
	PBVALTag:   reflect.TypeOf(pbValMsg),
	PBECHOTag:  reflect.TypeOf(pbEchoMsg),
	PBFINALTAG: reflect.TypeOf(pbFinalMsg),

	SMVBA_PB1_VALTag:  reflect.TypeOf(smvbaPB1ValMsg),
	SMVBA_PB1_ECHOTag: reflect.TypeOf(smvbaPB1EchoMsg),
	SMVBA_PB2_VALTag:  reflect.TypeOf(smvbaPB2ValMsg),
	SMVBA_PB2_ECHOTag: reflect.TypeOf(smvbaPB2EchoMsg),
	SMVBA_FINTag:      reflect.TypeOf(smvbaFinMsg),
	SMVBA_DONETag:     reflect.TypeOf(smvbaDoneMsg),
	SMVBA_PREVOTETag:  reflect.TypeOf(smvbaPrevoteMsg),
	SMVBA_VOTETag:     reflect.TypeOf(smvbaVoteMsg),
	SMVBA_HALTTag:     reflect.TypeOf(smvbaHaltMsg),

	CALLHELPTag: reflect.TypeOf(callHelpMsg),
	HELPTag:     reflect.TypeOf(helpMsg),
}

var pbMsgType = map[string]uint8{
	"VAL":   PBVALTag,
	"ECHO":  PBECHOTag,
	"FINAL": PBFINALTAG,
}

var leMsgType = map[string]uint8{
	"SHARE": SMVBA_DONETag,
}
