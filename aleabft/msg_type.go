package aleabft

import (
	"github.com/scottocs/octopus/common/control"
	"reflect"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
)

const (
	VCBCValTag uint8 = iota
	VCBCEchoTag
	VCBCFinalTag
	ABA_BVALTag
	ABA_AUXTag
	ABA_CONFTag
	ABA_COINSHARETag
	ABA_DECIDETag
	ABA_INITTag
	ABA_FINISHTag
	FillGapTag
	FillerTag
)

// FillGapMsg requests a missing VCBC-delivered head slot value after ABA decides 1.
type FillGapMsg struct {
	Sender     string
	ProposerID uint64
	Slot       uint64
}

// FillerMsg is the VCBC inform payload: value plus succinct proof material
// that allows a lagging node to recover the slot outcome.
type FillerMsg struct {
	Sender     string
	ProposerID uint64
	Slot       uint64
	Value      []byte
	FinalSig   []byte
}

var cbcValMsg cbc.VALMsg
var cbcEchoMsg cbc.ECHOMsg
var cbcFinalMsg cbc.FINALMsg
var abaBVALMsg aba.BVALMsg
var abaAUXMsg aba.AUXMsg
var abaCONFMsg aba.CONFMsg
var abaCOINSHAREMsg aba.COINSHAREMsg
var abaDECIDEMsg aba.DECIDEMsg
var abaINITMsg aba.INITMsg
var abaFINISHMsg aba.FINISHMsg
var fillGapMsg FillGapMsg
var fillerMsg FillerMsg

var reflectedTypesMap = map[uint8]reflect.Type{
	control.Tag:      reflect.TypeOf(control.Envelope{}),
	VCBCValTag:       reflect.TypeOf(cbcValMsg),
	VCBCEchoTag:      reflect.TypeOf(cbcEchoMsg),
	VCBCFinalTag:     reflect.TypeOf(cbcFinalMsg),
	ABA_BVALTag:      reflect.TypeOf(abaBVALMsg),
	ABA_AUXTag:       reflect.TypeOf(abaAUXMsg),
	ABA_CONFTag:      reflect.TypeOf(abaCONFMsg),
	ABA_COINSHARETag: reflect.TypeOf(abaCOINSHAREMsg),
	ABA_DECIDETag:    reflect.TypeOf(abaDECIDEMsg),
	ABA_INITTag:      reflect.TypeOf(abaINITMsg),
	ABA_FINISHTag:    reflect.TypeOf(abaFINISHMsg),
	FillGapTag:       reflect.TypeOf(fillGapMsg),
	FillerTag:        reflect.TypeOf(fillerMsg),
}

var vcbcMsgType = map[string]uint8{
	"VAL":   VCBCValTag,
	"ECHO":  VCBCEchoTag,
	"FINAL": VCBCFinalTag,
}

var abaMsgType = map[string]uint8{
	"BVAL":      ABA_BVALTag,
	"AUX":       ABA_AUXTag,
	"CONF":      ABA_CONFTag,
	"COINSHARE": ABA_COINSHARETag,
	"DECIDE":    ABA_DECIDETag,
	"INIT":      ABA_INITTag,
	"FINISH":    ABA_FINISHTag,
}
