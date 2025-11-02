package octopus

import (
	"reflect"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
)

const (
	CBCValTag uint8 = iota
	CBCEchoTag
	CBCFinalTag
	ABA_BVALTag
	ABA_AUXTag
	ABA_CONFTag
	ABA_COINSHARETag
	ABA_DECIDETag
)

var cbcValMsg cbc.VALMsg
var cbcEchoMsg cbc.ECHOMsg
var cbcFinalMsg cbc.FINALMsg
var abaBVALMsg aba.BVALMsg
var abaAUXMsg aba.AUXMsg
var abaCONFMsg aba.CONFMsg
var abaCOINSHAREMsg aba.COINSHAREMsg
var abaDECIDEMsg aba.DECIDEMsg

var reflectedTypesMap = map[uint8]reflect.Type{
	CBCValTag:        reflect.TypeOf(cbcValMsg),
	CBCEchoTag:       reflect.TypeOf(cbcEchoMsg),
	CBCFinalTag:      reflect.TypeOf(cbcFinalMsg),
	ABA_BVALTag:      reflect.TypeOf(abaBVALMsg),
	ABA_AUXTag:       reflect.TypeOf(abaAUXMsg),
	ABA_CONFTag:      reflect.TypeOf(abaCONFMsg),
	ABA_COINSHARETag: reflect.TypeOf(abaCOINSHAREMsg),
	ABA_DECIDETag:    reflect.TypeOf(abaDECIDEMsg),
}

var cbcMsgType = map[string]uint8{
	"VAL":   CBCValTag,
	"ECHO":  CBCEchoTag,
	"FINAL": CBCFinalTag,
}

var abaMsgType = map[string]uint8{
	"BVAL":      ABA_BVALTag,
	"AUX":       ABA_AUXTag,
	"CONF":      ABA_CONFTag,
	"COINSHARE": ABA_COINSHARETag,
	"DECIDE":    ABA_DECIDETag,
}
