package octopus

import (
	"github.com/scottocs/octopus/common/control"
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
	ABA_INITTag
	ABA_FINISHTag
	PullRequestTag
	PullResponseTag
)

// PullRequestMsg is sent when ABA decides but the block is missing
// Corresponds to Algorithm 2: upon pull(i, k)
type PullRequestMsg struct {
	Sender     string // node sending the pull request
	ProposerID uint64 // proposer index i
	Epoch      uint64 // block height k (epoch)
}

// PullResponseMsg is sent in response to a PullRequestMsg
// Contains either RQC with block data or DQC with empty data
type PullResponseMsg struct {
	Sender       string // node responding to the pull request
	ProposerID   uint64 // proposer index i
	Epoch        uint64 // block height k (epoch)
	ResponseType uint8  // RQC or DQC
	BlockData    []byte // encoded Block (nil if DQC)
	DataHash     []byte // hash of the original CBC proposal payload
	RQC          []byte // RQC signature (if ResponseType is RQC)
}

const (
	PullResponseRQC uint8 = iota // response contains RQC and block data
	PullResponseDQC              // response contains DQC (no block data)
)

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
var pullRequestMsg PullRequestMsg
var pullResponseMsg PullResponseMsg

var reflectedTypesMap = map[uint8]reflect.Type{
	control.Tag: reflect.TypeOf(control.Envelope{}),

	CBCValTag:        reflect.TypeOf(cbcValMsg),
	CBCEchoTag:       reflect.TypeOf(cbcEchoMsg),
	CBCFinalTag:      reflect.TypeOf(cbcFinalMsg),
	ABA_BVALTag:      reflect.TypeOf(abaBVALMsg),
	ABA_AUXTag:       reflect.TypeOf(abaAUXMsg),
	ABA_CONFTag:      reflect.TypeOf(abaCONFMsg),
	ABA_COINSHARETag: reflect.TypeOf(abaCOINSHAREMsg),
	ABA_DECIDETag:    reflect.TypeOf(abaDECIDEMsg),
	ABA_INITTag:      reflect.TypeOf(abaINITMsg),
	ABA_FINISHTag:    reflect.TypeOf(abaFINISHMsg),
	PullRequestTag:   reflect.TypeOf(pullRequestMsg),
	PullResponseTag:  reflect.TypeOf(pullResponseMsg),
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
	"INIT":      ABA_INITTag,
	"FINISH":    ABA_FINISHTag,
}
