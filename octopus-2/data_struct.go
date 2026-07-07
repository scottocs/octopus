package octopus

import "github.com/scottocs/octopus/common/base"

// Block is an alias for base.Block for octopus protocol
type Block = base.Block

// Ledger is an alias for base.CommonLedger for octopus protocol
type Ledger = base.CommonLedger

// Statistics is an alias for base.Statistics
type Statistics = base.Statistics

// Block status constants - use the ones from base package
const (
	Unknown       = base.BlockStatusUnknown
	UnresolvedRQC = base.BlockStatusUnresolvedRQC
	ResolvedRQC   = base.BlockStatusResolvedRQC
	ResolvedDQC   = base.BlockStatusResolvedDQC
)
