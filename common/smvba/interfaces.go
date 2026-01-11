package smvba

import (
	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
)

// SMVBAProtocol defines the protocol-specific operations that differ between
// Dumbo-NG and sDumbo implementations of SMVBA
type SMVBAProtocol interface {
	// PrepareWiData prepares the Wi (working vector) data for SMVBA input
	// For Dumbo-NG: collects n-f blocks from broadcast process
	// For sDumbo: collects n-f locks from FINAL messages
	PrepareWiData(epoch uint64) ([]byte, error)

	// CommitBlocksFromWi decodes Wi data and commits blocks according to protocol rules
	// For Dumbo-NG: directly commits all blocks in Wi
	// For sDumbo: extracts proposers from lock vector and commits corresponding blocks
	CommitBlocksFromWi(epoch uint64, wiData []byte)

	// HandleSMVBAPB1Val handles SMVBA PB1 VAL messages
	// Different implementations may need different parsing logic
	HandleSMVBAPB1Val(m *pb.VALMsg)

	// HandleSMVBAPB1Echo handles SMVBA PB1 ECHO messages
	// Different implementations may need different parsing logic
	HandleSMVBAPB1Echo(m *pb.ECHOMsg)

	// HandleSMVBAPB2Val handles SMVBA PB2 VAL messages
	HandleSMVBAPB2Val(m *pb.VALMsg)

	// HandleSMVBAPB2Echo handles SMVBA PB2 ECHO messages
	HandleSMVBAPB2Echo(m *pb.ECHOMsg)

	// HandleLEShareMsg handles leader election SHARE messages
	HandleLEShareMsg(m *le.SHAREMsg)
}
