package octopus

type Block struct {
	Proposer     string
	Transactions [][]byte
	Timestamp    int64

	BlockHeight_i uint64
	BlockHeight_k uint64
	BlockStatus   uint8
	RQC           []byte
	DQC           []byte
}



const (
	Unknown       uint8 = iota // unknown status
	UnresolvedRQC              // normal block determined with RQC
	ResolvedRQC                // a block appended to the ledger with RQC
	ResolvedDQC                // a dummy block generated with DQC
)

type Ledger struct {
	blocks      map[uint64]map[uint64]*Block // map from block height k to proposer i to block
	blockStatus map[uint64]map[uint64]uint8  // map from block height k to proposer i to block status
	h           uint64                       // current ledger height
	hList       map[uint64]uint64            // map from proposer i to its ledger height
}
