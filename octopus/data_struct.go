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
	Unresolved  uint8 = iota // unknown status
	ResolvedRQC              // normal block determined with RQC
	ResolvedDQC              // dummy block determined without DQC
	CommitRQC                // block committed with RQC
	CommitDQC                // block committed without DQC
)

type Ledger struct {
	blocks map[uint64]map[uint64]*Block // map from proposer i to block height k to Block
	h      uint64                       // current ledger height
	hList  map[uint64]uint64            // map from proposer i to its ledger height
}
