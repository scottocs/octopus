package octopus

import "github.com/scottocs/octopus/common/utils"

type Block struct {
	Proposer     string
	Transactions [][]byte
	Timestamp    int64

	ProposerID  uint64 // proposer index (renamed from BlockHeight_i)
	Epoch       uint64 // block height/epoch (renamed from BlockHeight_k)
	BlockStatus uint8
	RQC         []byte
	DQC         []byte
}

// GetHash returns the SHA256 hash of a block
func (b *Block) GetHash() ([]byte, error) {
	encodedBlock, err := utils.Encode(b)
	if err != nil {
		return nil, err
	}
	return utils.GenMsgHashSum(encodedBlock)
}

const (
	Unknown       uint8 = iota // unknown status
	UnresolvedRQC              // normal block determined with RQC
	ResolvedRQC                // a block appended to the ledger with RQC
	ResolvedDQC                // a dummy block generated with DQC
)

type Ledger struct {
	blocks      map[uint64]map[uint64]*Block // map from epoch to proposer ID to block
	blockStatus map[uint64]map[uint64]uint8  // map from epoch to proposer ID to block status
	h           uint64                       // current ledger height
	hList       map[uint64]uint64            // map from proposer ID to its ledger height
}
