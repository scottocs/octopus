package octopus

import (
	"bytes"
	"testing"

	"github.com/scottocs/octopus/common/utils"
)

func TestProposalCodecRoundTripIsDeterministicAndCompact(t *testing.T) {
	tx := bytes.Repeat([]byte{0x5a}, 250)
	transactions := make([][]byte, 800)
	for i := range transactions {
		transactions[i] = tx
	}
	block := &Block{
		Proposer:     "node3",
		Transactions: transactions,
		Timestamp:    1234,
		Epoch:        17,
		ProposerID:   3,
	}

	first, err := encodeProposal(block)
	if err != nil {
		t.Fatalf("encode proposal: %v", err)
	}
	second, err := encodeProposal(block)
	if err != nil {
		t.Fatalf("encode proposal again: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("proposal encoding is not deterministic")
	}

	jsonData, err := utils.Encode(block)
	if err != nil {
		t.Fatalf("encode JSON comparison: %v", err)
	}
	if len(first) >= len(jsonData)*4/5 {
		t.Fatalf("binary proposal is not materially smaller: binary=%d JSON=%d", len(first), len(jsonData))
	}
	t.Logf("proposal bytes: binary=%d JSON=%d reduction=%.1f%%", len(first), len(jsonData),
		100*(1-float64(len(first))/float64(len(jsonData))))

	decoded := &Block{}
	if err := decodeProposal(first, decoded); err != nil {
		t.Fatalf("decode proposal: %v", err)
	}
	if decoded.Proposer != block.Proposer || decoded.Epoch != block.Epoch || decoded.ProposerID != block.ProposerID ||
		decoded.Timestamp != block.Timestamp || len(decoded.Transactions) != len(block.Transactions) ||
		!bytes.Equal(decoded.Transactions[0], tx) {
		t.Fatalf("unexpected decoded proposal: %+v", decoded)
	}
}

func TestProposalCodecRejectsLegacyOrUnknownEncoding(t *testing.T) {
	if err := decodeProposal([]byte(`{"Proposer":"node0"}`), &Block{}); err == nil {
		t.Fatal("accepted an unversioned proposal")
	}
}
