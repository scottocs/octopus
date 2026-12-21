package octopus

import (
	"bytes"
	"reflect"
	"testing"

	"octopus/common/utils"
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

func TestProposalViewMatchesOrdinaryCodec(t *testing.T) {
	for _, size := range []int{1, 31, 32, 250, 255, 256, 65535} {
		for _, count := range []int{0, 1, 15, 16, 32} {
			block := Block{Proposer: "node11", Epoch: 256, ProposerID: 11, Timestamp: 1797841200000000000, Transactions: make([][]byte, count)}
			for i := range block.Transactions {
				block.Transactions[i] = bytes.Repeat([]byte{byte(i + 1)}, size)
			}
			raw, err := encodeProposal(&block)
			if err != nil {
				t.Fatal(err)
			}
			view, ok := proposalView(raw)
			if !ok {
				t.Fatalf("expected view size=%d count=%d prefix=%x", size, count, raw[:min(19, len(raw))])
			}
			roundtrip, err := canonicalProposalData(&view)
			if err != nil || !bytes.Equal(roundtrip, raw) || view.Transactions == nil {
				t.Fatal("view changed encoding")
			}
			var decoded Block
			if decodeProposal(raw, &decoded) != nil || !reflect.DeepEqual(decoded, view) {
				t.Fatal("view differs from standard decoder")
			}
			for _, tx := range view.Transactions {
				if cap(tx) != len(tx) {
					t.Fatal("transaction may overwrite adjacent data on append")
				}
			}
		}
	}
}

func TestProposalViewFallback(t *testing.T) {
	b := Block{Proposer: "node0", Transactions: [][]byte{bytes.Repeat([]byte{5}, 250)}}
	raw, _ := encodeProposal(&b)
	for j := range raw {
		if _, ok := proposalView(raw[:j]); ok {
			t.Fatalf("view of truncated proposal at %d", j)
		}
	}
	for _, offset := range []int{0, 4, 5, 11, 12, 13, 14, len(raw) - 1} {
		corrupt := bytes.Clone(raw)
		corrupt[offset] = 0xff
		if _, ok := proposalView(corrupt); ok {
			t.Fatalf("accepted malformed header at %d", offset)
		}
	}
	b.RQC = []byte{1}
	raw, _ = encodeProposal(&b)
	if _, ok := proposalView(raw); ok {
		t.Fatal("unnormalized proof field used directly")
	}
}

func TestProposalViewSharesOnlyCertifiedTransactionBytes(t *testing.T) {
	for _, count := range []int{500, 1000, 2000} {
		b := Block{Proposer: "node11", Epoch: 30, ProposerID: 11, Timestamp: 1797841200000000000, Transactions: make([][]byte, count)}
		for j := range b.Transactions {
			b.Transactions[j] = bytes.Repeat([]byte{byte(j)}, 250)
		}
		wire, err := encodeProposal(&b)
		if err != nil {
			t.Fatal(err)
		}
		view, ok := proposalView(wire)
		if !ok || !reflect.DeepEqual(view, b) {
			t.Fatal("transaction view differs from proposal")
		}
		// Only mutate this private test input to verify the backing storage.
		offset := bytes.Index(wire, b.Transactions[1])
		if offset < 0 {
			t.Fatal("transaction bytes missing")
		}
		if &view.Transactions[1][0] != &wire[offset] {
			t.Fatal("transaction was copied")
		}
	}
}
