package octopus

import (
	"bytes"
	"testing"
	"time"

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

func TestBulkEgressPacerReservesSerializedFanout(t *testing.T) {
	pacer := newBulkEgressPacer(80, 0)
	now := time.Unix(100, 0)
	// 1 MB sent to 10 recipients is 80 Mbit, exactly one second at 80 Mbps.
	if delay := pacer.reserveAt(now, 1_000_000, 10); delay != 0 {
		t.Fatalf("first reservation delay = %v, want 0", delay)
	}
	if delay := pacer.reserveAt(now, 1_000_000, 10); delay != time.Second {
		t.Fatalf("second reservation delay = %v, want 1s", delay)
	}
	if delay := pacer.reserveAt(now.Add(1500*time.Millisecond), 1_000_000, 10); delay != 500*time.Millisecond {
		t.Fatalf("third reservation delay = %v, want 500ms", delay)
	}
}

func TestBulkEgressPacerAppliesInitialPhase(t *testing.T) {
	pacer := newBulkEgressPacer(80, 0.75)
	now := time.Unix(100, 0)
	// The reservation costs one second, so a 0.75 phase starts 750 ms into
	// the shared period and the next reservation begins one full period later.
	if delay := pacer.reserveAt(now, 1_000_000, 10); delay != 750*time.Millisecond {
		t.Fatalf("first phased reservation delay = %v, want 750ms", delay)
	}
	if delay := pacer.reserveAt(now, 1_000_000, 10); delay != 1750*time.Millisecond {
		t.Fatalf("second phased reservation delay = %v, want 1.75s", delay)
	}
}

func TestBulkEgressPacerTargetSpacingMatchesBudget(t *testing.T) {
	pacer := newBulkEgressPacer(80, 0)
	if got, want := pacer.targetSpacing(100_000), 10*time.Millisecond; got != want {
		t.Fatalf("target spacing = %s, want %s", got, want)
	}
}
