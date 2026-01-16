package utils

import (
	"fmt"
	"testing"

	"github.com/scottocs/octopus/sign"
)

// Test the common coin with n=4, f=1 (t=n-f=3) where one node is crashed.
func TestCommonCoin4Nodes(t *testing.T) {
	n, f := 4, 1
	tParam := n - f // threshold

	// Generate TBLS shares and public polynomial
	shares, pub := sign.GenTSKeys(tParam, n)

	// Build the shared coin message
	msg := ComputeCommonCoinMessage("inst-1", 1)

	// Simulate node3 as crashed (no share)
	crashed := 3

	// Collect partial signatures from 3 honest nodes
	cont := NewCommonCoinContainer(tParam, n, pub, true)
	for i := 0; i < n; i++ {
		if i == crashed {
			continue
		}
		part, err := SignCommonCoinShare(shares[i], msg, true)
		if err != nil {
			t.Fatalf("sign share failed for node %d: %v", i, err)
		}
		cont.AddSignature(fmt.Sprintf("node%d", i), part)
	}

	if !cont.HasQuorum() {
		t.Fatalf("expected quorum with %d partials (t=%d)", n-1, tParam)
	}

	intact, err := cont.ReconstructSignatureAndVerify(msg)
	if err != nil {
		t.Fatalf("reconstruct failed: %v", err)
	}

	seed := DeriveSeedFromSignature(intact)
	if seed == 0 {
		// Rare but possible; still acceptable, but we flag if too trivial
		t.Logf("derived seed is 0; proceeding (deterministic, but low entropy sample)")
	}

	// Two coins seeded identically should generate identical bit streams
	coinA := NewCommonCoin(0)
	coinB := NewCommonCoin(0)
	coinA.SetSeed(seed)
	coinB.SetSeed(seed)
	for idx := 0; idx < 16; idx++ {
		a := coinA.GetCoinAt(idx)
		b := coinB.GetCoinAt(idx)
		if a != b {
			t.Fatalf("coin mismatch at idx=%d: %d != %d", idx, a, b)
		}
	}
}
