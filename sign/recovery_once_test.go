package sign

import (
	"bytes"
	"encoding/binary"
	"go.dedis.ch/kyber/v3/pairing/bn256"
	"go.dedis.ch/kyber/v3/sign/tbls"
	"sync"
	"testing"
)

func TestRecoveryReusesAdmissionVerification(t *testing.T) {
	keys, pub := GenTSKeys(3, 4)
	msg := []byte("admission-and-recovery")
	parts := make([][]byte, 3)
	before := partialPairingChecks.Load()
	for i := range parts {
		parts[i] = SignTSPartial(keys[i], msg)
		if ok, err := VerifyTSPartial(pub, i, msg, parts[i]); err != nil || !ok {
			t.Fatal(err)
		}
	}
	if got := partialPairingChecks.Load() - before; got != 3 {
		t.Fatalf("admission pairings=%d, want 3", got)
	}
	reference, err := tbls.Recover(bn256.NewSuite(), pub, msg, parts, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	// Duplicate shares do not count toward quorum and repeated recovery does not
	// repeat the expensive partial-signature checks.
	duplicated := [][]byte{parts[0], parts[0], parts[1], parts[2]}
	for j := 0; j < 3; j++ {
		sig, err := AssembleIntactTSPartialSafe(duplicated, pub, msg, 3, 4)
		if err != nil || !bytes.Equal(sig, reference) {
			t.Fatalf("recovery differs: %v", err)
		}
	}
	if got := partialPairingChecks.Load() - before; got != 3 {
		t.Fatalf("admission+recovery pairings=%d, want 3", got)
	}
}

func TestConcurrentRecoveryChecksEachPartialOnce(t *testing.T) {
	keys, pub := GenTSKeys(3, 4)
	msg := []byte("concurrent-recovery-once")
	parts := make([][]byte, 3)
	for i := range parts {
		parts[i] = SignTSPartial(keys[i], msg)
	}
	before := partialPairingChecks.Load()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sig, err := AssembleIntactTSPartialSafe(parts, pub, msg, 3, 4)
			if err != nil || len(sig) == 0 {
				t.Errorf("recovery: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := partialPairingChecks.Load() - before; got != 3 {
		t.Fatalf("concurrent pairings=%d, want 3", got)
	}
}

func TestRecoveryRejectsUnverifiedMutatedAndDuplicateShares(t *testing.T) {
	keys, pub := GenTSKeys(3, 4)
	msg := []byte("bound-recovery")
	good := make([][]byte, 3)
	for i := range good {
		good[i] = SignTSPartial(keys[i], msg)
		if ok, err := VerifyTSPartial(pub, i, msg, good[i]); err != nil || !ok {
			t.Fatal(err)
		}
	}
	_, other := GenTSKeys(3, 4)
	altered := bytes.Clone(good[0])
	altered[len(altered)-1] ^= 1
	outOfRange := bytes.Clone(good[0])
	binary.BigEndian.PutUint16(outOfRange[:2], 4)
	cases := []struct {
		name                   string
		parts                  [][]byte
		wrongMessage, wrongKey bool
		t, n                   int
	}{
		{name: "duplicate indices", parts: [][]byte{good[0], good[0], good[1]}, t: 3, n: 4},
		{name: "malformed", parts: [][]byte{{0}, good[1], good[2]}, t: 3, n: 4},
		{name: "out of range", parts: [][]byte{outOfRange, good[1], good[2]}, t: 3, n: 4},
		{name: "mutated after admission", parts: [][]byte{altered, good[1], good[2]}, t: 3, n: 4},
		{name: "wrong message", parts: good, wrongMessage: true, t: 3, n: 4},
		{name: "wrong key", parts: good, wrongKey: true, t: 3, n: 4},
		{name: "wrong threshold", parts: good, t: 2, n: 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := pub
			if tc.wrongKey {
				key = other
			}
			data := msg
			if tc.wrongMessage {
				data = []byte("different")
			}
			if _, err := AssembleIntactTSPartialSafe(tc.parts, key, data, tc.t, tc.n); err == nil {
				t.Fatal("invalid recovery accepted")
			}
		})
	}
	// A failed validation cannot poison a correct retry.
	if _, err := AssembleIntactTSPartialSafe(good, pub, msg, 3, 4); err != nil {
		t.Fatal(err)
	}
}
