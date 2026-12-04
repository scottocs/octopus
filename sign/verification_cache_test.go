package sign

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.dedis.ch/kyber/v3/pairing/bn256"
	"go.dedis.ch/kyber/v3/sign/bls"
)

func TestVerificationCacheConcurrentSuccess(t *testing.T) {
	c := newVerificationCache(2)
	key := verificationKey([]byte("public"), []byte("message"), []byte("signature"))
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	check := func() (bool, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return true, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := c.verify(key, check); !ok || err != nil {
				t.Errorf("verification: %v/%v", ok, err)
			}
		}()
	}
	<-entered
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("duplicate backend verifications: %d", calls.Load())
	}
}

func TestVerificationCacheFailureRetryAndEviction(t *testing.T) {
	c := newVerificationCache(2)
	a, b, d := verificationKey(nil, []byte("a"), nil), verificationKey(nil, []byte("b"), nil), verificationKey(nil, []byte("d"), nil)
	calls := 0
	bad := errors.New("bad proof")
	if ok, err := c.verify(a, func() (bool, error) { calls++; return false, bad }); ok || err != bad {
		t.Fatal("failure accepted")
	}
	good := func() (bool, error) { calls++; return true, nil }
	for _, key := range [][32]byte{a, b, a, d} {
		if ok, err := c.verify(key, good); !ok || err != nil {
			t.Fatal(err)
		}
	}
	if calls != 4 {
		t.Fatalf("failed result cached or valid result missed: %d", calls)
	}
	// A was recently used; B was evicted. Neither changes acceptance semantics.
	_, _ = c.verify(a, good)
	_, _ = c.verify(b, good)
	if calls != 5 || len(c.valid) != 2 {
		t.Fatalf("LRU not bounded/reused: calls=%d size=%d", calls, len(c.valid))
	}
}

func TestVerificationCachePanicDoesNotPoisonRetry(t *testing.T) {
	c := newVerificationCache(2)
	key := [32]byte{1}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("owner panic was swallowed")
			}
		}()
		_, _ = c.verify(key, func() (bool, error) { panic("backend") })
	}()
	if ok, err := c.verify(key, func() (bool, error) { return true, nil }); !ok || err != nil {
		t.Fatal("panic poisoned retry", err)
	}
}

func TestVerificationCacheUnrelatedProofsRemainParallel(t *testing.T) {
	c := newVerificationCache(2)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	ownerDone := make(chan struct{})
	defer func() { close(release); <-ownerDone }()
	go func() {
		defer close(ownerDone)
		_, _ = c.verify([32]byte{1}, func() (bool, error) { close(entered); <-release; return true, nil })
	}()
	<-entered
	go func() { _, _ = c.verify([32]byte{2}, func() (bool, error) { return true, nil }); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("one slow proof blocked another key")
	}
}

func TestVerifyTSCacheBindsKeyMessageAndSignature(t *testing.T) {
	shares, pub := GenTSKeys(3, 4)
	msg := []byte("CBC|node0|12|digest")
	partials := make([][]byte, 3)
	for i := range partials {
		partials[i] = SignTSPartial(shares[i], msg)
	}
	sig := AssembleIntactTSPartial(partials, pub, msg, 3, 4)
	for i := 0; i < 2; i++ {
		if ok, err := VerifyTS(pub, msg, sig); !ok || err != nil {
			t.Fatal(err)
		}
	}
	_, other := GenTSKeys(3, 4)
	if ok, _ := VerifyTS(other, msg, sig); ok {
		t.Fatal("cached proof reused across public keys")
	}
	if ok, _ := VerifyTS(pub, []byte("CBC|node0|13|digest"), sig); ok {
		t.Fatal("cached proof reused across slots/messages")
	}
	bad := bytes.Clone(sig)
	bad[len(bad)-1] ^= 1
	if ok, _ := VerifyTS(pub, msg, bad); ok {
		t.Fatal("cached proof reused for altered signature")
	}
	if verificationKey(nil, []byte("a"), []byte("bc")) == verificationKey(nil, []byte("ab"), []byte("c")) {
		t.Fatal("ambiguous cache key framing")
	}
}

func TestVerifyTSConcurrentRealProof(t *testing.T) {
	shares, pub := GenTSKeys(3, 4)
	msg := []byte("concurrent real threshold proof")
	parts := make([][]byte, 3)
	for i := range parts {
		parts[i] = SignTSPartial(shares[i], msg)
	}
	sig := AssembleIntactTSPartial(parts, pub, msg, 3, 4)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ok, err := VerifyTS(pub, msg, sig); !ok || err != nil {
				t.Errorf("real proof rejected: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
}

func BenchmarkThresholdVerification(b *testing.B) {
	shares, pub := GenTSKeys(3, 4)
	msg := []byte("CBC|benchmark|digest")
	partials := make([][]byte, 3)
	for i := range partials {
		partials[i] = SignTSPartial(shares[i], msg)
	}
	sig := AssembleIntactTSPartial(partials, pub, msg, 3, 4)
	b.Run("raw_pairing", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := bls.Verify(bn256.NewSuite(), pub.Commit(), msg, sig); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("cached_duplicate", func(b *testing.B) {
		if ok, err := VerifyTS(pub, msg, sig); !ok || err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if ok, err := VerifyTS(pub, msg, sig); !ok || err != nil {
				b.Fatal(err)
			}
		}
	})
}
