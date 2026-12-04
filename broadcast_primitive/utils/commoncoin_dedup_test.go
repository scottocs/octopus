package utils

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/scottocs/octopus/sign"
)

func TestCoinConcurrentRecoveryOnce(t *testing.T) {
	shares, pub := sign.GenTSKeys(3, 4)
	msg := ComputeCommonCoinMessage("dedup", 2)
	cc := NewCommonCoinContainer(3, 4, pub, true)
	for i := 0; i < 4; i++ {
		part := sign.SignTSPartial(shares[i], msg)
		cc.AddSignature(fmt.Sprint(i), part)
		part[2] ^= 1
	}
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	backend := func(parts [][]byte, msg []byte) ([]byte, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return cc.recoverAndVerify(parts, msg)
	}
	results := make(chan []byte, 32)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sig, err := cc.reconstruct(msg, backend)
			if err != nil {
				t.Error(err)
			}
			results <- sig
		}()
	}
	<-entered
	close(release)
	wg.Wait()
	close(results)
	var first []byte
	for sig := range results {
		if first == nil {
			first = sig
		}
		if !bytes.Equal(sig, first) {
			t.Error("different recovered signatures")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("recovery executed %d times", calls.Load())
	}
	first[0] ^= 1
	sig, err := cc.ReconstructSignatureAndVerify(msg)
	if err != nil || bytes.Equal(first, sig) {
		t.Fatal("caller mutated cached signature", err)
	}
	if ok, err := sign.VerifyTS(pub, msg, sig); !ok || err != nil {
		t.Fatal("cached signature invalid", err)
	}
}

func TestCoinRetriesOnlyNewShareSnapshot(t *testing.T) {
	cc := NewCommonCoinContainer(2, 3, nil, false)
	cc.AddSignature("a", []byte{1})
	cc.AddSignature("b", []byte{2})
	var calls int
	backend := func(parts [][]byte, msg []byte) ([]byte, error) {
		calls++
		if len(parts) < 3 {
			return nil, errors.New("insufficient valid shares")
		}
		return append([]byte(nil), msg...), nil
	}
	for i := 0; i < 3; i++ {
		if _, err := cc.reconstruct([]byte("coin1"), backend); err == nil {
			t.Fatal("bad snapshot accepted")
		}
	}
	if calls != 1 {
		t.Fatal("same failed snapshot repeatedly reconstructed", calls)
	}
	cc.AddSignature("c", []byte{3})
	if sig, err := cc.reconstruct([]byte("coin1"), backend); err != nil || string(sig) != "coin1" {
		t.Fatal("new shares did not permit retry", err)
	}
	if sig, err := cc.reconstruct([]byte("coin2"), backend); err != nil || string(sig) != "coin2" {
		t.Fatal("cache not bound to message", err)
	}
	if calls != 3 {
		t.Fatal("wrong recovery count", calls)
	}
}

func TestCoinSharesArrivingDuringFailedRecoveryAreNotLost(t *testing.T) {
	cc := NewCommonCoinContainer(2, 3, nil, false)
	cc.AddSignature("a", []byte{1})
	cc.AddSignature("b", []byte{2})
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := cc.reconstruct([]byte("coin"), func(parts [][]byte, _ []byte) ([]byte, error) {
			close(entered)
			<-release
			return nil, errors.New("bad snapshot")
		})
		done <- err
	}()
	<-entered
	cc.AddSignature("c", []byte{3})
	close(release)
	if <-done == nil {
		t.Fatal("expected initial failure")
	}
	_, err := cc.reconstruct([]byte("coin"), func(parts [][]byte, _ []byte) ([]byte, error) {
		if len(parts) != 3 {
			t.Error("lost concurrent share")
		}
		return []byte("ok"), nil
	})
	if err != nil {
		t.Fatal("new snapshot suppressed", err)
	}
}

func TestCoinRecoversAfterInvalidShareWithRealCrypto(t *testing.T) {
	shares, pub := sign.GenTSKeys(3, 4)
	msg := ComputeCommonCoinMessage("retry", 1)
	cc := NewCommonCoinContainer(3, 4, pub, true)
	cc.AddSignature("node3", sign.SignTSPartial(shares[3], []byte("wrong message")))
	for i := 0; i < 2; i++ {
		cc.AddSignature(fmt.Sprint(i), sign.SignTSPartial(shares[i], msg))
	}
	if _, err := cc.ReconstructSignatureAndVerify(msg); err == nil {
		t.Fatal("invalid quorum accepted")
	}
	cc.AddSignature("2", sign.SignTSPartial(shares[2], msg))
	sig, err := cc.ReconstructSignatureAndVerify(msg)
	if err != nil {
		t.Fatal("failed to recover after valid share arrived", err)
	}
	if ok, err := sign.VerifyTS(pub, msg, sig); !ok || err != nil {
		t.Fatal(err)
	}
}

func TestCoinRequiresDistinctShareIndices(t *testing.T) {
	shares, pub := sign.GenTSKeys(3, 4)
	msg := ComputeCommonCoinMessage("indices", 1)
	cc := NewCommonCoinContainer(3, 4, pub, true)
	part := sign.SignTSPartial(shares[0], msg)
	cc.AddSignature("a", part)
	cc.AddSignature("b", part)
	cc.AddSignature("c", sign.SignTSPartial(shares[1], msg))
	if _, err := cc.ReconstructSignatureAndVerify(msg); err == nil {
		t.Fatal("duplicate indices satisfied threshold")
	}
	cc.AddSignature("d", sign.SignTSPartial(shares[2], msg))
	sig, err := cc.ReconstructSignatureAndVerify(msg)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := sign.VerifyTS(pub, msg, sig); !ok || err != nil {
		t.Fatal(err)
	}
}
