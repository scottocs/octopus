package octopus

import (
	"testing"
	"time"

	"octopus/broadcast_primitive/aba"
	"octopus/broadcast_primitive/cbc"
)

func TestAdaptiveZeroDelayEarlyWakeupSubmitsOneBeforeTimer(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	n.abaInputZeroDelay = 200 * time.Millisecond
	inputs := observeABAInputs(n, 0)

	// Install 3 of 4 certificates for column 0 before triggering tentative 0.
	for pid := uint64(0); pid < 3; pid++ {
		n.installCertificate(cbc.Certificate{
			Proposer:         n.ClusterName[pid],
			DataSN:           pid,
			DataHash:         []byte("hash-012345678901234567890123456"),
			FinalSig:         []byte("sig"),
			PayloadAvailable: true,
		}, false)
	}
	triggered := time.Now()
	n.startABARequests([]abaStartRequest{{start: 0, end: 3, root: true}})

	// Install the 4th certificate shortly after: early wakeup must submit 1 immediately,
	// well before the 200ms timer would expire.
	time.Sleep(15 * time.Millisecond)
	n.installCertificate(cbc.Certificate{
		Proposer:         n.ClusterName[3],
		DataSN:           3,
		DataHash:         []byte("hash-012345678901234567890123456"),
		FinalSig:         []byte("sig"),
		PayloadAvailable: true,
	}, false)

	input := awaitABAInput(t, inputs)
	elapsed := input.at.Sub(triggered)
	if !input.Value {
		t.Fatalf("expected early wakeup input=1, got 0 after %s", elapsed)
	}
	if elapsed >= 120*time.Millisecond {
		t.Fatalf("early wakeup took %s, expected well below 200ms timer", elapsed)
	}
	// Ensure timer cancellation prevented any duplicate submission.
	select {
	case extra := <-inputs:
		t.Fatalf("duplicate input submitted after early wakeup: %+v", extra)
	case <-time.After(240 * time.Millisecond):
	}
}

func TestAdaptiveZeroDelayAdaptsUpWhenAllProposersAliveAndDownOnSilentFaults(t *testing.T) {
	z := newAdaptiveZeroDelay()
	cfg := 20 * time.Millisecond
	const (
		nodeNum = 16
		width   = 2
		window  = 5
	)
	t0 := time.Now()

	// 1. All 16 proposers are alive (slow honest peer lags by 1 batch):
	//    root deciding false must bump rootDelay UP, never halve it.
	for pid := uint64(0); pid < nodeNum; pid++ {
		z.observeProposerCert(0, pid)
	}
	z.observeRootDecidedFalse(0, width, nodeNum, window, cfg)
	d1 := z.currentDelay(true, 0, 2, window, width, cfg)
	if d1 <= cfg {
		t.Fatalf("expected rootDelay to bump up when all proposers are alive, got %s <= %s", d1, cfg)
	}
	for pid := uint64(0); pid < nodeNum-1; pid++ {
		z.observeProposerCert(2, pid)
	}
	z.observeRootDecidedFalse(2, width, nodeNum, window, cfg)
	d2 := z.currentDelay(true, 0, 4, window, width, cfg)
	if d2 <= d1 || d2 > maxAdaptiveZeroDelay {
		t.Fatalf("expected continued upward ramp while lagging peer is within liveness gap, got d1=%s d2=%s", d1, d2)
	}

	// Extreme late arrival remains strictly bounded by maxAdaptiveZeroDelay.
	z.registerPending(aba.ABAInstanceID{Start: 64, End: 95}, abaStartRequest{start: 64, end: 95, root: true}, 4, 5, 0, 0, t0, nil)
	z.observeLateRootComplete(4, cfg, t0.Add(2*time.Second))
	if dCap := z.currentDelay(true, 0, 6, window, width, cfg); dCap > maxAdaptiveZeroDelay {
		t.Fatalf("adaptive delay %s exceeded max bound %s", dCap, maxAdaptiveZeroDelay)
	}

	// 2. Genuine silent fault: proposer 15 stops producing certificates while others advance past staleGap.
	for batch := uint64(3); batch < 18; batch++ {
		startCol := batch * width
		for pid := uint64(0); pid < nodeNum-1; pid++ {
			z.observeProposerCert(startCol, pid)
		}
		z.observeRootDecidedFalse(startCol, width, nodeNum, window, cfg)
	}
	if dSilent := z.currentDelay(true, 0, 36, window, width, cfg); dSilent != 0 {
		t.Fatalf("expected silent-fault decay to 0ms, got %s", dSilent)
	}
	// Row/refinement ABA for the silent proposer must immediately get 0ms delay,
	// while an active proposer keeps its row delay.
	if rowSilent := z.currentDelay(false, 15, 36, window, width, cfg); rowSilent != 0 {
		t.Fatalf("expected 0ms row delay for silent proposer 15, got %s", rowSilent)
	}
	if rowAlive := z.currentDelay(false, 0, 36, window, width, cfg); rowAlive == 0 {
		t.Fatalf("expected non-zero row delay for active proposer 0, got 0")
	}

	// 3. Recovery: once proposer 15 resumes and full batches complete, delay adapts back up.
	z.observeProposerCert(36, 15)
	z.registerPending(aba.ABAInstanceID{Start: 36 * nodeNum, End: 38*nodeNum - 1},
		abaStartRequest{start: 36 * nodeNum, end: 38*nodeNum - 1, root: true}, 36, 37, 0, 0, t0, nil)
	z.observeLateRootComplete(36, cfg, t0.Add(60*time.Millisecond))
	if dRec := z.currentDelay(true, 0, 38, window, width, cfg); dRec < 40*time.Millisecond {
		t.Fatalf("expected recovery upward adaptation, got %s", dRec)
	}
}

func TestAdaptiveZeroDelayDisabledWhenConfiguredZero(t *testing.T) {
	z := newAdaptiveZeroDelay()
	t0 := time.Now()
	z.registerPending(aba.ABAInstanceID{Start: 0, End: 31}, abaStartRequest{start: 0, end: 31, root: true}, 0, 1, 0, 0, t0, nil)
	z.observeLateRootComplete(0, 0, t0.Add(80*time.Millisecond))
	if got := z.currentDelay(true, 0, 2, 5, 2, 0); got != 0 {
		t.Fatalf("expected disabled delay=0 when configured=0, got %s", got)
	}
}
