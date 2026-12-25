package octopus

import (
	"testing"
	"testing/synctest"
	"time"

	"octopus/broadcast_primitive/aba"
	"octopus/broadcast_primitive/cbc"
	"octopus/config"
)

type observedABAInput struct {
	aba.INITMsg
	at time.Time
}

func observeABAInputs(n *Node, keys ...uint64) <-chan observedABAInput {
	inputs := make(chan observedABAInput, 16)
	n.abaInstances = make(map[uint64]*aba.AsynchronousBinaryAgreement)
	for _, key := range keys {
		inst := aba.NewABA("node0", "input-test", "", nil, nil, nil,
			abaMsgType, 1, 4, 3, 5, nil, nil, nil, false)
		inst.SetBroadcaster(func(_ uint8, message interface{}) error {
			if input, ok := message.(aba.INITMsg); ok {
				inputs <- observedABAInput{input, time.Now()}
			}
			return nil
		})
		n.abaInstances[key] = inst
	}
	return inputs
}

func awaitABAInput(t *testing.T, inputs <-chan observedABAInput) observedABAInput {
	t.Helper()
	select {
	case input := <-inputs:
		return input
	case <-time.After(2 * time.Second):
		t.Fatal("local ABA input was never submitted")
		return observedABAInput{}
	}
}

func TestRootInputWakesOnLastCertificate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRowConsensusTestNode(4, 2)
		n.abaInputZeroDelay = 20 * time.Millisecond
		inputs := observeABAInputs(n, 0)
		cert := func(sn uint64) {
			n.onCBCCertified(cbc.Certificate{
				DataSN: sn, Proposer: n.ClusterName[sn%4],
				DataHash: []byte{byte(sn + 1)}, FinalSig: []byte{1},
			})
		}
		// The third certificate in the look-ahead column starts the timer.
		for _, sn := range []uint64{0, 1, 2, 3, 4, 5, 8, 9, 10} {
			cert(sn)
		}
		if len(n.abaReady) != 1 {
			t.Fatal("missing pending root after look-ahead")
		}
		time.Sleep(3 * time.Millisecond)
		cert(6)
		cert(6)
		synctest.Wait()
		if len(inputs) != 0 {
			t.Fatal("incomplete root submitted before deadline")
		}
		now := time.Now()
		cert(7)
		got := awaitABAInput(t, inputs)
		if !got.Value || got.Start != 0 || got.End != 7 || !got.at.Equal(now) {
			t.Fatalf("last certificate did not immediately wake root: %+v", got)
		}
		time.Sleep(2 * n.abaInputZeroDelay)
		synctest.Wait()
		if len(n.abaReady) != 0 || len(inputs) != 0 || n.diagnostics.rootInputTrue.Load() != 1 || n.diagnostics.rootInputFalse.Load() != 0 {
			t.Fatal("timer leaked or submitted twice after wake-up")
		}
	})
}

func TestRootCertificateBeforeWaitRegistration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRowConsensusTestNode(4, 1)
		n.abaInputZeroDelay = 20 * time.Millisecond
		inputs := observeABAInputs(n, 0)
		for i := uint64(0); i < 3; i++ {
			addTestRQC(n, 0, i)
			addTestRQC(n, 1, i)
		}
		requests := n.collectABATriggerRequestsLocked(1)
		n.onCBCCertified(cbc.Certificate{DataSN: 3, Proposer: "node3", DataHash: []byte{4}, FinalSig: []byte{1}})
		now := time.Now()
		n.startABARequests(requests)
		if got := awaitABAInput(t, inputs); !got.Value || !got.at.Equal(now) || len(n.abaReady) != 0 {
			t.Fatal("missed the certificate arriving before timer registration")
		}
	})
}

func TestRootInputDeadlineRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRowConsensusTestNode(4, 1)
		n.abaInputZeroDelay = 20 * time.Millisecond
		inputs := observeABAInputs(n, 0)
		for i := uint64(0); i < 3; i++ {
			addTestRQC(n, 0, i)
			addTestRQC(n, 1, i)
		}
		n.startABARequests(n.collectABATriggerRequestsLocked(1))
		time.AfterFunc(n.abaInputZeroDelay, func() {
			n.onCBCCertified(cbc.Certificate{DataSN: 3, Proposer: "node3", DataHash: []byte{4}, FinalSig: []byte{1}})
		})
		time.Sleep(2 * n.abaInputZeroDelay)
		synctest.Wait()
		// Either input is possible at the deadline, but only one may be submitted.
		if len(inputs) != 1 || len(n.abaReady) != 0 || n.diagnostics.rootInputTrue.Load()+n.diagnostics.rootInputFalse.Load() != 1 {
			t.Fatal("concurrent timeout and last certificate did not produce exactly one input")
		}
	})
}

func TestNodePreservesExplicitDelays(t *testing.T) {
	rowMS, rootMS := 30, 40
	n := NewNode(&config.Config{
		Name:                   "node0",
		ClusterIndex:           map[string]int{"node0": 0},
		ClusterAddr:            map[string]string{"node0": "127.0.0.1"},
		ClusterPort:            map[string]int{"node0": 9000},
		ClusterAddrWithPorts:   map[string]uint8{"127.0.0.1:9000": 0},
		OctopusZeroDelayMS:     &rowMS,
		OctopusRootZeroDelayMS: &rootMS,
	}, 5)
	if n.abaInputZeroDelay != 30*time.Millisecond || n.abaRootZeroDelay == nil || *n.abaRootZeroDelay != 40*time.Millisecond {
		t.Fatal("node did not preserve explicit row and root delays above the default")
	}
}

func TestRootZeroDelayOverride(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRowConsensusTestNode(4, 2)
		n.abaInputZeroDelay = 15 * time.Millisecond
		rootDelay := 25 * time.Millisecond
		n.abaRootZeroDelay = &rootDelay
		inputs := observeABAInputs(n, 0, 8, 17)
		addTestRQC(n, 4, 1) // partial row [17, 21] uses the row timeout
		for sn := uint64(0); sn < 7; sn++ {
			addTestRQC(n, sn/4, sn%4)
		}
		start := time.Now()
		n.startABARequests([]abaStartRequest{
			{start: 0, end: 7, root: true},
			{instanceHeight: 8, start: 8, end: 15, root: true},
			{instanceHeight: 17, start: 17, end: 21},
		})
		if got := awaitABAInput(t, inputs); got.Start != 17 || got.Value || got.at.Sub(start) != n.abaInputZeroDelay {
			t.Fatalf("unexpected row input: %+v", got)
		}
		time.Sleep(5 * time.Millisecond)
		n.onCBCCertified(cbc.Certificate{DataSN: 7, Proposer: "node3", DataHash: []byte{8}, FinalSig: []byte{1}})
		if got := awaitABAInput(t, inputs); got.Start != 0 || !got.Value || got.at.Sub(start) != 20*time.Millisecond {
			t.Fatalf("expected root to wake at 20 ms: %+v", got)
		}
		if got := awaitABAInput(t, inputs); got.Start != 8 || got.Value || got.at.Sub(start) != rootDelay {
			t.Fatalf("unexpected root timeout: %+v", got)
		}
	})
}

func TestABAInputZeroDelayRechecksRootCertificateWithoutPayload(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	n.abaInputZeroDelay = 80 * time.Millisecond
	inputs := observeABAInputs(n, 0)
	request := abaStartRequest{start: 0, end: 3, root: true}
	triggered := time.Now()
	n.startABARequests([]abaStartRequest{request, request})

	// Bypass the wake-up notification to exercise the timer's final recheck.
	n.Lock.Lock()
	for pid := uint64(0); pid < 4; pid++ {
		addTestRQC(n, 0, pid)
		n.pendingBlocks[0][pid].Transactions = nil
	}
	n.Lock.Unlock()
	input := awaitABAInput(t, inputs)
	if !input.Value || input.at.Sub(triggered) < n.abaInputZeroDelay {
		t.Fatalf("got input=%v after %s, want 1 after at least %s", input.Value, input.at.Sub(triggered), n.abaInputZeroDelay)
	}
	if n.diagnostics.rootInputTrue.Load() != 1 || n.diagnostics.rootInputFalse.Load() != 0 {
		t.Fatal("root diagnostics recorded the tentative bit instead of submitted 1")
	}
	if start := n.stats.AgreementStartTimes[0]; start < triggered.Add(n.abaInputZeroDelay).UnixNano() {
		t.Fatal("agreement timing started before local participation")
	}
	n.startABARequests([]abaStartRequest{request})
	select {
	case extra := <-inputs:
		t.Fatalf("duplicate local input: %+v", extra)
	default:
	}
}

func TestABAInputZeroDelayStillMissingSubmitsZero(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	n.abaInputZeroDelay = 25 * time.Millisecond
	inputs := observeABAInputs(n, 0)
	for pid := uint64(0); pid < 3; pid++ {
		addTestRQC(n, 0, pid)
	}
	triggered := time.Now()
	n.startABARequests([]abaStartRequest{{start: 0, end: 3, root: true}})
	input := awaitABAInput(t, inputs)
	if input.Value || input.at.Sub(triggered) < n.abaInputZeroDelay || n.diagnostics.rootInputFalse.Load() != 1 {
		t.Fatalf("got input=%v after %s, want delayed 0", input.Value, input.at.Sub(triggered))
	}
	if len(n.abaReady) != 0 {
		t.Fatal("root waiter retained after timeout")
	}
}

func TestRowInputWaitsOnlyForPartialCoverage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRowConsensusTestNode(4, 2)
		n.abaInputZeroDelay = ABAInputZeroDelay
		n.consumerView = 8 // The preceding batch has already been delivered.
		inputs := observeABAInputs(n, 8, 9, 10, 11)
		// Row 0 is complete. Row 1 has only its second certificate, row 2
		// has only its first, and row 3 has none in this batch.
		addTestRQC(n, 2, 0)
		addTestRQC(n, 3, 0)
		addTestRQC(n, 3, 1)
		addTestRQC(n, 2, 2)
		addTestRQC(n, 1, 3)
		addTestRQC(n, 4, 3)
		n.pendingBlocks[3][1].Transactions = nil
		start := time.Now()
		n.startABARequests(n.rowRequestsForRootBatch(8, 15))
		check := func(sn uint64, bit bool, ms int) {
			t.Helper()
			got := awaitABAInput(t, inputs)
			if got.Start != sn || got.Value != bit || got.at.Sub(start) != time.Duration(ms)*time.Millisecond {
				t.Fatalf("got input [%d,%d]=%v after %v, want start %d value %v after %d ms", got.Start, got.End, got.Value, got.at.Sub(start), sn, bit, ms)
			}
		}
		check(8, true, 0)
		check(11, false, 0)
		time.Sleep(7 * time.Millisecond)
		n.onCBCCertified(cbc.Certificate{DataSN: 9, Proposer: "node1", DataHash: []byte{9}, FinalSig: []byte{1}})
		check(9, true, 7)
		check(10, false, 200)
		n.onCBCCertified(cbc.Certificate{DataSN: 14, Proposer: "node2", DataHash: []byte{14}, FinalSig: []byte{1}})
		synctest.Wait()
		if len(n.abaReady) != 0 || len(inputs) != 0 {
			t.Fatal("late certificate reopened a row or leaked a waiter")
		}
	})
}

func TestSingletonInputDoesNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRowConsensusTestNode(4, 2)
		n.abaInputZeroDelay = ABAInputZeroDelay
		inputs := observeABAInputs(n, 1, 5)
		addTestRQC(n, 1, 1)
		start := time.Now()
		n.startABARequests(n.refineRowSegmentRequests(1, 5))
		for _, sn := range []uint64{1, 5} {
			got := awaitABAInput(t, inputs)
			if got.Start != sn || got.End != sn || got.Value != (sn == 5) || !got.at.Equal(start) {
				t.Fatalf("unexpected singleton input: %+v", got)
			}
		}
	})
}

func TestABAInputZeroDelayDoesNotBlockReadyOne(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	n.abaInputZeroDelay = 100 * time.Millisecond
	inputs := observeABAInputs(n, 0, 4)
	n.startABARequests([]abaStartRequest{
		{instanceHeight: 4, start: 4, end: 7, root: true},
		{instanceHeight: 0, start: 0, end: 3, value: true, root: true},
	})
	first := awaitABAInput(t, inputs)
	second := awaitABAInput(t, inputs)
	if first.Start != 0 || !first.Value || second.Start != 4 || second.Value {
		t.Fatalf("ready input was blocked by pending 0: first=%+v second=%+v", first, second)
	}
}

func TestABAInputZeroDelayNonpositiveRechecksImmediately(t *testing.T) {
	for _, delay := range []time.Duration{0, -time.Millisecond} {
		n := newRowConsensusTestNode(4, 1)
		n.abaInputZeroDelay = delay
		inputs := observeABAInputs(n, 1)
		addTestRQC(n, 0, 1)
		n.startABARequests([]abaStartRequest{{instanceHeight: 1, start: 1, end: 1}})
		select {
		case input := <-inputs:
			if !input.Value {
				t.Fatal("zero-delay path failed to recheck the certificate")
			}
		default:
			t.Fatal("nonpositive delay did not submit synchronously")
		}
	}
}

func TestABAInputZeroDelaySkipsReleasedRange(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	n.abaInputZeroDelay = 15 * time.Millisecond
	inputs := observeABAInputs(n, 0)
	n.abaInstances[0].ReleaseInstance(0, 3)
	n.startABARequests([]abaStartRequest{{start: 0, end: 3, root: true}})
	select {
	case input := <-inputs:
		t.Fatalf("submitted input for a released range: %+v", input)
	case <-time.After(3 * n.abaInputZeroDelay):
	}
	if n.diagnostics.rootInputFalse.Load() != 0 {
		t.Fatal("released range counted as a local input")
	}
}
