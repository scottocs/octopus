package octopus

import (
	"testing"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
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

func TestABAInputZeroDelayRechecksRootCertificateWithoutPayload(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	n.abaInputZeroDelay = 80 * time.Millisecond
	inputs := observeABAInputs(n, 0)
	request := abaStartRequest{start: 0, end: 3, root: true}
	triggered := time.Now()
	n.startABARequests([]abaStartRequest{request, request})

	// The missing certificates arrive during the grace period. Payload recovery
	// remains separate and is not a prerequisite for input 1.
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
}

func TestABAInputZeroDelayRechecksRowsAndSingletons(t *testing.T) {
	for _, end := range []uint64{1, 9} {
		n := newRowConsensusTestNode(4, 3)
		n.abaInputZeroDelay = 20 * time.Millisecond
		inputs := observeABAInputs(n, 1)
		n.startABARequests([]abaStartRequest{{instanceHeight: 1, start: 1, end: end}})
		n.Lock.Lock()
		for sn := uint64(1); sn <= end; sn += 4 {
			addTestRQC(n, sn/4, 1)
		}
		n.Lock.Unlock()
		input := awaitABAInput(t, inputs)
		if !input.Value || input.Start != 1 || input.End != end {
			t.Fatalf("incorrect row/singleton recheck: %+v", input)
		}
	}
}

func TestABAInputZeroDelayDoesNotBlockReadyOne(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	n.abaInputZeroDelay = 100 * time.Millisecond
	inputs := observeABAInputs(n, 0, 4)
	n.startABARequests([]abaStartRequest{
		{instanceHeight: 4, start: 4, end: 7},
		{instanceHeight: 0, start: 0, end: 3, value: true},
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
