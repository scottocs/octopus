package octopus

import (
	"testing"

	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
)

// P4 is silent. Column 3 can enable the root for column 2 before column 2
// enables column 1. Drive the callbacks for a verified RQC and a singleton
// decision directly. The two events may occur in either order at a replica.
func TestLookaheadSurvivesDummy(t *testing.T) {
	for _, mode := range []string{"dummy-first", "certificate-first"} {
		t.Run(mode, func(t *testing.T) {
			n := newRowConsensusTestNode(4, 1)
			n.producerSpace, n.producerBroadcastLimit = 4, 4
			inputs := observeABAInputs(n, 0, 4)
			cert := func(col, i uint64) {
				sn := 4*col + i
				n.onCBCCertified(cbc.Certificate{DataSN: sn, Proposer: n.ClusterName[i], DataHash: []byte{byte(sn + 1)}, FinalSig: []byte{1}})
			}
			for i := uint64(0); i < 3; i++ {
				cert(0, i)
			}
			cert(1, 0)
			if mode == "certificate-first" {
				cert(1, 2)
			} else {
				cert(1, 1)
			}
			for i := uint64(0); i < 3; i++ {
				cert(2, i)
			}
			if b := awaitABAInput(t, inputs); b.Start != 4 || b.End != 7 || b.Value {
				t.Fatalf("unexpected second root %+v", b)
			}
			// A local certificate need not prevent the singleton output 0
			// if other correct parties lacked it when they proposed.
			n.onABADecided(aba.Decision{Start: 6, End: 6, Value: false})
			if n.abaStarted[0] {
				t.Fatal("a dummy alone must not count as a certificate")
			}
			if mode == "certificate-first" {
				cert(1, 1)
			} else {
				cert(1, 2)
			}
			if !n.abaStarted[0] {
				t.Fatal("first root still blocked after all three correct certificates")
			}
			if b := awaitABAInput(t, inputs); b.Start != 0 || b.End != 3 || b.Value {
				t.Fatalf("unexpected first root %+v", b)
			}
			if n.resolvedBlocks[6] != ResolvedDQC || n.pendingBlocks[1][2].BlockStatus != ResolvedDQC || n.consumerView != 0 {
				t.Fatal("late RQC changed the decision or delivery order")
			}
		})
	}
}
