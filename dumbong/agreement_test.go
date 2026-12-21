package dumbong

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"octopus/broadcast_primitive/le"
	"octopus/broadcast_primitive/pb"
	"octopus/common/testutil"
	"octopus/common/utils"
)

// Authenticated message-boundary scheduling with a silent elected proposer and
// active malformed messages from its own identity. The TCP/authentication layer
// is tested independently by TestSafetyClusterOrderedLogs.
func TestSafetyMVBAReorderingAndByzantineMessages(t *testing.T) {
	for _, count := range []int{4, 8, 12, 16} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			f := (count - 1) / 3
			active := count - f
			cs := testutil.ReplicaConfigs(t, count, 2, 2, nil)
			nodes := []*Node{}
			for i := 0; i < active; i++ {
				n := NewNode(cs[i])
				nodes = append(nodes, n)
				t.Cleanup(n.Stop)
			}
			first := nodes[0]
			v0 := make([]*CertEntry, count)
			v1 := make([]*CertEntry, count)
			for pid := 0; pid < count; pid++ {
				v0[pid] = &CertEntry{}
				v1[pid] = &CertEntry{}
				if pid >= active {
					continue
				}
				_, c := certifiedChain(t, first, cs, uint64(pid), 2)
				v0[pid] = c[0]
				v1[pid] = c[0]
				if pid == 0 {
					v1[pid] = c[1]
				}
			}
			data0, _ := utils.Encode(v0)
			data1, _ := utils.Encode(v1)
			// Find an epoch whose first election selects a silent producer. Epochs are
			// domain-separated; changing the fixture epoch does not change the scheduler.
			epoch := uint64(0)
			for ; epoch < 100; epoch++ {
				coin := testThreshold(t, first, cs, first.agreementStatement(epoch, 0, 0, "election", nil))
				leader, _ := first.elected(epoch, 0, coin)
				if leader >= uint64(active) {
					break
				}
			}
			if epoch == 100 {
				t.Fatal("could not find silent first leader")
			}
			type packet struct {
				to  int
				tag uint8
				msg interface{}
			}
			queue := []packet{}
			dropped := false
			for _, n := range nodes {
				n.currentMVBAEpoch = epoch
				n.safety.send = func(to string, tag uint8, m interface{}) {
					if tag == SMVBA_PB1_ECHOTag && !dropped {
						dropped = true
						return
					}
					idx := int(first.ClusterIndex[to])
					if idx >= active {
						return
					}
					v := reflect.ValueOf(m)
					if v.Kind() == reflect.Pointer {
						m = v.Elem().Interface()
					}
					queue = append(queue, packet{idx, tag, m})
				}
			}
			firstProposal := make(map[*Node]time.Time)
			for i, n := range nodes {
				value := data0
				if i%2 != 0 {
					value = data1
				}
				n.proposeAgreement(n.ensureAgreement(), 0, value, nil)
				firstProposal[n] = n.safety.agreement.proposed
			}
			// A Byzantine identity can authenticate its own DONE and invalid proof
			// messages, but cannot forge any correct replica's threshold share.
			for to := 0; to < active; to++ {
				queue = append(queue, packet{to, SMVBA_DONETag, DONEMsg{Proposer: cs[count-1].Name, ID: epoch}}, packet{to, SMVBA_FINISHTag, FINISHMsg{Proposer: cs[count-1].Name, ID: epoch, V: data0, Sigma: []byte("forged")}}, packet{to, SMVBA_VOTETag, VOTEMsg{Proposer: cs[count-1].Name, ID: epoch, Yes: true, V: data1, Sigma1: []byte("forged")}})
			}
			rng := rand.New(rand.NewSource(int64(count)))
			steps := 0
			for ; steps < 100000; steps++ {
				allDecided := true
				for _, node := range nodes {
					if !node.safety.agreement.decided {
						allDecided = false
					}
				}
				if allDecided {
					break
				}
				if len(queue) == 0 {
					for _, node := range nodes {
						node.retransmitAgreement()
					}
					if len(queue) == 0 {
						t.Fatal("stalled with no retransmissions")
					}
				}

				j := rng.Intn(len(queue))
				p := queue[j]
				queue[j] = queue[len(queue)-1]
				queue = queue[:len(queue)-1]
				n := nodes[p.to]
				e := agreementEvent{epoch: epoch, tag: p.tag, message: p.msg}
				switch m := p.msg.(type) {
				case pb.VALMsg:
					stage := 1
					if p.tag == SMVBA_PB2_VALTag {
						stage = 2
					}
					_, e.view, _ = n.parsePB(&m, stage)
				case pb.ECHOMsg:
					stage := 1
					if p.tag == SMVBA_PB2_ECHOTag {
						stage = 2
					}
					x := pb.VALMsg{Pbname: m.Pbname, Proposer: m.Proposer, DataSN: m.DataSN}
					_, e.view, _ = n.parsePB(&x, stage)
				case le.SHAREMsg:
					e.view = m.InstanceID
				case FINISHMsg:
					e.view = m.View
				case DONEMsg:
					e.view = m.View
				case PREVOTEMsg:
					e.view = m.View
				case VOTEMsg:
					e.view = m.View
				case HALTMsg:
					e.view = m.View
				default:
					t.Fatalf("unexpected message %T", m)
				}
				n.applyAgreement(e)
			}
			var decided []byte
			advancedViews := 0
			for _, n := range nodes {
				a := n.safety.agreement
				if a == nil || !a.decided {
					t.Fatalf("%s failed view change/termination after %d steps", n.Name, steps)
				}
				if a.view > 0 {
					advancedViews++
				}
				timing := n.safety.decisions[epoch].Timing
				if timing.Proposed.IsZero() || timing.Proposed != firstProposal[n] ||
					timing.Entered.After(timing.Proposed) || timing.Decided.Before(timing.Proposed) {
					t.Fatalf("lost first MVBA proposal across view changes: %+v", timing)
				}
				result := n.safety.decisions[epoch].Value
				if !bytes.Equal(result, data0) && !bytes.Equal(result, data1) {
					t.Fatal("external validity failed")
				}
				if decided == nil {
					decided = result
				} else if !bytes.Equal(decided, result) {
					t.Fatal("different MVBA decisions")
				}
				if n.currentMVBAEpoch != epoch {
					t.Fatal("agreement skipped ordered delivery")
				}
			}
			if advancedViews == 0 {
				t.Fatal("silent elected leader did not require a proved view change")
			}
		})
	}
}

func TestVerifyBroadcastQCCacheAndReplayRejection(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	_, certs := certifiedChain(t, n, cs, 0, 2)
	c0 := certs[0]
	if !n.verifyBroadcastQC(0, 1, c0.Digest, c0.ThresholdSig) {
		t.Fatal("valid QC rejected")
	}
	if len(n.safety.verifiedQCs) != 1 {
		t.Fatalf("expected 1 cached QC, got %d", len(n.safety.verifiedQCs))
	}
	// Cache hit must succeed, while position/digest/sig tampering must still fail.
	if !n.verifyBroadcastQC(0, 1, c0.Digest, c0.ThresholdSig) {
		t.Fatal("cached QC rejected")
	}
	if n.verifyBroadcastQC(1, 1, c0.Digest, c0.ThresholdSig) || n.verifyBroadcastQC(0, 2, c0.Digest, c0.ThresholdSig) {
		t.Fatal("QC replay across position accepted")
	}
	badDigest := bytes.Clone(c0.Digest)
	badDigest[0] ^= 0xff
	if n.verifyBroadcastQC(0, 1, badDigest, c0.ThresholdSig) {
		t.Fatal("tampered digest accepted")
	}
	badSig := bytes.Clone(c0.ThresholdSig)
	badSig[0] ^= 0xff
	if n.verifyBroadcastQC(0, 1, c0.Digest, badSig) {
		t.Fatal("tampered QC signature accepted")
	}
}

func TestAgreementDedupAndStaleViewHandling(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	data, _ := vectorFixture(t, n, cs)
	echoes := 0
	n.safety.send = func(_ string, tag uint8, _ any) {
		if tag == SMVBA_PB1_ECHOTag {
			echoes++
		}
	}
	val := pb.VALMsg{
		Pbname:   "DumboNG-r0-v0-smvba-pb1-node0",
		Proposer: "node0",
		DataSN:   0,
		Data:     data,
	}
	n.applyAgreement(agreementEvent{0, 0, SMVBA_PB1_VALTag, val})
	n.applyAgreement(agreementEvent{0, 0, SMVBA_PB1_VALTag, val})
	if echoes != 2 {
		t.Fatalf("expected duplicate PB1 VAL to resend cached echo, got %d echoes", echoes)
	}
	// Equivocating second payload for same (view, stage, pid) must not produce an echo.
	equiv := val
	equiv.Data = []byte("conflicting-vector")
	n.applyAgreement(agreementEvent{0, 0, SMVBA_PB1_VALTag, equiv})
	if echoes != 2 {
		t.Fatalf("equivocating PB1 VAL produced an echo: %d", echoes)
	}
	// Stale view non-HALT events must be ignored once agreement advances view.
	a := n.ensureAgreement()
	a.view = 1
	n.applyAgreement(agreementEvent{0, 0, SMVBA_DONETag, DONEMsg{Proposer: "node0", ID: 0, View: 0}})
	if a.at(n, 0).done["node0"] {
		t.Fatal("stale view DONE mutated old view state")
	}

	// Non-canonical trailing bytes on an otherwise valid election proof must be rejected.
	coin := testThreshold(t, n, cs, n.agreementStatement(0, 0, 0, "election", nil))
	if _, ok := n.elected(0, 0, coin); !ok {
		t.Fatal("canonical election proof rejected")
	}
	if _, ok := n.elected(0, 0, append(bytes.Clone(coin), 0x00)); ok {
		t.Fatal("non-canonical election proof with trailing byte accepted")
	}
}
