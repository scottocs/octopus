package dumbong

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/sign"
)

// No listening sockets are needed for this authenticated-boundary integration
// harness. Network/CPU/bandwidth performance must be measured by the Docker runner.
func boundaryConfigs(n, rounds, c int) []*config.Config {
	idx := map[string]int{}
	addr := map[string]string{}
	ports := map[string]int{}
	targets := map[string]uint8{}
	pubs := map[string]ed25519.PublicKey{}
	privs := map[string]ed25519.PrivateKey{}
	for i := 0; i < n; i++ {
		name := fmt.Sprint("node", i)
		idx[name] = i
		addr[name] = "127.0.0.1"
		ports[name] = 24000 + i
		targets[fmt.Sprint("127.0.0.1:", 24000+i)] = uint8(i)
		privs[name], pubs[name] = sign.GenED25519Keys()
	}
	shares, pub := sign.GenTSKeys(n-(n-1)/3, n)
	out := make([]*config.Config, n)
	for i := range out {
		name := fmt.Sprint("node", i)
		out[i] = config.New(name, 4, idx, addr, ports, nil, targets, nil, pubs, privs[name], pub, shares[i], 5, i >= n-c, 2, rounds, true, 64)
		out[i].FaultyNumber = c
		for j := n - c; j < n; j++ {
			out[i].FaultyNodes = append(out[i].FaultyNodes, j)
		}
	}
	return out
}
func TestTockOwlNGFiniteDelivery(t *testing.T) {
	for _, protocol := range []string{"tockowl", "dumbong"} {
		for _, tc := range []struct{ n, c int }{{4, 0}, {4, 1}, {8, 0}, {8, 2}, {12, 3}, {16, 5}} {
			t.Run(fmt.Sprintf("%s-n%d-c%d", protocol, tc.n, tc.c), func(t *testing.T) {
				const rounds = 2
				configs := boundaryConfigs(tc.n, rounds, tc.c)
				active := tc.n - tc.c
				type packet struct {
					to      int
					tag     uint8
					message any
				}
				wire := make(chan packet, 65536)
				stop := make(chan struct{})
				nodes := make([]*Node, active)
				defer close(stop)
				for i := range nodes {
					configs[i].Protocol = protocol
					n := NewNode(configs[i])
					nodes[i] = n
					defer n.Stop()
					n.safety.send = func(to string, tag uint8, msg any) {
						target := int(n.ClusterIndex[to])
						if target >= active {
							return
						}
						v := reflect.ValueOf(msg)
						if v.Kind() == reflect.Pointer {
							v = v.Elem()
						}
						cloned := reflect.New(v.Type())
						b, err := json.Marshal(v.Interface())
						if err != nil {
							panic(err)
						}
						if err = json.Unmarshal(b, cloned.Interface()); err != nil {
							panic(err)
						}
						select {
						case wire <- packet{target, tag, cloned.Elem().Interface()}:
						case <-stop:
						}
					}
				}
				for _, n := range nodes {
					go n.BroadcastProcess()
					go n.AgreementProcess()
					go n.safety.recoveryLoop()
					go n.safety.deliveryLoop()
				}
				deadline := time.After(60 * time.Second)
				packets := 0
				for {
					all := true
					for _, n := range nodes {
						if n.Stats().CommittedBlockCount() != active*rounds {
							all = false
						}
						select {
						case <-n.CompletionBarrier():
						default:
							all = false
						}
					}
					if all {
						break
					}
					select {
					case <-deadline:
						counts := []int{}
						for _, n := range nodes {
							counts = append(counts, n.Stats().CommittedBlockCount())
						}
						t.Fatalf("delivery timed out: packets=%d counts=%v", packets, counts)
					case p := <-wire:
						n := nodes[p.to]
						packets++
						switch m := p.message.(type) {
						case TockOwlMsg:
							n.enqueueTockOwl(m)
						case MeasurementDoneMsg:
							n.handleMeasurementDone(m)
						case BroadcastProposalMsg:
							n.handleBroadcastProposal(&m)
						case BroadcastVoteMsg:
							n.handleBroadcastVote(&m)
						case PullRequestMsg:
							n.handlePullRequest(&m)
						case PullResponseMsg:
							n.handlePullResponse(&m)
						case pb.VALMsg:
							if p.tag == SMVBA_PB1_VALTag {
								n.HandleSMVBAPB1Val(&m)
							} else {
								n.HandleSMVBAPB2Val(&m)
							}
						case pb.ECHOMsg:
							if p.tag == SMVBA_PB1_ECHOTag {
								n.HandleSMVBAPB1Echo(&m)
							} else {
								n.HandleSMVBAPB2Echo(&m)
							}
						case le.SHAREMsg:
							n.HandleLEShareMsg(&m)
						case FINISHMsg:
							n.handleFinishMsg(&m)
						case DONEMsg:
							n.handleDoneMsg(&m)
						case PREVOTEMsg:
							n.handlePreVoteMsg(&m)
						case VOTEMsg:
							n.handleVoteMsg(&m)
						case HALTMsg:
							n.handleHaltMsg(&m)
						default:
							t.Fatalf("unhandled %T", p.message)
						}
					}
				}
				var first []byte
				for _, n := range nodes {
					n.broadcastLock.RLock()
					log, _ := json.Marshal(n.safety.order)
					n.broadcastLock.RUnlock()
					if first == nil {
						first = log
					} else if !bytes.Equal(log, first) {
						t.Fatal("replicas disagree on ordered payloads")
					}
					m := n.Stats().CalculateMetrics(n.BatchSize)
					if m.ValidBlockNum != active*rounds || m.Latency <= 0 {
						t.Fatalf("incorrect actual payload statistics: %+v", m)
					}
					if protocol == "tockowl" {
						counts := n.tockowlCounters()
						if counts["decisions"] == 0 || counts["qc3"] == 0 || counts["conflicting_decisions"] != 0 {
							t.Fatal(counts)
						}
					}
				}
				t.Logf("correctness only: %d replicas delivered %d real payload batches each; %d message events", active, active*rounds, packets)
			})
		}
	}
}
