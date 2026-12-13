package tockowl

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/scottocs/octopus/sign"
	"math/rand"
	"sort"
	"testing"
)

// Real cryptography, authenticated message boundaries, reordered/duplicated
// delivery and silent replicas. This does not measure network performance.
func TestPaperAgreement(t *testing.T) {
	for _, tc := range []struct {
		n, c  int
		retry bool
	}{{4, 0, false}, {4, 1, false}, {8, 0, false}, {8, 2, false}, {12, 3, false}, {16, 5, false}, {4, 0, true}, {8, 0, true}} {
		t.Run(fmt.Sprintf("n%d-c%d-retry%t", tc.n, tc.c, tc.retry), func(t *testing.T) {
			n, f := tc.n, (tc.n-1)/3
			active := n - tc.c
			keys, pub := sign.GenTSKeys(n-f, n)
			sk := make([]ed25519.PrivateKey, n)
			pk := make([]ed25519.PublicKey, n)
			for i := range sk {
				sk[i], pk[i] = sign.GenED25519Keys()
			}
			type delivery struct {
				to, from int
				m        Message
			}
			queue := []delivery{}
			engines := make([]*Engine, active)
			outputs := make([][]byte, active)
			events := map[string]int{}
			blocked := -1
			combine := func(parts map[int][]byte, msg []byte) ([]byte, error) {
				ids := []int{}
				for i := range parts {
					ids = append(ids, i)
				}
				sort.Ints(ids)
				sigs := [][]byte{}
				for _, i := range ids {
					sigs = append(sigs, parts[i])
				}
				return sign.AssembleIntactTSPartialSafe(sigs, pub, msg, n-f, n)
			}
			for i := range engines {
				id := i
				h := Host{
					Send: func(to int, m Message) {
						if to < active {
							if id == blocked && m.Round == 0 && m.Kind == "value" && m.Phase == 2 {
								return
							}
							var copy Message
							b, err := json.Marshal(m)
							if err != nil {
								t.Fatal(err)
							}
							if err = json.Unmarshal(b, &copy); err != nil {
								t.Fatal(err)
							}
							queue = append(queue, delivery{to, id, copy})
						}
					},
					Author: func(b []byte) []byte { return sign.SignEd25519(sk[id], b) },
					VerifyAuthor: func(id int, b, s []byte) bool {
						ok, err := sign.VerifySignEd25519(pk[id], b, s)
						return err == nil && ok
					},
					Sign: func(b []byte) []byte { return sign.SignTSPartial(keys[id], b) },
					VerifyPartial: func(id int, b, s []byte) bool {
						ok, err := sign.VerifyTSPartial(pub, id, b, s)
						return err == nil && ok
					},
					Combine: combine,
					Verify:  func(b, s []byte) bool { ok, err := sign.VerifyTS(pub, b, s); return err == nil && ok },
					Valid:   func(b []byte) bool { return bytes.HasPrefix(b, []byte("input/")) },
					Decide:  func(b []byte) { outputs[id] = b },
					Count:   func(s string) { events[s]++ },
				}
				engines[i] = New(n, f, id, 7, h)
			}
			if tc.retry {
				msg := engines[0].coinStatement(0)
				parts := map[int][]byte{}
				for id := 0; id < n-f; id++ {
					parts[id] = sign.SignTSPartial(keys[id], msg)
				}
				sig, err := combine(parts, msg)
				if err != nil {
					t.Fatal(err)
				}
				seed := sha256.Sum256(sig)
				blocked = 0
				for id := 1; id < n; id++ {
					if higher(id, blocked, seed[:]) {
						blocked = id
					}
				}
			}
			for i, e := range engines {
				e.Start([]byte(fmt.Sprintf("input/%d", i)))
			}
			rng := rand.New(rand.NewSource(int64(n*100 + tc.c)))
			steps := 0
			for ; steps < 100000; steps++ {
				all := true
				for _, v := range outputs {
					all = all && len(v) > 0
				}
				if all {
					break
				}
				if len(queue) == 0 {
					break
				}
				index := rng.Intn(len(queue))
				p := queue[index]
				queue[index] = queue[len(queue)-1]
				queue = queue[:len(queue)-1]
				engines[p.to].Receive(p.from, p.m)
				if steps%43 == 0 {
					engines[p.to].Receive(p.from, p.m)
				}
			}
			if tc.retry && events["round_advanced"] == 0 {
				t.Fatal("did not exercise parent-QC retry")
			}
			for i, v := range outputs {
				if len(v) == 0 {
					e := engines[i]
					s := e.at(e.Round)
					t.Fatalf("node %d stalled: steps=%d round=%d values=%d q1=%d q2=%d q3=%d coins=%d best=%d pending=%d seed=%t events=%v", i, steps, e.Round, len(s.values), len(s.qc[0]), len(s.qc[1]), len(s.qc[2]), len(s.coinShares), len(s.best), len(s.pending), len(s.seed) > 0, events)
				}
				if !bytes.Equal(v, outputs[0]) {
					t.Fatalf("agreement mismatch: %q vs %q", outputs[0], v)
				}
			}
			if events["conflicting_decisions"] != 0 || events["qc_errors"] != 0 || events["coin_errors"] != 0 {
				t.Fatal(events)
			}
			for _, key := range []string{"qc1", "qc2", "qc3", "coin_recovered", "best_sent"} {
				if events[key] == 0 {
					t.Fatalf("missing protocol phase %s", key)
				}
			}
			t.Logf("steps=%d events=%v", steps, events)
		})
	}
}
