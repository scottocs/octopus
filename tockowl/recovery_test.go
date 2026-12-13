package tockowl

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"testing"

	"github.com/scottocs/octopus/sign"
)

// This probe starts every engine normally. The scheduler only delays original
// CBC traffic, coin traffic, and the highest-priority owner's last echo phase.
// It constructs no engine states or protocol certificates by hand.
func TestBestExchangeProgressesWithoutQCProposalMetadata(t *testing.T) {
	const n, q = 12, 9
	shares, pub := sign.GenTSKeys(q, n)
	priv := make([]ed25519.PrivateKey, n)
	pubs := make([]ed25519.PublicKey, n)
	for i := range priv {
		priv[i], pubs[i] = sign.GenED25519Keys()
	}
	combine := func(parts map[int][]byte, msg []byte) ([]byte, error) {
		ids := []int{}
		for id := range parts {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		values := [][]byte{}
		for _, id := range ids {
			values = append(values, parts[id])
		}
		return sign.AssembleIntactTSPartialSafe(values, pub, msg, q, n)
	}
	// Derive the actual round-0 ordering to choose a test schedule. This is
	// coverage guidance, not a claim that a real scheduler predicts the coin.
	template := New(n, 3, 0, 19, Host{})
	parts := map[int][]byte{}
	for i := 0; i < q; i++ {
		parts[i] = sign.SignTSPartial(shares[i], template.coinStatement(0))
	}
	sig, err := combine(parts, template.coinStatement(0))
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256(sig)
	order := []int{}
	for i := 0; i < n; i++ {
		order = append(order, i)
	}
	sort.Slice(order, func(i, j int) bool { return higher(order[i], order[j], seed[:]) })
	a, b, c, d, x, y, z, w := order[0], order[1], order[2], order[3], order[4], order[5], order[6], order[7]
	nonB := map[int]bool{d: true, x: true, y: true}
	nonC := map[int]bool{d: true, z: true, w: true}
	type packet struct {
		from, to int
		m        Message
	}
	queue := []packet{}
	engines := make([]*Engine, n)
	outputs := map[int][]byte{}
	for who := 0; who < n; who++ {
		id := who
		h := Host{
			Send: func(to int, m Message) {
				var copy Message
				encoded, _ := json.Marshal(m)
				if err := json.Unmarshal(encoded, &copy); err != nil {
					t.Fatal(err)
				}
				queue = append(queue, packet{id, to, copy})
			},
			Author: func(m []byte) []byte { return sign.SignEd25519(priv[id], m) },
			VerifyAuthor: func(owner int, m, s []byte) bool {
				ok, err := sign.VerifySignEd25519(pubs[owner], m, s)
				return err == nil && ok
			},
			Sign: func(m []byte) []byte { return sign.SignTSPartial(shares[id], m) },
			VerifyPartial: func(owner int, m, s []byte) bool {
				ok, err := sign.VerifyTSPartial(pub, owner, m, s)
				return err == nil && ok
			},
			Combine: combine,
			Verify:  func(m, s []byte) bool { ok, err := sign.VerifyTS(pub, m, s); return err == nil && ok },
			Valid:   func([]byte) bool { return true }, Decide: func(v []byte) { outputs[id] = v },
		}
		engines[id] = New(n, 3, id, 19, h)
	}
	for id, e := range engines {
		e.Start([]byte(fmt.Sprintf("input/%d", id)))
	}
	coins, late := []packet{}, []packet{}
	preseed := 0
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		preseed++
		if preseed > 20000 {
			t.Fatal("pre-coin loop")
		}
		switch {
		case p.m.Kind == "coin":
			coins = append(coins, p)
		case p.m.Kind == "value" && p.m.Owner == b && nonB[p.to]:
			late = append(late, p)
		case p.m.Kind == "value" && p.m.Owner == c && nonC[p.to]:
			late = append(late, p)
		case p.m.Kind == "finish" && p.m.Certificate.Owner == b && !nonB[p.to]:
			late = append(late, p)
		case p.m.Kind == "finish" && p.m.Certificate.Owner == c && !nonC[p.to]:
			late = append(late, p)
		case p.m.Kind == "echo" && p.m.Owner == a && p.m.Phase == 3:
			late = append(late, p)
		default:
			engines[p.to].Receive(p.from, p.m)
		}
	}
	for id, e := range engines {
		s := e.at(0)
		if !s.coinSent || len(s.qc[0]) < q || len(s.qc[1]) < q || len(s.qc[2]) < q {
			t.Fatalf("node%d did not honestly reach coin: %d/%d/%d", id, len(s.qc[0]), len(s.qc[1]), len(s.qc[2]))
		}
	}
	for _, p := range coins {
		engines[p.to].Receive(p.from, p.m)
	}
	for id, e := range engines {
		if len(e.at(0).seed) == 0 || !e.at(0).bestSent {
			t.Fatalf("node%d no coin", id)
		}
	}
	// Keep unrelated QC proposal metadata delayed through Best exchange.
	requests, future := []packet{}, []packet{}
	steps := 0
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		steps++
		if steps > 20000 {
			t.Fatal("exchange loop")
		}
		if p.m.Round > 0 {
			future = append(future, p)
			continue
		}
		if p.from == d && p.m.Kind == "request" {
			requests = append(requests, p)
		}
		engines[p.to].Receive(p.from, p.m)
	}
	// Deliver all generated next-round traffic destined for the stuck replica.
	// Other peers' future rounds are irrelevant to the missing old digests.
	for _, p := range future {
		if p.to == d {
			engines[d].Receive(p.from, p.m)
		}
	}
	for id, e := range engines {
		if e.Round == 0 && len(outputs[id]) == 0 {
			t.Fatalf("node%d waited for unrelated QC metadata: Best=%d pending=%d", id, len(e.at(0).best), len(e.at(0).requests))
		}
	}
	if len(requests) != 0 {
		t.Fatal("Best exchange requested irrelevant QC payloads")
	}
	before := len(queue)
	// Late old-round VAL is retained for recovery but never restarts old voting.
	for _, p := range late {
		engines[p.to].Receive(p.from, p.m)
	}
	for _, p := range queue[before:] {
		if p.m.Kind == "echo" && p.m.Round == 0 {
			t.Fatal("late metadata restarted frozen CBC voting")
		}
	}
	t.Logf("all12 correct replicas progressed with delayed QC metadata; real q9 certificates, all original late packets retained without old-round votes")
}

func TestProposalRecoveryReachesHolderAndRetriesLostResponse(t *testing.T) {
	private, public := sign.GenED25519Keys()
	p := &Proposal{Instance: 7, Owner: 3, Round: 0, Value: []byte("recover-from-holder")}
	p.Auth = sign.SignEd25519(private, []byte(proposalDigest(p)))
	d := proposalDigest(p)
	var e *Engine
	peers := []int{}
	lost := false
	host := Host{
		VerifyAuthor: func(owner int, data, signature []byte) bool {
			ok, err := sign.VerifySignEd25519(public, data, signature)
			return owner == 3 && err == nil && ok
		},
		Valid: func([]byte) bool { return true },
		Send: func(to int, m Message) {
			peers = append(peers, to)
			if to == 3 {
				if !lost {
					lost = true
					return
				}
				e.Receive(3, Message{Kind: "response", Round: 0, Digest: d, Proposal: p})
			}
		},
	}
	e = New(4, 1, 0, 7, host)
	if e.fetch(1, 0, d) {
		t.Fatal("unexpected local metadata")
	}
	for i := 0; i < 8 && e.proposals[d] == nil; i++ {
		e.RetryRequests()
	}
	if e.proposals[d] == nil || !lost {
		t.Fatalf("recovery failed to leave non-holder/retry dropped response: %v", peers)
	}
	if e.Round != 0 || e.decided != "" {
		t.Fatal("data-recovery polling advanced consensus without a quorum")
	}
	before := len(peers)
	e.RetryRequests()
	if len(peers) != before {
		t.Fatal("recovered digest kept generating requests")
	}
}

func TestProposalRecoveryRejectsInvalidMetadataAndKeepsPendingRequest(t *testing.T) {
	private, public := sign.GenED25519Keys()
	p := &Proposal{Instance: 7, Owner: 3, Round: 0, Value: []byte("valid")}
	p.Auth = sign.SignEd25519(private, []byte(proposalDigest(p)))
	d := proposalDigest(p)
	e := New(4, 1, 0, 7, Host{
		VerifyAuthor: func(owner int, data, signature []byte) bool {
			ok, err := sign.VerifySignEd25519(public, data, signature)
			return owner == 3 && err == nil && ok
		},
		Valid: func([]byte) bool { return true }, Send: func(int, Message) {},
	})
	e.fetch(1, 0, d)
	bad := *p
	bad.Auth = []byte("forged")
	for _, msg := range []Message{
		{Kind: "response", Round: 0, Digest: d, Proposal: &bad},
		{Kind: "response", Round: 1, Digest: d, Proposal: p},
		{Kind: "response", Round: 0, Digest: valueHash([]byte("wrong digest")), Proposal: p},
	} {
		e.Receive(1, msg)
		if e.proposals[d] != nil || len(e.at(0).requests) != 1 {
			t.Fatal("invalid response was accepted or cancelled recovery")
		}
	}
	e.Receive(2, Message{Kind: "response", Round: 0, Digest: d, Proposal: p})
	if e.proposals[d] == nil || len(e.at(0).requests) != 0 {
		t.Fatal("valid author-signed response from another holder was rejected")
	}
}

func TestSelectedParentRecoveryUsesAnotherHolder(t *testing.T) {
	const n, q = 4, 3
	shares, pub := sign.GenTSKeys(q, n)
	private := make([]ed25519.PrivateKey, n)
	public := make([]ed25519.PublicKey, n)
	for i := range private {
		private[i], public[i] = sign.GenED25519Keys()
	}
	combine := func(data []byte) []byte {
		parts := [][]byte{}
		for i := 0; i < q; i++ {
			parts = append(parts, sign.SignTSPartial(shares[i], data))
		}
		sig, err := sign.AssembleIntactTSPartialSafe(parts, pub, data, q, n)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	template := New(n, 1, 0, 7, Host{})
	seed := sha256.Sum256(combine(template.coinStatement(0)))
	order := []int{0, 1, 2, 3}
	sort.Slice(order, func(i, j int) bool { return higher(order[i], order[j], seed[:]) })
	a, b, c, d := order[0], order[1], order[2], order[3]
	proposals := map[int]*Proposal{}
	for _, id := range order {
		p := &Proposal{Instance: 7, Owner: id, Round: 0, Value: []byte(fmt.Sprintf("input/%d", id))}
		p.Auth = sign.SignEd25519(private[id], []byte(proposalDigest(p)))
		proposals[id] = p
	}
	cert := func(owner, phase int) *Certificate {
		p := proposals[owner]
		qc := &Certificate{Round: 0, Owner: owner, Phase: phase, Digest: proposalDigest(p), ValueHash: valueHash(p.Value)}
		qc.Signature = combine(template.statement(qc))
		return qc
	}
	q1, q2, q3 := cert(b, 1), cert(b, 2), cert(c, 3)
	type query struct {
		to  int
		msg Message
	}
	queries := []query{}
	e := New(n, 1, d, 7, Host{
		Send:   func(to int, m Message) { queries = append(queries, query{to, m}) },
		Author: func(data []byte) []byte { return sign.SignEd25519(private[d], data) },
		VerifyAuthor: func(id int, data, sig []byte) bool {
			ok, err := sign.VerifySignEd25519(public[id], data, sig)
			return err == nil && ok
		},
		Verify: func(data, sig []byte) bool { ok, err := sign.VerifyTS(pub, data, sig); return err == nil && ok },
		Valid:  func([]byte) bool { return true },
	})
	e.started = true
	s := e.at(0)
	s.seed, s.coinSent, s.bestSent = seed[:], true, true
	e.proposals[proposalDigest(proposals[a])] = proposals[a]
	for _, from := range []int{a, c, d} {
		e.Receive(from, Message{Kind: "best", Round: 0, Best: &Best{
			V: proposalDigest(proposals[a]), Owner: a, Q: [3]*Certificate{q1, q2, q3},
		}})
	}
	if e.Round != 0 || len(queries) != 1 || queries[0].to != b || queries[0].msg.Digest != q1.Digest {
		t.Fatal("only the selected parent should require recovery")
	}
	// Its owner b stays silent; a different correct holder c supplies the
	// author's signed proposal. QC3's unrelated proposal is never needed.
	for i := 0; i < n && e.Round == 0; i++ {
		e.RetryRequests()
		for len(queries) > 0 {
			query := queries[0]
			queries = queries[1:]
			if query.msg.Kind != "request" {
				continue
			}
			if query.msg.Digest != q1.Digest {
				t.Fatal("requested an unrelated QC payload")
			}
			if query.to == c {
				e.Receive(c, Message{Kind: "response", Round: 0, Digest: q1.Digest, Proposal: proposals[b]})
			}
		}
	}
	if e.Round != 1 || e.at(1).own == nil || string(e.at(1).own.Value) != string(proposals[b].Value) || e.at(1).own.Parent.Digest != q1.Digest {
		t.Fatal("selected parent was not recovered/preserved across the round")
	}
}
