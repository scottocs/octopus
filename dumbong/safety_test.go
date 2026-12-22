package dumbong

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"octopus/broadcast_primitive/pb"
	"octopus/common/testutil"
	"octopus/common/utils"
	"octopus/config"
	"octopus/sign"
)

func safetyTestNode(t *testing.T, n, index, rounds int) (*Node, []*config.Config) {
	t.Helper()
	cs := testutil.ReplicaConfigs(t, n, rounds, 2, nil)
	node := NewNode(cs[index])
	t.Cleanup(node.Stop)
	return node, cs
}
func testThreshold(t *testing.T, n *Node, cs []*config.Config, statement []byte) []byte {
	t.Helper()
	parts := [][]byte{}
	for _, c := range cs[:n.QuorumNum] {
		parts = append(parts, sign.SignTSPartial(c.TsPrivateKey, statement))
	}
	sig, err := sign.AssembleIntactTSPartialSafe(parts, n.TsPublicKey, statement, n.QuorumNum, n.NodeNum)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}
func certifiedChain(t *testing.T, n *Node, cs []*config.Config, pid uint64, count int) ([]signedProposal, []*CertEntry) {
	t.Helper()
	chain := []signedProposal{}
	certs := []*CertEntry{}
	var parent, proof []byte
	for slot := 1; slot <= count; slot++ {
		b := &Block{Proposer: fmt.Sprintf("node%d", pid), ProposerID: pid, Epoch: uint64(slot), Timestamp: time.Now().UnixNano(), PrevDigest: parent, PrevThresholdSig: proof}
		if slot <= n.rounds {
			for j := 0; j < n.BatchSize; j++ {
				b.Transactions = append(b.Transactions, bytes.Repeat([]byte{byte(slot) + byte(pid)}, n.TxSize))
			}
		}
		p := signedProposal{b, sign.SignEd25519(cs[pid].PrivateKey, authorStatement(b))}
		parent = proposalHash(b)
		proof = testThreshold(t, n, cs, broadcastStatement(pid, uint64(slot), parent))
		chain = append(chain, p)
		certs = append(certs, &CertEntry{uint64(slot), parent, proof})
	}
	return chain, certs
}
func vectorFixture(t *testing.T, n *Node, cs []*config.Config) ([]byte, []signedProposal) {
	t.Helper()
	v := []*CertEntry{}
	all := []signedProposal{}
	for pid := 0; pid < n.NodeNum; pid++ {
		p, c := certifiedChain(t, n, cs, uint64(pid), 1)
		all = append(all, p[0])
		v = append(v, c[0])
	}
	data, err := utils.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return data, all
}
func TestSafetyRejectsForgedCertificateIdentityAndGapVotes(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 4)
	chain, _ := certifiedChain(t, n, cs, 0, 4)
	n.acceptProposal(chain[0])
	if n.safety.voted[0] != 1 {
		t.Fatal("did not vote for first block")
	}
	bad := *chain[1].Block
	bad.PrevThresholdSig = []byte("forged")
	forged := signedProposal{&bad, sign.SignEd25519(cs[0].PrivateKey, authorStatement(&bad))}
	n.acceptProposal(forged)
	if n.currentCertVector[0] != nil || n.safety.voted[0] != 1 {
		t.Fatal("forged predecessor accepted")
	}
	n.acceptProposal(chain[3])
	if n.safety.voted[0] != 1 {
		t.Fatal("voted across missing prefix")
	}
	if len(n.safety.requests) == 0 {
		t.Fatal("missing predecessor not requested")
	}
	n.acceptProposal(chain[2])
	if n.safety.voted[0] != 1 {
		t.Fatal("still voted across gap")
	}
	n.acceptProposal(chain[1])
	if n.safety.voted[0] != 4 || n.currentCertVector[0].Current != 3 {
		t.Fatal("late prefix did not release waiting proposals")
	}
	wrong := BroadcastProposalMsg{Proposer: "node2", Epoch: 1, Block: chain[0].Block, AuthorSignature: chain[0].Signature}
	n.handleBroadcastProposal(&wrong)
	if n.recentProposalLocked(2, 1).Block != nil {
		t.Fatal("identity mismatch stored")
	}
}
func TestSafetyInvalidVoteCannotPanicOrPoisonRecovery(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 0, 2)
	p, _ := certifiedChain(t, n, cs, 0, 1)
	b := p[0].Block
	n.safety.ownDigests[1] = proposalHash(b)
	statement := broadcastStatement(0, 1, proposalHash(b))
	for _, i := range []int{0, 1} {
		n.handleBroadcastVote(&BroadcastVoteMsg{Proposer: cs[i].Name, Epoch: 1, ProposerID: 0, SigShare: sign.SignTSPartial(cs[i].TsPrivateKey, statement)})
	}
	n.handleBroadcastVote(&BroadcastVoteMsg{Proposer: cs[2].Name, Epoch: 1, ProposerID: 0, SigShare: sign.SignTSPartial(cs[2].TsPrivateKey, []byte("wrong"))})
	if n.broadcastCertified[1] {
		t.Fatal("invalid share certified a block")
	}
	n.handleBroadcastVote(&BroadcastVoteMsg{Proposer: cs[3].Name, Epoch: 1, ProposerID: 0, SigShare: sign.SignTSPartial(cs[3].TsPrivateKey, statement)})
	if !n.broadcastCertified[1] {
		t.Fatal("honest fourth share could not recover")
	}
	if n.verifyBroadcastQC(1, 1, proposalHash(b), n.thresholdSigs[1][0]) || n.verifyBroadcastQC(0, 2, proposalHash(b), n.thresholdSigs[1][0]) {
		t.Fatal("QC replay across positions")
	}
}
func TestSafetyExternalValidityAndFutureEpochBuffering(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	data, _ := vectorFixture(t, n, cs)
	base := map[uint64]uint64{}
	if _, ok := n.validateVector(data, base); !ok {
		t.Fatal("valid vector rejected")
	}
	for _, bad := range [][]byte{[]byte("not a vector"), []byte("[]"), []byte("[null,null,null,null]")} {
		if _, ok := n.validateVector(bad, base); ok {
			t.Fatal("malformed vector accepted")
		}
	}
	allOrdered := map[uint64]uint64{0: 1, 1: 1, 2: 1, 3: 1}
	if _, ok := n.validateVector(data, allOrdered); ok {
		t.Fatal("no-progress vector accepted")
	}
	m := pb.VALMsg{Pbname: "DumboNG-r7-v0-smvba-pb1-node0", Proposer: "node0", DataSN: 28, Data: data}
	n.applyAgreement(agreementEvent{7, 0, SMVBA_PB1_VALTag, m})
	if n.currentMVBAEpoch != 0 || len(n.safety.future[7]) != 1 {
		t.Fatal("future epoch skipped local decision")
	}
	a := n.ensureAgreement()
	n.applyAgreement(agreementEvent{0, 0, SMVBA_PB2_VALTag, pb.VALMsg{Proposer: "node0", Data: data, Proof: []byte("invalid lock")}})
	if len(a.at(n, 0).values[1]) != 0 {
		t.Fatal("PB2 accepted an invalid PB1 certificate")
	}
}
func TestSafetyTimeoutDoesNotManufactureDecision(t *testing.T) {
	n, _ := safetyTestNode(t, 4, 1, 2)
	a := n.ensureAgreement()
	// Drive the same retry path that the agreement ticker uses.
	n.retransmitAgreement()
	n.prepareAgreement()
	if a.decided || n.currentMVBAEpoch != 0 || n.isMVBARetired(0) {
		t.Fatal("retry advanced an undecided epoch")
	}
}

func TestSafetyDeliveryWaitsForEntireDecidedRange(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	data, all := vectorFixture(t, n, cs)
	n.CommitBlocksFromWi(0, data)
	for _, p := range all[1:] {
		if _, err := n.safety.store(p); err != nil {
			t.Fatal(err)
		}
	}
	if n.safety.tryDeliver() || n.stats.CommittedBlockCount() != 0 || n.currentMVBAEpoch != 0 || n.isMVBARetired(0) {
		t.Fatal("partial decided epoch became visible")
	}
	if _, err := n.safety.store(all[0]); err != nil {
		t.Fatal(err)
	}
	if !n.safety.tryDeliver() || n.stats.CommittedBlockCount() != 4 || n.currentMVBAEpoch != 1 {
		t.Fatal("complete decided range did not deliver")
	}
	for i, e := range n.safety.order {
		if e.ID != uint64(4+i) {
			t.Fatal("non-deterministic output order")
		}
	}
	if n.safety.tryDeliver() || len(n.safety.order) != 4 {
		t.Fatal("duplicate decision delivered twice")
	}
}
func TestSafetyRecoveryAcceptsHolderButRejectsPayloadTampering(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	p, _ := certifiedChain(t, n, cs, 0, 1)
	hash := proposalHash(p[0].Block)
	n.requestChain(0, 1, hash)
	bad := *p[0].Block
	bad.Timestamp++
	n.handlePullResponse(&PullResponseMsg{Sender: "node2", ProposerID: 0, Epoch: 1, Block: &bad, AuthorSignature: p[0].Signature})
	if _, ok := n.safety.load(hash); ok {
		t.Fatal("tampered response stored")
	}
	n.handlePullResponse(&PullResponseMsg{Sender: "node2", ProposerID: 0, Epoch: 1, Block: p[0].Block, AuthorSignature: p[0].Signature})
	if _, ok := n.safety.load(hash); !ok {
		t.Fatal("non-proposer holder could not recover")
	}
	n.orderedIndices[0] = 100
	n.payloadRetention = 1
	n.pruneCommittedPayloadsLocked()
	if _, ok := n.safety.load(hash); !ok {
		t.Fatal("memory GC destroyed the recovery archive")
	}
}
func TestSafetyViewChangesCarryBindingProofs(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	data, _ := vectorFixture(t, n, cs)
	a := n.ensureAgreement()
	coin := testThreshold(t, n, cs, n.agreementStatement(0, 0, 0, "election", nil))
	leader, ok := n.elected(0, 0, coin)
	if !ok {
		t.Fatal("coin verification")
	}
	lock := testThreshold(t, n, cs, n.agreementStatement(0, 0, leader, "pb1", data))
	proof, _ := utils.Encode([]viewProof{{View: 0, Leader: leader, Yes: true, Coin: coin, Signature: lock}})
	if !n.validViewProof(a, 1, data, proof) {
		t.Fatal("valid lock carry rejected")
	}
	if n.validViewProof(a, 2, data, proof) {
		t.Fatal("proof skipped an unproven view")
	}
	forged, _ := utils.Encode([]viewProof{{View: 0, Leader: leader, Yes: true, Coin: coin, Signature: []byte("forged")}})
	if n.validViewProof(a, 1, data, forged) {
		t.Fatal("forged carry accepted")
	}
	halt := HALTMsg{Proposer: "node0", ID: 0, View: 0, Leader: leader, V: data, Election: coin, Sigma2: testThreshold(t, n, cs, n.agreementStatement(0, 0, leader, "pb2", data))}
	n.applyAgreement(agreementEvent{0, 0, SMVBA_HALTTag, halt})
	if !a.decided || len(n.safety.decisions) != 1 || n.currentMVBAEpoch != 0 {
		t.Fatal("a valid HALT must cache its decision, not skip delivery")
	}
}
func TestSafetyFiniteTailContainsNoAdditionalPayload(t *testing.T) {
	n, _ := safetyTestNode(t, 4, 1, 2)
	if len(n.NewBlockWithSlot(2, nil).Transactions) != 2 || len(n.NewBlockWithSlot(3, nil).Transactions) != 0 {
		t.Fatal("finite workload tail is not empty")
	}
}

func TestSafetyDuplicateProposalReusesSameVote(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	p, _ := certifiedChain(t, n, cs, 0, 1)
	sent := [][]byte{}
	n.safety.send = func(_ string, tag uint8, v interface{}) {
		if tag == BroadcastVoteTag {
			sent = append(sent, bytes.Clone(v.(*BroadcastVoteMsg).SigShare))
		}
	}
	n.acceptProposal(p[0])
	n.acceptProposal(p[0])
	if len(sent) != 2 || !bytes.Equal(sent[0], sent[1]) {
		t.Fatal("duplicate request did not reuse the first vote")
	}
	b := *p[0].Block
	b.Timestamp++
	fork := signedProposal{&b, sign.SignEd25519(cs[0].PrivateKey, authorStatement(&b))}
	n.acceptProposal(fork)
	if len(sent) != 2 || !bytes.Equal(n.safety.lastVotes[0].Digest, proposalHash(p[0].Block)) {
		t.Fatal("conflicting duplicate obtained a vote")
	}
}

func TestRecoveryRequestsOnlyAbsentAncestors(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 4)
	chain, _ := certifiedChain(t, n, cs, 0, 4)
	n.acceptProposal(chain[3])
	n.acceptProposal(chain[2])
	if len(n.safety.requests) != 1 {
		t.Fatalf("requested %d blocks, only slot 2 is missing from the known prefix", len(n.safety.requests))
	}
	for _, ref := range n.safety.requests {
		if ref.Slot != 2 || !bytes.Equal(ref.Digest, proposalHash(chain[1].Block)) {
			t.Fatal("re-requested an authenticated pending block")
		}
	}
	n.acceptProposal(chain[1])
	n.acceptProposal(chain[0])
	// A failed archive read may race with the normal arrival of the same proposal.
	n.requestChain(0, 1, proposalHash(chain[0].Block))
	if len(n.safety.requests) != 0 || n.safety.voted[0] != 4 {
		t.Fatalf("stale recovery request after prefix delivery: requests=%d voted=%d", len(n.safety.requests), n.safety.voted[0])
	}
}

func TestRecoveryBoundsFullBlockRequestsAndRotatesPeers(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 3)
	chain, _ := certifiedChain(t, n, cs, 0, 3)
	hash := proposalHash(chain[0].Block)
	var peers []string
	n.safety.send = func(to string, tag uint8, msg any) {
		if tag == PullRequestTag {
			if !bytes.Equal(msg.(PullRequestMsg).Digest, hash) {
				t.Fatal("unexpected digest")
			}
			peers = append(peers, to)
		}
	}
	now := time.Now()
	n.acceptProposal(chain[1])
	for i := 0; i < 20; i++ {
		n.requestChain(0, 1, hash)
		n.safety.sendDuePulls(now.Add(time.Duration(i) * time.Millisecond))
	}
	if len(peers) != 1 || peers[0] != "node0" {
		t.Fatalf("duplicate pulls sent before retry: %v", peers)
	}
	// No response from the producer. Retry at another holder, skipping self.
	n.safety.sendDuePulls(now.Add(pullRetryInterval))
	if len(peers) != 2 || peers[1] != "node2" {
		t.Fatalf("expected a different peer on retry: %v", peers)
	}
	n.handlePullResponse(&PullResponseMsg{Sender: peers[1], ProposerID: 0, Epoch: 1, Block: chain[0].Block, AuthorSignature: chain[0].Signature})
	n.safety.sendDuePulls(now.Add(2 * pullRetryInterval))
	if len(peers) != 2 || len(n.safety.requests) != 0 || n.safety.voted[0] != 2 {
		t.Fatalf("expected recovery and no further requests: peers=%v voted=%d", peers, n.safety.voted[0])
	}
}

func TestRetransmitProposalSkipsSelfVotedAndCertified(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 0, 2)
	sent := map[string]int{}
	n.safety.send = func(to string, tag uint8, msg any) {
		if tag == BroadcastProposalTag {
			sent[to]++
		}
	}
	b := n.NewBlockWithSlot(1, nil)
	if err := n.broadcastProposal(b, nil); err != nil {
		t.Fatalf("broadcastProposal failed: %v", err)
	}
	// Record votes from node0 (self) and node1; only node2 and node3 remain missing.
	digest := n.safety.ownDigests[1]
	statement := broadcastStatement(0, 1, digest)
	for _, voter := range []int{0, 1} {
		n.handleBroadcastVote(&BroadcastVoteMsg{
			Proposer:   cs[voter].Name,
			Epoch:      1,
			ProposerID: 0,
			SigShare:   sign.SignTSPartial(cs[voter].TsPrivateKey, statement),
		})
	}
	sent = map[string]int{}
	n.retransmitProposalToMissingPeers(1)
	if sent["node0"] != 0 || sent["node1"] != 0 || sent["node2"] != 1 || sent["node3"] != 1 {
		t.Fatalf("unexpected targeted retransmit set: %v", sent)
	}
	// Once quorum (3 votes) certifies slot 1, no further retransmissions occur.
	n.handleBroadcastVote(&BroadcastVoteMsg{
		Proposer:   cs[2].Name,
		Epoch:      1,
		ProposerID: 0,
		SigShare:   sign.SignTSPartial(cs[2].TsPrivateKey, statement),
	})
	sent = map[string]int{}
	n.retransmitProposalToMissingPeers(1)
	if len(sent) != 0 {
		t.Fatalf("certified slot still retransmitted to %v", sent)
	}
}
