package dumbong

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/sign"
)

func TestRecentProposalBoundAndRecovery(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 5)
	n.payloadRetention = 2
	chain, _ := certifiedChain(t, n, cs, 0, 5)
	for _, p := range chain {
		n.acceptProposal(p)
	}
	n.rememberProposalLocked(chain[0]) // A late copy cannot replace slot 5.
	if len(n.recentProposals[0]) != 2 || n.recentProposalLocked(0, 1).Block != nil || n.recentProposalLocked(0, 5).Block != chain[4].Block {
		t.Fatal("unexpected cache occupancy before the first decision")
	}
	digest := proposalHash(chain[0].Block)
	p, ok := n.safety.deliveryProposal(0, 1, digest)
	if !ok || !bytes.Equal(p.Signature, chain[0].Signature) {
		t.Fatal("evicted block not recovered from archive")
	}
	served := false
	n.safety.send = func(to string, tag uint8, body any) {
		if to == "node2" && tag == PullResponseTag {
			m := body.(*PullResponseMsg)
			served = bytes.Equal(proposalHash(m.Block), digest) && bytes.Equal(m.AuthorSignature, chain[0].Signature)
		}
	}
	n.handlePullRequest(&PullRequestMsg{Sender: "node2", ProposerID: 0, Epoch: 1, Digest: digest})
	if !served {
		t.Fatal("eviction stopped a holder from answering a late pull")
	}
}

func TestRecentProposalValidatesExactSelection(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	chain, _ := certifiedChain(t, n, cs, 0, 2)
	p := chain[1]
	digest := proposalHash(p.Block)
	n.acceptProposal(chain[0])
	n.acceptProposal(p)
	// A locally cached proposal is not necessarily the certified proposal.
	fork := *p.Block
	fork.Timestamp++
	other := signedProposal{&fork, sign.SignEd25519(cs[0].PrivateKey, authorStatement(&fork))}
	forkDigest, err := n.safety.store(other)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := n.safety.deliveryProposal(0, 2, forkDigest); !ok || got.Block.Timestamp != fork.Timestamp {
		t.Fatal("wrong branch returned")
	}
	if err := os.Remove(filepath.Join(n.safety.dir, hex.EncodeToString(digest))); err != nil {
		t.Fatal(err)
	}
	if got, ok := n.safety.deliveryProposal(0, 2, digest); !ok || got.Block != p.Block {
		t.Fatal("valid cache hit required I/O")
	}
	if _, ok := n.safety.deliveryProposal(0, 2, nil); ok {
		t.Fatal("missing commitment accepted")
	}
	if _, ok := n.safety.deliveryProposal(0, 1, digest); ok {
		t.Fatal("wrong slot accepted")
	}
	if _, ok := n.safety.deliveryProposal(2, 2, digest); ok {
		t.Fatal("wrong proposer accepted")
	}
	bad := p
	bad.Signature = bytes.Repeat([]byte{0}, len(p.Signature))
	idx := p.Block.Epoch % n.payloadRetention
	n.recentProposals[0][idx] = bad
	if _, ok := n.safety.deliveryProposal(0, 2, digest); ok {
		t.Fatal("bad author signature accepted")
	}
	b := *p.Block
	b.PrevThresholdSig = []byte("invalid predecessor QC")
	n.recentProposals[0][idx] = signedProposal{&b, sign.SignEd25519(cs[0].PrivateKey, authorStatement(&b))}
	if _, ok := n.safety.deliveryProposal(0, 2, proposalHash(&b)); ok {
		t.Fatal("bad predecessor certificate accepted")
	}
}

func TestRecentProposalMixedArchiveAtomicDelivery(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 3)
	n.payloadRetention = 1
	var certs []*CertEntry
	var want []orderedPayload
	var missing signedProposal
	for pid := uint64(0); pid < 4; pid++ {
		blocks, proofs := certifiedChain(t, n, cs, pid, 3)
		for _, p := range blocks {
			if pid == 3 && p.Block.Epoch == 1 {
				missing = p
			} else {
				if _, err := n.safety.store(p); err != nil {
					t.Fatal(err)
				}
				n.rememberProposalLocked(p)
			}
			want = append(want, orderedPayload{p.Block.Epoch*4 + pid, hex.EncodeToString(proposalHash(p.Block))})
		}
		certs = append(certs, proofs[2])
	}
	data, err := utils.Encode(certs)
	if err != nil {
		t.Fatal(err)
	}
	n.CommitBlocksFromWi(0, data)
	if n.safety.tryDeliver() || n.currentMVBAEpoch != 0 || len(n.safety.order) != 0 || len(n.safety.requests) != 1 {
		t.Fatal("partial decided range became visible")
	}
	n.handlePullResponse(&PullResponseMsg{Sender: "node2", ProposerID: 3, Epoch: 1, Block: missing.Block, AuthorSignature: missing.Signature})
	if !n.safety.tryDeliver() || n.currentMVBAEpoch != 1 || len(n.safety.order) != len(want) {
		t.Fatal("delivery failed after completing the range")
	}
	for i, v := range want {
		if n.safety.order[i] != v {
			t.Fatalf("incorrect order or digest at %d", i)
		}
	}
}

func TestRecentProposalVoteAfterEviction(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 0, 2)
	n.safety.send = func(string, uint8, any) {}
	b := n.NewBlockWithSlot(1, nil)
	if err := n.broadcastProposal(b, nil); err != nil {
		t.Fatal(err)
	}
	delete(n.recentProposals, 0)
	statement := broadcastStatement(0, 1, proposalHash(b))
	other := *b
	other.Timestamp++
	n.handleBroadcastVote(&BroadcastVoteMsg{Proposer: cs[0].Name, ProposerID: 0, Epoch: 1,
		SigShare: sign.SignTSPartial(cs[0].TsPrivateKey, broadcastStatement(0, 1, proposalHash(&other)))})
	if len(n.broadcastVoteSigs[1][0]) != 0 {
		t.Fatal("accepted a share over a different digest")
	}
	for _, c := range cs[:n.QuorumNum] {
		n.handleBroadcastVote(&BroadcastVoteMsg{Proposer: c.Name, ProposerID: 0, Epoch: 1, SigShare: sign.SignTSPartial(c.TsPrivateKey, statement)})
	}
	select {
	case <-n.voteReady[1]:
	case <-time.After(time.Second):
		t.Fatal("vote collection depends on decoded block residency")
	}
	if !n.verifyBroadcastQC(0, 1, proposalHash(b), n.thresholdSigs[1][0]) {
		t.Fatal("QC bound to the wrong payload")
	}
	qc := n.thresholdSigs[1][0]
	next := n.NewBlockWithSlot(2, qc)
	if err := n.broadcastProposal(next, qc); err != nil {
		t.Fatal(err)
	}
	if len(n.safety.ownDigests) != 1 || !bytes.Equal(n.safety.ownDigests[2], proposalHash(next)) {
		t.Fatal("expected only the outstanding slot's digest")
	}
	if !bytes.Equal(next.PrevDigest, proposalHash(b)) || !n.validProposal(n.recentProposalLocked(0, 2), proposalHash(next)) {
		t.Fatal("discarding the first slot's digest broke the certified link")
	}
}

// Replay the same certified decisions through the common NG delivery layer.
// Each epoch advances a quorum, with gaps and unchanged entries in the vector.
func TestRecentProposalReplay(t *testing.T) {
	signer, cs := safetyTestNode(t, 4, 1, 3)
	var chains [4][]signedProposal
	var proofs [4][]*CertEntry
	for pid := range chains {
		chains[pid], proofs[pid] = certifiedChain(t, signer, cs, uint64(pid), 3)
	}
	heights := [][4]int{{1, 1, 1, 0}, {2, 1, 2, 2}, {3, 3, 2, 3}}
	for _, protocol := range []string{"dumbong", "tockowl"} {
		for _, capacity := range []uint64{0, 1, 3} {
			t.Run(fmt.Sprintf("%s/retain%d", protocol, capacity), func(t *testing.T) {
				cfg := *cs[1]
				cfg.Protocol = protocol
				n := NewNode(&cfg)
				t.Cleanup(n.Stop)
				n.payloadRetention = capacity
				n.safety.send = func(string, uint8, any) {}
				for _, chain := range chains {
					for _, i := range []int{2, 0, 1} {
						n.acceptProposal(chain[i])
					}
				}
				var prev [4]int
				var want []orderedPayload
				for epoch, row := range heights {
					vector := make([]*CertEntry, len(row))
					for pid, height := range row {
						vector[pid] = &CertEntry{}
						if height > 0 {
							vector[pid] = proofs[pid][height-1]
						}
						for slot := prev[pid] + 1; slot <= height; slot++ {
							b := chains[pid][slot-1].Block
							want = append(want, orderedPayload{uint64(slot*4 + pid), hex.EncodeToString(proposalHash(b))})
						}
					}
					data, err := utils.Encode(vector)
					if err != nil {
						t.Fatal(err)
					}
					n.CommitBlocksFromWi(uint64(epoch), data)
					if !n.safety.tryDeliver() || n.currentMVBAEpoch != uint64(epoch+1) {
						t.Fatalf("epoch %d did not complete", epoch)
					}
					n.CommitBlocksFromWi(uint64(epoch), data)
					if n.safety.tryDeliver() || !slices.Equal(n.safety.order, want) {
						t.Fatalf("wrong or duplicated delivery at epoch %d", epoch)
					}
					for pid, height := range row {
						id := uint64(pid)
						if n.orderedIndices[id] != uint64(height) || !bytes.Equal(n.safety.orderedHashes[id], vector[pid].Digest) {
							t.Fatalf("wrong chain anchor at epoch %d for producer %d", epoch, pid)
						}
					}
					prev = row
				}
			})
		}
	}
}
