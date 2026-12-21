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

	"octopus/common/utils"
	"octopus/sign"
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

func TestBinaryArchiveCompactnessAndIntegrity(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	n.BatchSize = 64
	n.TxSize = 250
	n.payloadRetention = 0
	chain, _ := certifiedChain(t, n, cs, 0, 2)
	p := chain[0]
	n.acceptProposal(p)

	digest := proposalHash(p.Block)
	path := filepath.Join(n.safety.dir, hex.EncodeToString(digest))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rawTxBytes := n.BatchSize * n.TxSize
	// Binary msgpack + length-prefixed envelope must avoid Base64 (~33%+) inflation.
	if len(raw) > rawTxBytes+1024 {
		t.Fatalf("archive unexpectedly large: got %d bytes for %d raw tx bytes", len(raw), rawTxBytes)
	}
	loaded, ok := n.safety.load(digest)
	if !ok || !bytes.Equal(loaded.Signature, p.Signature) || len(loaded.Block.Transactions) != n.BatchSize {
		t.Fatal("binary archive roundtrip failed")
	}

	// Trailing bytes and truncated files must be rejected.
	if err := os.WriteFile(path, append(bytes.Clone(raw), 0x00), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.safety.load(digest); ok {
		t.Fatal("archive with trailing bytes accepted")
	}
	if err := os.WriteFile(path, raw[:len(raw)-1], 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.safety.load(digest); ok {
		t.Fatal("truncated archive accepted")
	}

	// Signature-only archive corruption on an independently stored fresh archive
	// (where s.archived[key] is still true!) must be rejected AND invalidate the
	// archive hint so a subsequent store repairs the corrupted file.
	p2 := chain[1]
	n.acceptProposal(p2)
	digest2 := proposalHash(p2.Block)
	path2 := filepath.Join(n.safety.dir, hex.EncodeToString(digest2))
	raw2, err := os.ReadFile(path2)
	if err != nil {
		t.Fatal(err)
	}
	tamperedSig := bytes.Clone(p2.Signature)
	tamperedSig[0] ^= 0xff
	tamperedRaw := bytes.Clone(raw2)
	copy(tamperedRaw[8:8+len(tamperedSig)], tamperedSig)
	if err := os.WriteFile(path2, tamperedRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.safety.deliveryProposal(0, 2, digest2); ok {
		t.Fatal("signature-only archive corruption accepted")
	}

	// Subsequent storeEncoded must repair the invalidated archive file even though
	// the corrupted file still exists on disk.
	if _, err := n.safety.store(p2); err != nil {
		t.Fatal(err)
	}
	if got, ok := n.safety.deliveryProposal(0, 2, digest2); !ok || !bytes.Equal(got.Signature, p2.Signature) {
		t.Fatal("repaired archive not accepted")
	}
}

func TestRawStoreInvalidProposalRejected(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	chain, _ := certifiedChain(t, n, cs, 0, 2)

	badSig := signedProposal{chain[0].Block, bytes.Repeat([]byte{0}, len(chain[0].Signature))}
	badSigDigest, err := n.safety.store(badSig)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := n.safety.deliveryProposal(0, 1, badSigDigest); ok {
		t.Fatal("raw-stored invalid signature accepted by deliveryProposal")
	}
	if _, ok := n.safety.deliveryMeta(0, 1, badSigDigest); ok {
		t.Fatal("raw-stored invalid signature accepted by deliveryMeta")
	}

	badPrev := *chain[1].Block
	badPrev.PrevThresholdSig = []byte("forged predecessor QC")
	badPrevProp := signedProposal{&badPrev, sign.SignEd25519(cs[0].PrivateKey, authorStatement(&badPrev))}
	badPrevDigest, err := n.safety.store(badPrevProp)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := n.safety.deliveryProposal(0, 2, badPrevDigest); ok {
		t.Fatal("raw-stored invalid predecessor QC accepted by deliveryProposal")
	}
	if _, ok := n.safety.deliveryMeta(0, 2, badPrevDigest); ok {
		t.Fatal("raw-stored invalid predecessor QC accepted by deliveryMeta")
	}
}

func TestTryDeliverMetadataFastPathAndIncrementalAllProducers(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 3)
	n.payloadRetention = 0 // Force ring misses to verify metadata + incremental plan.
	n.safety.send = func(string, uint8, any) {}

	var certs []*CertEntry
	var want []orderedPayload
	missing := map[uint64]signedProposal{}
	var chains [4][]signedProposal
	for pid := uint64(0); pid < 4; pid++ {
		blocks, proofs := certifiedChain(t, n, cs, pid, 3)
		chains[pid] = blocks
		for _, p := range blocks {
			if (pid == 1 && p.Block.Epoch == 2) || (pid == 3 && p.Block.Epoch == 1) {
				missing[pid] = p
			} else if pid == 0 {
				// Accept pid=0 normally (populates verifiedMeta); delete archive immediately
				// to prove tryDeliver uses verified metadata with zero disk reads.
				n.acceptProposal(p)
				_ = os.Remove(filepath.Join(n.safety.dir, hex.EncodeToString(proposalHash(p.Block))))
			} else {
				// Store directly for pid=1,2,3 (forces first-use strict validation).
				if _, err := n.safety.store(p); err != nil {
					t.Fatal(err)
				}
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

	// First tryDeliver must scan all producers and request both missing gaps in one pass.
	if n.safety.tryDeliver() {
		t.Fatal("delivered with missing blocks")
	}
	if len(n.safety.requests) != 2 {
		t.Fatalf("expected 2 concurrent missing requests across producers, got %d", len(n.safety.requests))
	}
	if n.safety.plan == nil || !n.safety.plan.Rows[0].Done || !n.safety.plan.Rows[2].Done || n.safety.plan.Rows[1].Done || n.safety.plan.Rows[3].Done {
		t.Fatal("unexpected incremental deliveryPlan row completion state")
	}

	// Remove archive files and verified metadata for already-completed rows and
	// already-walked suffixes to prove retry performs zero re-reads / reverification.
	for _, p := range chains[2] {
		d := proposalHash(p.Block)
		_ = os.Remove(filepath.Join(n.safety.dir, hex.EncodeToString(d)))
		var key [32]byte
		copy(key[:], d)
		delete(n.safety.verified, key)
	}
	for _, p := range []signedProposal{chains[3][2], chains[3][1]} {
		d := proposalHash(p.Block)
		_ = os.Remove(filepath.Join(n.safety.dir, hex.EncodeToString(d)))
		var key [32]byte
		copy(key[:], d)
		delete(n.safety.verified, key)
	}

	// Recover both missing blocks and complete delivery.
	for pid, mp := range missing {
		n.handlePullResponse(&PullResponseMsg{
			Sender:          "node2",
			ProposerID:      pid,
			Epoch:           mp.Block.Epoch,
			Block:           mp.Block,
			AuthorSignature: mp.Signature,
		})
	}
	if !n.safety.tryDeliver() || n.currentMVBAEpoch != 1 || len(n.safety.order) != len(want) {
		t.Fatalf("incremental delivery failed: epoch=%d len=%d want=%d", n.currentMVBAEpoch, len(n.safety.order), len(want))
	}
	if !slices.Equal(n.safety.order, want) {
		t.Fatal("incorrect deterministic order after incremental delivery")
	}
	if len(n.safety.verified) != 0 {
		t.Fatalf("expected committed verified metadata to be pruned, got %d entries", len(n.safety.verified))
	}
}

func TestTryDeliverRejectsIncorrectChainAnchor(t *testing.T) {
	n, cs := safetyTestNode(t, 4, 1, 2)
	n.safety.send = func(string, uint8, any) {}

	var epoch0Certs []*CertEntry
	var epoch1Certs []*CertEntry
	for pid := uint64(0); pid < 4; pid++ {
		blocks, proofs := certifiedChain(t, n, cs, pid, 2)
		for _, p := range blocks {
			n.acceptProposal(p)
		}
		epoch0Certs = append(epoch0Certs, proofs[0])
		if pid == 0 {
			// Build a conflicting fork at slot 1 and chain slot 2 off the fork,
			// so slot 2 has a valid QC over slot 1 fork but mismatches epoch 0's anchor.
			fork1 := *blocks[0].Block
			fork1.Timestamp += 100
			fork1Digest := proposalHash(&fork1)
			fork1QC := testThreshold(t, n, cs, broadcastStatement(0, 1, fork1Digest))

			bad2 := *blocks[1].Block
			bad2.PrevDigest = fork1Digest
			bad2.PrevThresholdSig = fork1QC
			bad2Prop := signedProposal{&bad2, sign.SignEd25519(cs[0].PrivateKey, authorStatement(&bad2))}
			bad2Digest := proposalHash(&bad2)
			bad2QC := testThreshold(t, n, cs, broadcastStatement(0, 2, bad2Digest))
			n.acceptProposal(bad2Prop)
			epoch1Certs = append(epoch1Certs, &CertEntry{2, bad2Digest, bad2QC})
		} else {
			epoch1Certs = append(epoch1Certs, proofs[1])
		}
	}

	d0, err := utils.Encode(epoch0Certs)
	if err != nil {
		t.Fatal(err)
	}
	n.CommitBlocksFromWi(0, d0)
	if !n.safety.tryDeliver() || n.currentMVBAEpoch != 1 {
		t.Fatal("epoch 0 did not deliver")
	}

	d1, err := utils.Encode(epoch1Certs)
	if err != nil {
		t.Fatal(err)
	}
	n.CommitBlocksFromWi(1, d1)
	if n.safety.tryDeliver() || n.currentMVBAEpoch != 1 || n.safety.plan != nil {
		t.Fatal("anchor mismatch was accepted or left a stale delivery plan")
	}
}
