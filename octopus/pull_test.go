package octopus

import (
	"bytes"
	"testing"
	"time"

	"octopus/broadcast_primitive/aba"
	"octopus/broadcast_primitive/cbc"
	primitiveutils "octopus/broadcast_primitive/utils"
	"octopus/common/utils"
	"octopus/sign"
)

func waitForPull(t *testing.T, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if done() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for recovery")
}

// A proposer may send a valid FINAL to only one node. A different node
// that voted for the block must still be able to serve the payload.
func TestPullFromSeparateCertificateAndPayloadHolders(t *testing.T) {
	nodes := setupOctopusNodes(3, 4, 0, 1, 1, true, 32, 1, 3)
	defer cleanupOctopus(nodes)
	proposer, holder, voter, requester := nodes[0], nodes[1], nodes[2], nodes[3]
	data, err := encodeProposal(proposer.NewBlock(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	hash := utils.GenMsgHashSum(data)
	const context = "Octopus-r0-cbc"
	val := &cbc.VALMsg{Cbcname: context + "-" + proposer.Name, Proposer: proposer.Name, Data: data}
	if err := voter.getOrCreateCBCInstance(0).HandleCBCValMsg(voter.PrivateKey, val); err != nil {
		t.Fatal(err)
	}
	statement, err := primitiveutils.EncodeBytes(cbc.EchoDigest{Context: context, Tag: "ECHO", Proposer: proposer.Name, DataHash: hash})
	if err != nil {
		t.Fatal(err)
	}
	shares := make([][]byte, proposer.QuorumNum)
	for i := range shares {
		shares[i] = sign.SignTSPartial(nodes[i].TsPrivateKey, statement)
	}
	proof, err := sign.AssembleIntactTSPartialSafe(shares, proposer.TsPublicKey, statement, len(shares), len(nodes))
	if err != nil {
		t.Fatal(err)
	}
	final := &cbc.FINALMsg{Cbcname: val.Cbcname, Sender: proposer.Name, Proposer: proposer.Name, DataHash: hash, FinalSig: proof}
	if err := holder.getOrCreateCBCInstance(0).HandleCBCFinalMsg(holder.PrivateKey, final); err != nil {
		t.Fatal(err)
	}
	waitForPull(t, func() bool {
		holder.Lock.RLock()
		defer holder.Lock.RUnlock()
		return hasRQCCertificate(holder.pendingBlocks[0][0])
	})
	cert := holder.pullReply(&PullRequestMsg{Sender: requester.Name})
	if cert == nil || !bytes.Equal(cert.RQC, proof) || len(cert.BlockData) != 0 {
		t.Fatal("certificate holder did not return the certificate alone")
	}
	payload := voter.pullReply(&PullRequestMsg{Sender: requester.Name, DataHash: hash})
	if payload == nil || !bytes.Equal(payload.BlockData, data) || len(payload.RQC) != 0 {
		t.Fatal("voter without FINAL did not serve the matching block")
	}

	requester.handlePullResponse(cert)
	if hasRQCCertificate(requester.pendingBlocks[0][0]) {
		t.Fatal("installed an unsolicited certificate before decision 1")
	}
	decision := aba.Decision{Start: 0, End: 0, Value: true}
	requester.onABADecided(decision)
	badCert := *cert
	badCert.RQC = bytes.Clone(proof)
	badCert.RQC[0] ^= 1
	requester.handlePullResponse(&badCert)
	if hasRQCCertificate(requester.pendingBlocks[0][0]) {
		t.Fatal("accepted an invalid threshold certificate")
	}
	requester.handlePullResponse(cert)
	badData := *payload
	badData.BlockData = append(bytes.Clone(data), 0)
	requester.handlePullResponse(&badData)
	if !hasRQCCertificate(requester.pendingBlocks[0][0]) || hasRQCPayload(requester.pendingBlocks[0][0]) || requester.consumerView != 0 {
		t.Fatal("digest mismatch did not leave the certified slot pending")
	}
	requester.handlePullResponse(payload)
	requester.handlePullResponse(payload)
	if requester.consumerView != 1 || requester.diagnostics.certificateRecoveries.Load() != 1 || requester.diagnostics.payloadRecoveries.Load() != 1 {
		t.Fatal("expected one certificate lookup and one payload recovery for one committed block")
	}

	// With FINAL already known, the block can be installed before ABA decides.
	holder.handlePullResponse(payload)
	if !hasRQCPayload(holder.pendingBlocks[0][0]) || holder.consumerView != 0 {
		t.Fatal("early recovery must store the block without committing it")
	}
	holder.onABADecided(decision)
	// With VAL already cached, recovering only FINAL suffices.
	voter.onABADecided(decision)
	voter.handlePullResponse(cert)
	if holder.consumerView != 1 || voter.consumerView != 1 || voter.diagnostics.payloadRecoveries.Load() != 0 {
		t.Fatal("failed to reuse the local certificate or cached value")
	}
}

func TestLateVALAfterCertificateRecovery(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	raw, err := encodeProposal(&Block{Proposer: "node0", Transactions: [][]byte{{1}}})
	if err != nil {
		t.Fatal(err)
	}
	hash := utils.GenMsgHashSum(raw)
	n.onABADecided(aba.Decision{Start: 0, End: 0, Value: true})
	n.handlePullResponse(&PullResponseMsg{Sender: "node1", DataHash: hash, RQC: []byte{1}})
	n.tryLateVAL(&cbc.VALMsg{Proposer: "node0", Data: []byte("wrong")})
	if n.consumerView != 0 || hasRQCPayload(n.pendingBlocks[0][0]) {
		t.Fatal("a mismatched VAL must not fill the slot")
	}
	n.tryLateVAL(&cbc.VALMsg{Proposer: "node0", Data: raw})
	n.onCBCDelivered(cbc.Decision{Proposer: "node0", Data: raw, DataHash: hash, FinalSig: []byte{1}})
	if n.consumerView != 1 || n.pendingBlocks[0][0] != nil || n.diagnostics.payloadRecoveries.Load() != 0 {
		t.Fatal("expected one local delivery without a second payload recovery")
	}
}

func TestPullCertifiedEmptyBlock(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	n.Name, n.TxSize, n.BatchSize = "node0", 32, 0
	data, err := encodeProposal(n.NewBlock(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	hash := utils.GenMsgHashSum(data)
	n.onCBCCertified(cbc.Certificate{Proposer: n.Name, DataHash: hash, FinalSig: []byte{1}})
	n.onABADecided(aba.Decision{Start: 0, End: 0, Value: true})
	if n.consumerView != 0 {
		t.Fatal("certificate alone released the position")
	}
	n.handlePullResponse(&PullResponseMsg{Sender: "node1", DataHash: hash, BlockData: data})
	if n.consumerView != 1 || n.ledger.BlockStatus[0][0] != ResolvedRQC || n.stats.CommittedBlockCount() != 0 {
		t.Fatal("certified empty block must advance the log without a throughput sample")
	}
	reply := n.pullReply(&PullRequestMsg{Sender: "node2", DataHash: hash})
	if reply == nil || !bytes.Equal(reply.BlockData, data) {
		t.Fatal("re-encoded empty block differs from the certified bytes")
	}
}

func TestMissingTransactionArrayRejectedBeforeVote(t *testing.T) {
	data, err := encodeProposal(&Block{Proposer: "node0"})
	if err != nil {
		t.Fatal(err)
	}
	if decodeProposal(data, &Block{}) == nil {
		t.Fatal("a certificate-only placeholder is not a valid CBC proposal")
	}
}

func TestPullServesArchivedPayloadAfterRetentionCutoff(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	defer n.CloseArchive()
	n.Name = "node0"
	n.roundNumber = 4
	n.payloadRetention = 2
	n.TxSize = 32
	n.BatchSize = 2

	wantRaw := make(map[uint64][]byte)
	wantHash := make(map[uint64][]byte)
	for epoch := uint64(0); epoch < 4; epoch++ {
		for proposer := uint64(0); proposer < 4; proposer++ {
			blk := &Block{
				Proposer:     n.ClusterName[proposer],
				ProposerID:   proposer,
				Epoch:        epoch,
				Timestamp:    int64(epoch*10 + proposer + 1),
				Transactions: [][]byte{[]byte("tx-a"), []byte("tx-b")},
			}
			raw, err := encodeProposal(blk)
			if err != nil {
				t.Fatal(err)
			}
			hash := utils.GenMsgHashSum(raw)
			sn := epoch*4 + proposer
			wantRaw[sn] = raw
			wantHash[sn] = hash
			n.onCBCDelivered(cbc.Decision{
				Proposer: n.ClusterName[proposer],
				DataSN:   sn,
				Data:     raw,
				DataHash: hash,
				FinalSig: []byte{1},
			})
			n.onABADecided(aba.Decision{Start: sn, End: sn, Value: true})
		}
	}
	n.FlushArchive()

	n.Lock.RLock()
	for epoch := uint64(0); epoch < 2; epoch++ {
		if n.ledger.Blocks[epoch][0].Transactions != nil {
			n.Lock.RUnlock()
			t.Fatalf("epoch %d payload was not evicted from memory", epoch)
		}
	}
	for epoch := uint64(2); epoch < 4; epoch++ {
		if len(n.ledger.Blocks[epoch][0].Transactions) != 2 {
			n.Lock.RUnlock()
			t.Fatalf("epoch %d payload should remain resident in memory", epoch)
		}
	}
	n.Lock.RUnlock()

	reply := n.pullReply(&PullRequestMsg{Sender: "node1", Epoch: 0, ProposerID: 2, DataHash: wantHash[2]})
	if reply == nil || !bytes.Equal(reply.BlockData, wantRaw[2]) {
		t.Fatal("pullReply failed to serve archived committed payload")
	}
	badHash := bytes.Clone(wantHash[2])
	badHash[0] ^= 0xff
	if bad := n.pullReply(&PullRequestMsg{Sender: "node1", Epoch: 0, ProposerID: 2, DataHash: badHash}); bad != nil {
		t.Fatal("pullReply served archived payload for mismatched digest")
	}
}
