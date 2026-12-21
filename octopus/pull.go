package octopus

import (
	"bytes"
	"crypto/sha256"
	"math/rand/v2"
	"time"

	"octopus/broadcast_primitive/cbc"
)

// A decision for 1 needs a certificate even if this peer never received FINAL.
// With a certificate in hand, only the payload matching its digest is needed.
const (
	pullInitialDelay  = 250 * time.Millisecond
	pullRetryInterval = time.Second
)

func (n *Node) finishedLocked(sn, k, i uint64) bool {
	return sn < n.consumerView || n.ledger.BlockStatus[k][i] == ResolvedRQC ||
		n.ledger.BlockStatus[k][i] == ResolvedDQC || n.resolvedBlocks[sn] == ResolvedDQC ||
		n.resolvedBlocks[sn] == ResolvedRQC
}

func (n *Node) pullRecoveryNeededLocked(sn, k, i uint64) bool {
	if n.finishedLocked(sn, k, i) {
		return false
	}
	b := n.pendingBlocks[k][i]
	return !hasRQCPayload(b) && (hasRQCCertificate(b) || n.resolvedBlocks[sn] == UnresolvedRQC)
}

func (n *Node) pullRecoveryCandidates() []string {
	peers := make([]string, 0, len(n.ClusterAddr))
	for peer := range n.ClusterAddr {
		if peer != n.Name {
			peers = append(peers, peer)
		}
	}
	rand.Shuffle(len(peers), func(i, j int) { peers[i], peers[j] = peers[j], peers[i] })
	return peers
}

func (n *Node) cancelPullLocked(sn uint64) {
	if done := n.pullRecoveries[sn]; done != nil {
		close(done)
		delete(n.pullRecoveries, sn)
	}
}

func (n *Node) startPullRecovery(k, i uint64) {
	if n.Trans == nil {
		return
	}
	sn := k*uint64(n.NodeNum) + i
	n.Lock.Lock()
	defer n.Lock.Unlock()
	if n.pullRecoveries[sn] != nil || !n.pullRecoveryNeededLocked(sn, k, i) {
		return
	}
	done := make(chan struct{})
	n.pullRecoveries[sn] = done
	hash := n.rqcDigests[sn]
	go n.runPullRecovery(k, i, hash, done)
}

// Distinct probes never wait on an earlier peer. A successful lookup, an
// intervening CBC delivery or a dummy decision cancels the remaining probes.
func (n *Node) runPullRecovery(k, i uint64, hash []byte, done <-chan struct{}) {
	peers := n.pullRecoveryCandidates()
	timer := time.NewTimer(pullInitialDelay)
	defer timer.Stop()
	for _, peer := range peers {
		select {
		case <-done:
			return
		case <-timer.C:
		}
		go func() {
			select {
			case <-done:
				return
			default:
			}
			n.diagnostics.pullAttempts.Add(1)
			if err := n.sendPullRequest(k, i, hash, peer); err != nil {
				n.Logger.Debug("PULL send failed", "target", peer, "epoch", k, "proposerID", i, "error", err)
			}
		}()
		timer.Reset(pullRetryInterval)
	}
}

// Look only in an existing instance. Reading a cached vote must not create
// another CBC or recreate state for a released slot.
func (n *Node) cachedPayload(sn uint64, proposer string, hash []byte) []byte {
	n.cbcLock.RLock()
	inst := n.cbcInstances[sn/uint64(n.NodeNum)]
	n.cbcLock.RUnlock()
	if inst == nil {
		return nil
	}
	return inst.CachedPayload(proposer, sn, hash)
}

func (n *Node) handlePullRequest(msg *PullRequestMsg) {
	if resp := n.pullReply(msg); resp != nil {
		if err := n.sendPullResponse(resp, msg.Sender); err != nil {
			n.Logger.Debug("PULL reply failed", "target", msg.Sender, "error", err)
		}
	}
}

// An empty digest requests only the certificate. Otherwise a READY voter
// can supply its matching block even if the proposer withheld the RQC.
func (n *Node) pullReply(msg *PullRequestMsg) *PullResponseMsg {
	k, i := msg.Epoch, msg.ProposerID
	if i >= uint64(n.NodeNum) || k >= n.producerEnd() {
		return nil
	}
	sn := k*uint64(n.NodeNum) + i
	reply := &PullResponseMsg{Sender: n.Name, Epoch: k, ProposerID: i, ResponseType: PullResponseRQC, DataHash: msg.DataHash}

	n.Lock.Lock()
	b := n.pendingBlocks[k][i]
	if b == nil {
		b = n.ledger.Blocks[k][i]
	}
	if len(msg.DataHash) == 0 {
		if hasRQCCertificate(b) && len(n.rqcDigests[sn]) > 0 {
			reply.RQC = bytes.Clone(b.RQC)
			reply.DataHash = bytes.Clone(n.rqcDigests[sn])
			n.Lock.Unlock()
			return reply
		}
		if !n.finishedLocked(sn, k, i) {
			if n.certWaiters == nil {
				n.certWaiters = make(map[uint64]map[string]bool)
			}
			if n.certWaiters[sn] == nil {
				n.certWaiters[sn] = map[string]bool{}
			}
			n.certWaiters[sn][msg.Sender] = true
		}
		n.Lock.Unlock()
		return nil
	}
	if len(msg.DataHash) != sha256.Size {
		n.Lock.Unlock()
		return nil
	}
	if hasRQCPayload(b) && bytes.Equal(n.rqcDigests[sn], msg.DataHash) {
		if raw := n.payloads[sn].data; raw != nil {
			n.Lock.Unlock()
			reply.BlockData = bytes.Clone(raw)
			return reply
		}
		snapshot := *b
		n.Lock.Unlock()
		data, err := canonicalProposalData(&snapshot)
		if err != nil {
			return nil
		}
		reply.BlockData = data
		return reply
	}
	archived := b != nil && b.BlockStatus == ResolvedRQC && bytes.Equal(n.rqcDigests[sn], msg.DataHash)
	if !archived {
		// Take the snapshot under the node lock so CBC cannot release the
		// cached value between looking in pendingBlocks and looking in CBC.
		reply.BlockData = n.cachedPayload(sn, n.ClusterName[i], msg.DataHash)
	}
	n.Lock.Unlock()
	if archived {
		reply.BlockData = n.loadArchivedPayload(msg.DataHash)
	}
	if len(reply.BlockData) == 0 {
		return nil
	}
	return reply
}

func (n *Node) handlePullResponse(msg *PullResponseMsg) {
	k, i := msg.Epoch, msg.ProposerID
	if msg.ResponseType != PullResponseRQC || i >= uint64(n.NodeNum) || k >= n.producerEnd() || len(msg.DataHash) != sha256.Size {
		return
	}
	sn := k*uint64(n.NodeNum) + i
	n.Lock.RLock()
	needed := n.pullRecoveryNeededLocked(sn, k, i)
	known := n.rqcDigests[sn]
	n.Lock.RUnlock()
	if !needed {
		return
	}
	if len(known) == 0 {
		if len(msg.RQC) == 0 {
			return
		}
		proposer := n.ClusterName[i]
		if proposer == "" {
			return
		}
		if n.useThresholdCrypto {
			inst := n.getOrCreateCBCInstance(k)
			if err := inst.VerifyCertificate(proposer, sn, msg.DataHash, msg.RQC); err != nil {
				return
			}
		}
		n.installCertificate(cbc.Certificate{Proposer: proposer, DataSN: sn, DataHash: msg.DataHash, FinalSig: msg.RQC}, true)
	}
	if len(msg.BlockData) > 0 {
		n.installPayload(sn, msg.BlockData, msg.DataHash, true)
	}
}
