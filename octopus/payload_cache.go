package octopus

import (
	"bytes"

	"octopus/common/utils"
)

// A validated VAL is not a certificate. The ring holds at most one production
// window of decoded proposals. A collision only costs another decode.
type decodedVAL struct {
	sn        uint64
	block     Block
	canonical []byte
}

// The original bytes are needed for PULL. The exported log commits to the
// normalized proposal, which can differ from a decodable noncanonical input.
type verifiedPayload struct {
	data        []byte
	orderDigest []byte
}

func (n *Node) valIndex(sn uint64) uint64 {
	return sn % (uint64(n.NodeNum) * max(uint64(1), n.producerSpace))
}

// block and canonical have private, immutable backing storage. Publication
// never changes the readiness of an ABA range or releases a pending PULL.
func (n *Node) rememberVALLocked(sn uint64, block *Block, canonical []byte) {
	k, i := sn/uint64(n.NodeNum), sn%uint64(n.NodeNum)
	if n.finishedLocked(sn, k, i) || hasRQCPayload(n.pendingBlocks[k][i]) {
		return
	}
	index := n.valIndex(sn)
	if old, ok := n.decodedVALs[index]; ok && old.sn >= sn {
		return
	}
	n.decodedVALs[index] = decodedVAL{sn: sn, block: *block, canonical: canonical}
}

func (n *Node) forgetVALLocked(sn uint64) {
	index := n.valIndex(sn)
	if entry, ok := n.decodedVALs[index]; ok && entry.sn == sn {
		delete(n.decodedVALs, index)
	}
}

// Both CBC and PULL must match the locally verified (slot, digest, RQC).
// Check the slot before expensive work and recheck it when publishing, since
// CBC, late VAL and recovery replies may arrive concurrently.
func (n *Node) installPayload(sn uint64, data, hash []byte, pulled bool) {
	k, i := sn/uint64(n.NodeNum), sn%uint64(n.NodeNum)
	n.Lock.RLock()
	cached, ok := n.decodedVALs[n.valIndex(sn)]
	needed := n.needsCertifiedPayloadLocked(sn, k, i, hash)
	n.Lock.RUnlock()
	if !needed || len(data) == 0 || !bytes.Equal(utils.GenMsgHashSum(data), hash) {
		return
	}

	var block Block
	var canonical []byte
	matched := true
	if ok && cached.sn == sn && bytes.Equal(cached.canonical, data) {
		block, canonical = cached.block, cached.canonical
	} else {
		if err := decodeProposal(data, &block); err != nil {
			return
		}
		var err error
		canonical, err = canonicalProposalData(&block)
		if err != nil {
			return
		}
		matched = bytes.Equal(canonical, data)
	}
	if owner, known := n.ClusterIndex[block.Proposer]; !known || owner != i || block.ProposerID != i || block.Epoch != k {
		return
	}

	payload := verifiedPayload{data: canonical, orderDigest: bytes.Clone(hash)}
	if !matched {
		// Preserve the existing order hash even for alternate encodings.
		payload = verifiedPayload{data: bytes.Clone(data), orderDigest: utils.GenMsgHashSum(canonical)}
	}
	n.Lock.Lock()
	defer n.Lock.Unlock()
	if !n.needsCertifiedPayloadLocked(sn, k, i, hash) {
		return
	}
	block.RQC = n.pendingBlocks[k][i].RQC
	block.DQC = nil
	block.BlockStatus = UnresolvedRQC
	n.forgetVALLocked(sn)
	n.payloads[sn] = payload
	if pulled {
		n.diagnostics.payloadRecoveries.Add(1)
	}
	n.receiveBlockLocked(k, &block)
}

func (n *Node) needsCertifiedPayloadLocked(sn, k, i uint64, hash []byte) bool {
	slot := n.pendingBlocks[k][i]
	return !n.finishedLocked(sn, k, i) && hasRQCCertificate(slot) && !hasRQCPayload(slot) && bytes.Equal(n.rqcDigests[sn], hash)
}
