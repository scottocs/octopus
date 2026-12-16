package dumbong

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	primitive "github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/sign"
)

type signedProposal struct {
	Block     *Block
	Signature []byte
}

const pullRetryInterval = 150 * time.Millisecond

type recoveryRef struct {
	Producer, Slot uint64
	Digest         []byte
	nextPeer       uint64
	retryAt        time.Time
}
type orderedPayload struct {
	ID   uint64 `json:"id"`
	Hash string `json:"hash"`
}
type decidedVector struct {
	Value   []byte
	Started int64
	Timing  base.AgreementTiming
}

type cachedVote struct {
	Slot          uint64
	Digest, Share []byte
}

type safetyState struct {
	lastVotes     map[uint64]cachedVote
	send          func(string, uint8, interface{}) // optional authenticated-transport test seam; set before execution
	measuredDone  map[string]bool
	barrier       chan struct{}
	barrierOnce   sync.Once
	n             *Node
	dir           string
	storeMu       sync.Mutex
	pending       map[string]signedProposal // broadcastLock
	available     map[string]bool
	voted         map[uint64]uint64
	ownDigests    map[uint64][]byte
	requests      map[string]recoveryRef
	decisions     map[uint64]decidedVector
	orderedHashes map[uint64][]byte
	order         []orderedPayload
	timings       []base.AgreementTiming // measured epochs only, protected by broadcastLock
	ready         chan struct{}
	delivery      chan struct{}
	progress      chan struct{}
	events        chan agreementEvent
	future        map[uint64][]agreementEvent // agreement loop owner
	agreement     *ngAgreement
}

func newSafetyState(n *Node) *safetyState {
	dir, err := os.MkdirTemp("", "dumbong-recovery-")
	if err != nil {
		panic(err)
	}
	return &safetyState{lastVotes: map[uint64]cachedVote{}, measuredDone: map[string]bool{}, barrier: make(chan struct{}), n: n, dir: dir, pending: map[string]signedProposal{}, available: map[string]bool{}, voted: map[uint64]uint64{}, ownDigests: map[uint64][]byte{}, requests: map[string]recoveryRef{}, decisions: map[uint64]decidedVector{}, orderedHashes: map[uint64][]byte{}, ready: make(chan struct{}, 1), delivery: make(chan struct{}, 1), progress: make(chan struct{}, 1), events: make(chan agreementEvent, 8192), future: map[uint64][]agreementEvent{}}
}
func wake(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}
func proposalBytes(b *Block) []byte {
	c := *b
	c.BlockStatus = 0
	c.RQC = nil
	c.DQC = nil
	v, _ := utils.Encode(c)
	return v
}
func proposalHash(b *Block) []byte { return utils.GenMsgHashSum(proposalBytes(b)) }
func broadcastStatement(pid, slot uint64, digest []byte) []byte {
	b, _ := utils.Encode(struct {
		Domain         string
		Producer, Slot uint64
		Digest         []byte
	}{"DumboNG/broadcast/v2", pid, slot, digest})
	return b
}
func authorStatement(b *Block) []byte {
	return authorStatementBytes(proposalBytes(b))
}
func authorStatementBytes(data []byte) []byte {
	return append([]byte("DumboNG/proposal/v2\x00"), data...)
}
func (n *Node) validProposal(p signedProposal, expected []byte) bool {
	b := p.Block
	if b == nil || b.Epoch == 0 || b.ProposerID >= uint64(n.NodeNum) || n.ClusterName[b.ProposerID] != b.Proposer || b.Timestamp <= 0 {
		return false
	}
	if n.rounds < 0 || b.Epoch <= uint64(n.rounds) {
		if len(b.Transactions) != n.BatchSize {
			return false
		}
		for _, tx := range b.Transactions {
			if len(tx) != n.TxSize {
				return false
			}
		}
	} else if len(b.Transactions) != 0 {
		return false
	}
	if b.Epoch == 1 {
		if len(b.PrevDigest) != 0 || len(b.PrevThresholdSig) != 0 {
			return false
		}
	} else if !n.verifyBroadcastQC(b.ProposerID, b.Epoch-1, b.PrevDigest, b.PrevThresholdSig) {
		return false
	}
	// Use one canonical encoding for the selected digest and author signature.
	data := proposalBytes(b)
	if expected != nil && !bytes.Equal(utils.GenMsgHashSum(data), expected) {
		return false
	}
	ok, err := sign.VerifySignEd25519(n.PublicKeyMap[b.Proposer], authorStatementBytes(data), p.Signature)
	return err == nil && ok
}
func (n *Node) verifyBroadcastQC(pid, slot uint64, digest, sig []byte) bool {
	if pid >= uint64(n.NodeNum) || slot == 0 || len(digest) != sha256.Size || len(sig) == 0 {
		return false
	}
	if !n.useThresholdCrypto {
		return true
	}
	ok, err := sign.VerifyTS(n.TsPublicKey, broadcastStatement(pid, slot, digest), sig)
	return err == nil && ok
}
func (s *safetyState) store(p signedProposal) ([]byte, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	digest := proposalHash(p.Block)
	key := hex.EncodeToString(digest)
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	path := filepath.Join(s.dir, key)
	if _, err = os.Stat(path); err == nil {
		return digest, nil
	}
	f, err := os.CreateTemp(s.dir, "writing-")
	if err != nil {
		return nil, err
	}
	name := f.Name()
	defer os.Remove(name)
	// Benchmark recovery archives are retained for peer recovery, not for
	// crash-restart durability. Match the other protocols' no-fsync policy.
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return digest, os.Rename(name, path)
}
func (s *safetyState) load(digest []byte) (signedProposal, bool) {
	if len(digest) != sha256.Size {
		return signedProposal{}, false
	}
	data, err := os.ReadFile(filepath.Join(s.dir, hex.EncodeToString(digest)))
	if err != nil {
		return signedProposal{}, false
	}
	var p signedProposal
	if json.Unmarshal(data, &p) != nil || p.Block == nil || !bytes.Equal(proposalHash(p.Block), digest) {
		return signedProposal{}, false
	}
	return p, true
}
func (n *Node) handleBroadcastProposal(m *BroadcastProposalMsg) {
	if m == nil || m.Block == nil || m.Proposer != m.Block.Proposer || m.Epoch != m.Block.Epoch || !bytes.Equal(m.PrevThresholdSig, m.Block.PrevThresholdSig) {
		return
	}
	n.acceptProposal(signedProposal{m.Block, m.AuthorSignature})
}
func (n *Node) acceptProposal(p signedProposal) {
	if !n.validProposal(p, nil) {
		return
	}
	digest, err := n.safety.store(p)
	if err != nil {
		n.Logger.Error("cannot retain broadcast prefix", "error", err)
		return
	}
	hash := hex.EncodeToString(digest)
	n.broadcastLock.Lock()
	// The block itself is authenticated and archived. Its ancestors may
	// still be missing, which blocks voting but does not require another copy.
	delete(n.safety.requests, hash)
	alreadyAvailable := n.safety.available[hash]
	cached := n.safety.lastVotes[p.Block.ProposerID]
	if !alreadyAvailable {
		n.safety.pending[hash] = p
	}
	n.broadcastLock.Unlock()
	if alreadyAvailable && cached.Slot == p.Block.Epoch && bytes.Equal(cached.Digest, digest) {
		_ = n.sendVoteToProposer(cached.Slot, p.Block.ProposerID, cached.Share)
	}
	n.drainProposals()
}
func (n *Node) drainProposals() {
	type voteJob struct {
		b     *Block
		share []byte
	}
	jobs := []voteJob{}
	n.broadcastLock.Lock()
	for changed := true; changed; {
		changed = false
		for hash, p := range n.safety.pending {
			b := p.Block
			if b.Epoch > 1 && !n.safety.available[hex.EncodeToString(b.PrevDigest)] {
				n.safety.requestLocked(b.ProposerID, b.Epoch-1, b.PrevDigest)
				continue
			}
			// All ancestors are authenticated, certified and retained before any vote.
			n.safety.available[hash] = true
			delete(n.safety.pending, hash)
			n.rememberProposalLocked(p)
			if b.Epoch > 1 {
				current := n.currentCertVector[b.ProposerID]
				if current == nil || current.Current < b.Epoch-1 {
					n.currentCertVector[b.ProposerID] = &CertEntry{b.Epoch - 1, bytes.Clone(b.PrevDigest), bytes.Clone(b.PrevThresholdSig)}
				}
				n.stats.SetBroadcastEndTimeIfAbsent((b.Epoch-1)*uint64(n.NodeNum)+b.ProposerID, time.Now().UnixNano())
			}
			n.stats.SetBroadcastStartTime(b.Epoch*uint64(n.NodeNum)+b.ProposerID, b.Timestamp)
			if b.Epoch > n.safety.voted[b.ProposerID] {
				n.safety.voted[b.ProposerID] = b.Epoch
				hashBytes, _ := hex.DecodeString(hash) // key is the archived proposal digest
				share := n.thresholdSign(broadcastStatement(b.ProposerID, b.Epoch, hashBytes))
				n.safety.lastVotes[b.ProposerID] = cachedVote{b.Epoch, bytes.Clone(hashBytes), bytes.Clone(share)}
				jobs = append(jobs, voteJob{b, share})
			}
			changed = true
		}
	}
	n.broadcastLock.Unlock()
	for _, j := range jobs {
		if err := n.sendVoteToProposer(j.b.Epoch, j.b.ProposerID, j.share); err != nil {
			n.Logger.Debug("vote send failed", "error", err)
		}
	}

	n.checkAndSignalMVBAReady()
	wake(n.safety.delivery)
}
func (n *Node) handleBroadcastVote(m *BroadcastVoteMsg) {
	if m == nil || m.ProposerID != n.Index {
		return
	}
	idx, known := n.ClusterIndex[m.Proposer]
	if !known {
		return
	}
	n.broadcastLock.Lock()
	defer n.broadcastLock.Unlock()
	if n.broadcastCertified[m.Epoch] {
		return
	}
	// Bind every vote to the exact digest saved by broadcastProposal.
	// The decoded payload need not remain resident while votes arrive.
	digest := n.safety.ownDigests[m.Epoch]
	if len(digest) != sha256.Size {
		return
	}
	statement := broadcastStatement(n.Index, m.Epoch, digest)
	if n.useThresholdCrypto {
		ok, err := sign.VerifyTSPartial(n.TsPublicKey, int(idx), statement, m.SigShare)
		if err != nil || !ok {
			return
		}
	} else if len(m.SigShare) == 0 {
		return
	}
	if n.broadcastVotes[m.Epoch] == nil {
		n.broadcastVotes[m.Epoch] = map[uint64]map[string]bool{}
		n.broadcastVoteSigs[m.Epoch] = map[uint64]map[string][]byte{}
	}
	if n.broadcastVotes[m.Epoch][n.Index] == nil {
		n.broadcastVotes[m.Epoch][n.Index] = map[string]bool{}
		n.broadcastVoteSigs[m.Epoch][n.Index] = map[string][]byte{}
	}
	n.broadcastVotes[m.Epoch][n.Index][m.Proposer] = true
	n.broadcastVoteSigs[m.Epoch][n.Index][m.Proposer] = bytes.Clone(m.SigShare)
	if len(n.broadcastVotes[m.Epoch][n.Index]) < n.QuorumNum {
		return
	}
	collector := primitive.NewCommonCoinContainer(n.QuorumNum, n.NodeNum, n.TsPublicKey, n.useThresholdCrypto)
	for from, part := range n.broadcastVoteSigs[m.Epoch][n.Index] {
		collector.AddSignature(from, part)
	}
	sig, err := collector.ReconstructSignatureAndVerify(statement)
	if err != nil {
		return
	}
	if n.thresholdSigs[m.Epoch] == nil {
		n.thresholdSigs[m.Epoch] = map[uint64][]byte{}
	}
	n.thresholdSigs[m.Epoch][n.Index] = sig
	n.broadcastCertified[m.Epoch] = true
	delete(n.broadcastVotes, m.Epoch)
	delete(n.broadcastVoteSigs, m.Epoch)
	if n.voteReady[m.Epoch] == nil {
		n.voteReady[m.Epoch] = make(chan struct{}, 1)
	}
	wake(n.voteReady[m.Epoch])
}
func (n *Node) waitForVoteShares(epoch uint64) {
	n.broadcastLock.Lock()
	if n.voteReady[epoch] == nil {
		n.voteReady[epoch] = make(chan struct{}, 1)
	}
	c := n.voteReady[epoch]
	n.broadcastLock.Unlock()
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	waiting := true
	for waiting {
		select {
		case <-c:
			waiting = false
		case <-n.stopChan:
			waiting = false
		case <-timer.C:
			n.broadcastLock.RLock()
			hash := bytes.Clone(n.safety.ownDigests[epoch])
			n.broadcastLock.RUnlock()
			if p, ok := n.safety.load(hash); ok {
				_ = n.broadcastMessage(&BroadcastProposalMsg{Proposer: n.Name, Epoch: epoch, Block: p.Block, PrevThresholdSig: p.Block.PrevThresholdSig, AuthorSignature: p.Signature}, BroadcastProposalTag)
			}
		}
	}
	n.broadcastLock.Lock()
	delete(n.voteReady, epoch)
	n.broadcastLock.Unlock()
}

// updateCertifiedVector is also used when an authenticated recovery completes.
func (n *Node) updateCertifiedVector(pid, epoch uint64) {
	n.broadcastLock.RLock()
	b := n.recentProposalLocked(pid, epoch).Block
	var previous *Block
	if epoch > 1 {
		previous = n.recentProposalLocked(pid, epoch-1).Block
	}
	n.broadcastLock.RUnlock()
	if b == nil || previous == nil || !bytes.Equal(proposalHash(previous), b.PrevDigest) || !n.verifyBroadcastQC(pid, epoch-1, b.PrevDigest, b.PrevThresholdSig) {
		return
	}
	n.broadcastLock.Lock()
	if old := n.currentCertVector[pid]; old == nil || old.Current < epoch-1 {
		n.currentCertVector[pid] = &CertEntry{epoch - 1, bytes.Clone(b.PrevDigest), bytes.Clone(b.PrevThresholdSig)}
	}
	n.broadcastLock.Unlock()
	n.checkAndSignalMVBAReady()
}
func (n *Node) checkAndSignalMVBAReady() {
	n.broadcastLock.RLock()
	count := 0
	for pid, e := range n.currentCertVector {
		if e != nil && e.Current > n.orderedIndices[pid] {
			count++
		}
	}
	n.broadcastLock.RUnlock()
	if count >= n.QuorumNum {
		wake(n.mvbaReady)
	}
}
func (n *Node) handlePullRequest(m *PullRequestMsg) {
	if m == nil || m.ProposerID >= uint64(n.NodeNum) || len(m.Digest) != sha256.Size {
		return
	}
	p, ok := n.safety.load(m.Digest)
	if !ok || p.Block.ProposerID != m.ProposerID || p.Block.Epoch != m.Epoch {
		return
	}
	_ = n.sendPullResponse(&PullResponseMsg{Sender: n.Name, ProposerID: m.ProposerID, Epoch: m.Epoch, Block: p.Block, AuthorSignature: p.Signature}, m.Sender)
}
func (n *Node) handlePullResponse(m *PullResponseMsg) {
	if m == nil || m.Block == nil || m.Epoch != m.Block.Epoch || m.ProposerID != m.Block.ProposerID {
		return
	}
	key := hex.EncodeToString(proposalHash(m.Block))
	n.broadcastLock.RLock()
	_, requested := n.safety.requests[key]
	n.broadcastLock.RUnlock()
	if requested {
		n.acceptProposal(signedProposal{m.Block, m.AuthorSignature})
	}
}

// requestLocked deduplicates delivery and broadcast gaps under broadcastLock.
func (s *safetyState) requestLocked(pid, slot uint64, digest []byte) {
	key := hex.EncodeToString(digest)
	if _, ok := s.pending[key]; ok || s.available[key] {
		return
	}
	if _, requested := s.requests[key]; requested {
		return
	}
	s.requests[key] = recoveryRef{Producer: pid, Slot: slot, Digest: bytes.Clone(digest), nextPeer: pid}
	wake(s.ready)
}

func (n *Node) requestChain(pid, slot uint64, digest []byte) {
	n.broadcastLock.Lock()
	defer n.broadcastLock.Unlock()
	n.safety.requestLocked(pid, slot, digest)
}

// Each holder returns a full block. Query one peer per digest, beginning
// with the producer, and rotate on retry even if the last peer is silent.
func (s *safetyState) sendDuePulls(now time.Time) {
	n := s.n
	type pull struct {
		to  string
		msg PullRequestMsg
	}
	var jobs []pull
	n.broadcastLock.Lock()
	for key, ref := range s.requests {
		if now.Before(ref.retryAt) {
			continue
		}
		for i := 0; i < n.NodeNum; i++ {
			peer := ref.nextPeer
			ref.nextPeer = (peer + 1) % uint64(n.NodeNum)
			if peer == n.Index || n.FaultyNodes[peer] {
				continue
			}
			ref.retryAt = now.Add(pullRetryInterval)
			s.requests[key] = ref
			msg := PullRequestMsg{Sender: n.Name, ProposerID: ref.Producer, Epoch: ref.Slot, Digest: ref.Digest}
			jobs = append(jobs, pull{n.ClusterName[peer], msg})
			break
		}
	}
	n.broadcastLock.Unlock()
	for _, job := range jobs {
		n.sendAsync(job.to, job.msg, PullRequestTag)
	}
}

func (s *safetyState) recoveryLoop() {
	timer := time.NewTicker(pullRetryInterval)
	defer timer.Stop()
	for {
		select {
		case <-s.n.stopChan:
			return
		case <-s.ready:
		case <-timer.C:
		}
		s.sendDuePulls(time.Now())
	}
}
func (n *Node) validateVector(data []byte, baseline map[uint64]uint64) ([]*CertEntry, bool) {
	var vector []*CertEntry
	if utils.Decode(data, &vector) != nil || len(vector) != n.NodeNum {
		return nil, false
	}
	progress := 0
	for pid, e := range vector {
		if e == nil {
			return nil, false
		}
		if e.Current == 0 {
			if len(e.Digest) != 0 || len(e.ThresholdSig) != 0 {
				return nil, false
			}
			continue
		}
		if !n.verifyBroadcastQC(uint64(pid), e.Current, e.Digest, e.ThresholdSig) {
			return nil, false
		}
		if e.Current > baseline[uint64(pid)] {
			progress++
		}
	}
	return vector, progress >= n.QuorumNum
}
func (n *Node) PrepareWiData(_ uint64) ([]byte, error) {
	n.broadcastLock.RLock()
	v := make([]*CertEntry, n.NodeNum)
	base := map[uint64]uint64{}
	for i := range v {
		pid := uint64(i)
		base[pid] = n.orderedIndices[pid]
		v[i] = &CertEntry{}
		if x := n.currentCertVector[pid]; x != nil {
			v[i] = &CertEntry{x.Current, bytes.Clone(x.Digest), bytes.Clone(x.ThresholdSig)}
		}
	}
	n.broadcastLock.RUnlock()
	data, err := utils.Encode(v)
	if err != nil {
		return nil, err
	}
	if _, ok := n.validateVector(data, base); !ok {
		return nil, fmt.Errorf("not enough certified progress")
	}
	return data, nil
}
func (n *Node) CommitBlocksFromWi(epoch uint64, data []byte) {
	n.commitBlocksFromWi(epoch, data, base.AgreementTiming{})
}

func (n *Node) commitBlocksFromWi(epoch uint64, data []byte, timing base.AgreementTiming) {
	n.broadcastLock.Lock()
	if epoch != n.currentMVBAEpoch {
		n.broadcastLock.Unlock()
		return
	}
	baseline := map[uint64]uint64{}
	for p, v := range n.orderedIndices {
		baseline[p] = v
	}
	n.broadcastLock.Unlock()
	if _, ok := n.validateVector(data, baseline); !ok {
		return
	}
	started := time.Now().UnixNano()
	n.mvbaLock.RLock()
	if x := n.mvbaInstances[epoch]; x != nil && x.AgreementStartTime > 0 {
		started = x.AgreementStartTime
	}
	n.mvbaLock.RUnlock()
	n.broadcastLock.Lock()
	if old, ok := n.safety.decisions[epoch]; !ok {
		n.safety.decisions[epoch] = decidedVector{Value: bytes.Clone(data), Started: started, Timing: timing}
	} else if !bytes.Equal(old.Value, data) {
		n.Logger.Error("conflicting decided vector", "epoch", epoch)
	}
	n.broadcastLock.Unlock()
	wake(n.safety.delivery)
}
func (s *safetyState) deliveryLoop() {
	timer := time.NewTicker(150 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-s.n.stopChan:
			return
		case <-s.delivery:
		case <-timer.C:
		}
		s.tryDeliver()
	}
}

// deliveryProposal checks the exact digest selected by the certificate or
// predecessor link. Never hold broadcastLock during hashing, I/O or verification.
func (s *safetyState) deliveryProposal(pid, slot uint64, digest []byte) (signedProposal, bool) {
	if len(digest) != sha256.Size {
		return signedProposal{}, false
	}
	n := s.n
	n.broadcastLock.RLock()
	p := n.recentProposalLocked(pid, slot)
	n.broadcastLock.RUnlock()
	if p.Block != nil && n.validProposal(p, digest) {
		return p, true
	}
	p, ok := s.load(digest) // load checks the archived block against digest.
	if !ok || p.Block.ProposerID != pid || p.Block.Epoch != slot || !n.validProposal(p, nil) {
		return signedProposal{}, false
	}
	return p, true
}

func (s *safetyState) tryDeliver() bool {
	n := s.n
	n.broadcastLock.RLock()
	epoch := n.currentMVBAEpoch
	d, ok := s.decisions[epoch]
	base := map[uint64]uint64{}
	anchors := map[uint64][]byte{}
	for p, v := range n.orderedIndices {
		base[p] = v
		anchors[p] = bytes.Clone(s.orderedHashes[p])
	}
	n.broadcastLock.RUnlock()
	if !ok {
		return false
	}
	vector, ok := n.validateVector(d.Value, base)
	if !ok {
		return false
	}
	type checkedBlock struct {
		block  *Block
		digest []byte
	}
	blocks := []checkedBlock{}
	for pi, e := range vector {
		pid := uint64(pi)
		if e.Current <= base[pid] {
			continue
		}
		cursor := e.Current
		hash := e.Digest
		row := []checkedBlock{}
		for cursor > base[pid] {
			p, have := s.deliveryProposal(pid, cursor, hash)
			if !have {
				n.requestChain(pid, cursor, hash)
				return false
			}
			b := p.Block
			row = append(row, checkedBlock{b, hash})
			hash = b.PrevDigest
			cursor--
		}
		if base[pid] > 0 && !bytes.Equal(hash, anchors[pid]) {
			return false
		}
		for j := len(row) - 1; j >= 0; j-- {
			blocks = append(blocks, row[j])
		}
	}
	// No partial application: every referenced range has been recovered and
	// checked before exposing any part of this epoch's deterministic output.
	n.broadcastLock.Lock()
	if n.currentMVBAEpoch != epoch {
		n.broadcastLock.Unlock()
		return false
	}
	before := len(s.order)
	for _, checked := range blocks {
		b := checked.block
		id := b.Epoch*uint64(n.NodeNum) + b.ProposerID
		n.stats.SetBroadcastStartTime(id, b.Timestamp)
		n.stats.SetBroadcastEndTimeIfAbsent(id, time.Now().UnixNano())
		n.stats.SetAgreementStartTime(id, d.Started)
		n.commitBlock(b.Epoch, b)
		if len(b.Transactions) > 0 && b.Epoch <= uint64(n.rounds) {
			s.order = append(s.order, orderedPayload{id, hex.EncodeToString(checked.digest)})
		}
	}
	for i, e := range vector {
		pid := uint64(i)
		if e.Current > n.orderedIndices[pid] {
			n.orderedIndices[pid] = e.Current
			s.orderedHashes[pid] = bytes.Clone(e.Digest)
		}
	}
	// Do not count a speculative or drain epoch without measured payloads.
	if !d.Timing.Decided.IsZero() && len(s.order) > before {
		d.Timing.Payloads = uint64(len(s.order) - before)
		s.timings = append(s.timings, d.Timing)
	}
	delete(s.decisions, epoch)
	n.currentMVBAEpoch = epoch + 1
	n.pruneCommittedPayloadsLocked()
	n.broadcastLock.Unlock()
	n.retireMVBAEpoch(epoch)
	wake(s.progress)
	wake(n.mvbaReady)
	if n.stats.HasReachedExpectedBlocks(n.rounds * n.ActiveNodeCount()) {
		n.signalMeasurementDone()
	}
	return true
}
func (n *Node) ExportDetails(dir string) error {
	n.broadcastLock.RLock()
	order := append([]orderedPayload(nil), n.safety.order...)
	timings := append([]base.AgreementTiming(nil), n.safety.timings...)
	n.broadcastLock.RUnlock()
	data, _ := json.Marshal(order)
	sum := sha256.Sum256(data)
	out := map[string]interface{}{"protocol": n.protocolName(), "quorum": n.QuorumNum, "threshold_crypto": n.useThresholdCrypto, "order": order, "ordered_log_hash": hex.EncodeToString(sum[:]), "control_transport": n.agreementTransport.Snapshot()}
	if n.tockowlMode {
		out["agreement"] = "TockOwl Algorithms 1-2; NG composition Section 6"
		out["events"] = n.tockowlCounters()
	} else {
		if err := base.ExportAgreements(dir, n.Name, timings); err != nil {
			return err
		}
		out["agreement_instances"] = len(timings)
	}
	encoded, _ := json.Marshal(out)
	return os.WriteFile(filepath.Join(dir, n.Name+"_protocol.json"), encoded, 0644)
}

func (n *Node) handleMeasurementDone(m MeasurementDoneMsg) {
	pid, known := n.ClusterIndex[m.Sender]
	if !known || n.FaultyNodes[pid] {
		return
	}
	n.broadcastLock.Lock()
	n.safety.measuredDone[m.Sender] = true
	done := len(n.safety.measuredDone) >= n.ActiveNodeCount()
	n.broadcastLock.Unlock()
	if done {
		n.safety.barrierOnce.Do(func() { close(n.safety.barrier) })
	}
}
func (n *Node) CompletionBarrier() <-chan struct{} { return n.safety.barrier }
