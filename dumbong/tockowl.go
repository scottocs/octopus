package dumbong

// This adapter shares the exact NG dissemination, recover-before-deliver path,
// finite-workload tail, authenticated transport and metrics with the local NG
// baseline. Only its agreement state machine is replaced by TockOwl.
import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"time"

	"github.com/scottocs/octopus/sign"
	"github.com/scottocs/octopus/tockowl"
)

type TockOwlMsg struct {
	Sender   string
	Epoch    uint64
	Message  tockowl.Message
	DoneHash string
}
type tockowlState struct {
	engines map[uint64]*tockowl.Engine
	started map[uint64]bool
	done    map[uint64]map[string]string
	retired map[uint64]bool
	future  map[uint64][]TockOwlMsg
	counts  map[string]int64
}

func (n *Node) protocolName() string {
	if n.tockowlMode {
		return "tockowl"
	}
	return "dumbong"
}
func (n *Node) tockowlCounters() map[string]int64 {
	n.tockowlMu.Lock()
	defer n.tockowlMu.Unlock()
	out := map[string]int64{}
	if n.tockowl != nil {
		for k, v := range n.tockowl.counts {
			out[k] = v
		}
	}
	return out
}
func (n *Node) tockCount(k string) { n.tockowlMu.Lock(); n.tockowl.counts[k]++; n.tockowlMu.Unlock() }
func (n *Node) initTockOwl() {
	n.tockowlMu.Lock()
	defer n.tockowlMu.Unlock()
	if n.tockowl == nil {
		n.tockowl = &tockowlState{engines: map[uint64]*tockowl.Engine{}, started: map[uint64]bool{}, done: map[uint64]map[string]string{}, retired: map[uint64]bool{}, future: map[uint64][]TockOwlMsg{}, counts: map[string]int64{}}
	}
}
func (n *Node) enqueueTockOwl(m TockOwlMsg) {
	select {
	case n.safety.events <- agreementEvent{epoch: m.Epoch, message: m}:
	case <-n.stopChan:
	}
}
func (n *Node) tockBroadcast(m TockOwlMsg) {
	tag := TockOwlValueTag
	if m.DoneHash != "" || m.Message.Kind == "coin" || m.Message.Kind == "best" {
		tag = TockOwlControlTag
	}
	_ = n.broadcastMessage(m, tag)
}
func (n *Node) ensureTockOwl(epoch uint64) *tockowl.Engine {
	if e := n.tockowl.engines[epoch]; e != nil {
		return e
	}
	baseline := map[uint64]uint64{}
	n.broadcastLock.RLock()
	for p, v := range n.orderedIndices {
		baseline[p] = v
	}
	n.broadcastLock.RUnlock()
	inst := n.getOrCreateMVBAInstance(epoch)
	n.mvbaLock.Lock()
	inst.AgreementStartTime = time.Now().UnixNano()
	n.mvbaLock.Unlock()
	host := tockowl.Host{
		Send: func(to int, m tockowl.Message) {
			n.sendAsync(n.ClusterName[uint64(to)], TockOwlMsg{Sender: n.Name, Epoch: epoch, Message: m}, TockOwlValueTag)
		},
		Broadcast: func(m tockowl.Message) { n.tockBroadcast(TockOwlMsg{Sender: n.Name, Epoch: epoch, Message: m}) },
		Author:    func(b []byte) []byte { return sign.SignEd25519(n.PrivateKey, b) },
		VerifyAuthor: func(id int, b, s []byte) bool {
			ok, err := sign.VerifySignEd25519(n.PublicKeyMap[n.ClusterName[uint64(id)]], b, s)
			return err == nil && ok
		},
		Sign:          n.thresholdSign,
		VerifyPartial: func(id int, b, s []byte) bool { return n.partialVerify(n.ClusterName[uint64(id)], b, s) },
		Combine: func(parts map[int][]byte, msg []byte) ([]byte, error) {
			ids := []int{}
			for id := range parts {
				ids = append(ids, id)
			}
			sort.Ints(ids)
			shares := [][]byte{}
			for _, id := range ids {
				shares = append(shares, parts[id])
			}
			if !n.useThresholdCrypto {
				return []byte("simulation"), nil
			}
			return sign.AssembleIntactTSPartialSafe(shares, n.TsPublicKey, msg, n.QuorumNum, n.NodeNum)
		},
		Verify: n.thresholdVerify,
		Valid:  func(b []byte) bool { _, ok := n.validateVector(b, baseline); return ok },
		Decide: func(b []byte) {
			n.CommitBlocksFromWi(epoch, b)
			h := sha256.Sum256(b)
			n.tockBroadcast(TockOwlMsg{Sender: n.Name, Epoch: epoch, DoneHash: hex.EncodeToString(h[:])})
		},
		Count: n.tockCount,
	}
	e := tockowl.New(n.NodeNum, n.GetFaultyNum(), int(n.Index), epoch, host)
	n.tockowl.engines[epoch] = e
	return e
}
func (n *Node) applyTockOwl(m TockOwlMsg) {
	n.initTockOwl()
	if n.tockowl.retired[m.Epoch] {
		return
	}
	if _, known := n.ClusterIndex[m.Sender]; !known {
		return
	}
	n.broadcastLock.RLock()
	current := n.currentMVBAEpoch
	n.broadcastLock.RUnlock()
	if m.Epoch > current {
		n.tockowl.future[m.Epoch] = append(n.tockowl.future[m.Epoch], m)
		return
	}
	e := n.tockowl.engines[m.Epoch]
	if e == nil {
		if m.Epoch != current {
			return
		}
		e = n.ensureTockOwl(m.Epoch)
	}
	if m.DoneHash != "" {
		if len(m.DoneHash) != 64 {
			return
		}
		if n.tockowl.done[m.Epoch] == nil {
			n.tockowl.done[m.Epoch] = map[string]string{}
		}
		n.tockowl.done[m.Epoch][m.Sender] = m.DoneHash
	} else {
		e.Receive(int(n.ClusterIndex[m.Sender]), m.Message)
	}
	// Lifecycle only: replicas continue the paper protocol AFTER local output.
	// Cleanup waits for every configured active replica, not a decision quorum;
	// these notices NEVER authorize another replica to decide or deliver.
	if h := e.DecideHash(); h != "" {
		done := 0
		for who, v := range n.tockowl.done[m.Epoch] {
			if !n.FaultyNodes[n.ClusterIndex[who]] && v == h {
				done++
			}
		}
		if done >= n.ActiveNodeCount() {
			e.Stop()
			delete(n.tockowl.engines, m.Epoch)
			delete(n.tockowl.done, m.Epoch)
			n.tockowl.retired[m.Epoch] = true
			n.tockCount("instances_retired")
		}
	}
}
func (n *Node) prepareTockOwl() {
	n.initTockOwl()
	n.broadcastLock.RLock()
	epoch := n.currentMVBAEpoch
	n.broadcastLock.RUnlock()
	if n.tockowl.retired[epoch] {
		return
	}
	e := n.ensureTockOwl(epoch)
	pending := n.tockowl.future[epoch]
	delete(n.tockowl.future, epoch)
	for _, m := range pending {
		n.applyTockOwl(m)
	}
	if n.tockowl.started[epoch] {
		return
	}
	if data, err := n.PrepareWiData(epoch); err == nil {
		n.tockowl.started[epoch] = true
		e.Start(data)
	}
}
func (n *Node) runTockOwl() {
	n.initTockOwl()
	timer := time.NewTicker(100 * time.Millisecond)
	defer timer.Stop()
	recovery := time.NewTicker(500 * time.Millisecond)
	defer recovery.Stop()
	for {
		select {
		case <-n.stopChan:
			return
		case event := <-n.safety.events:
			if m, ok := event.message.(TockOwlMsg); ok {
				n.applyTockOwl(m)
			}
		case <-n.mvbaReady:
		case <-n.safety.progress:
		case <-timer.C:
		case <-recovery.C:
			// GetProposalByHash is independent data recovery (Algorithm 2
			// line 17), not a timeout-based agreement decision.
			for _, engine := range n.tockowl.engines {
				engine.RetryRequests()
			}
		}
		n.prepareTockOwl()
	}
}
