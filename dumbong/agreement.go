package dumbong

// The Dumbo-NG MVBA uses the two-stage SPB and proof-carrying view changes of
// Speeding MVBA, Algorithms 2--5. This state machine is owned by AgreementProcess;
// network handlers only enqueue authenticated events. Epoch delivery is separate.
import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"

	"octopus/broadcast_primitive/le"
	"octopus/broadcast_primitive/pb"
	primitive "octopus/broadcast_primitive/utils"
	"octopus/common/base"
	"octopus/common/utils"
	"octopus/sign"

	"go.dedis.ch/kyber/v3/pairing/bn256"
)

var canonicalElectionProofLen = bn256.NewSuite().G1().PointLen()

type agreementEvent struct {
	epoch, view uint64
	tag         uint8
	message     interface{}
}
type viewProof struct {
	View, Leader    uint64
	Yes             bool
	Coin, Signature []byte
}
type spbInput struct{ Value, Proof []byte }
type ngView struct {
	echoShares                             [2]map[uint64][]byte
	echoSeen                               [2]map[string]bool
	ownSigma                               [2][]byte
	input                                  *spbInput
	values                                 [2]map[uint64]*spbInput
	parts                                  [2]*primitive.CommonCoinContainer
	completed                              [2]bool
	finishes                               map[uint64]*FINISHMsg
	done                                   map[string]bool
	doneSent, coinSent, abandoned, elected bool
	ownCoinShare                           []byte
	coinSenders                            map[string]bool
	coin                                   *primitive.CommonCoinContainer
	coinProof                              []byte
	leader                                 uint64
	prevote                                *PREVOTEMsg
	vote                                   *VOTEMsg
	prevotes                               map[string]*PREVOTEMsg
	votes                                  map[string]*VOTEMsg
	prevoteChecked                         map[string]bool
	prevoteYes                             *PREVOTEMsg
	prevoteNo                              *primitive.CommonCoinContainer
	voteChecked                            map[string]bool
	voteChosenYes                          *VOTEMsg
	voteYesCount                           int
	voteNoCount                            int
	voteYesParts                           *primitive.CommonCoinContainer
	voteNoParts                            *primitive.CommonCoinContainer
	verifiedNoPNSigHash                    [sha256.Size]byte
	hasVerifiedNoPN                        bool
}
type ngAgreement struct {
	epoch, view       uint64
	baseline          map[uint64]uint64
	views             map[uint64]*ngView
	decided           bool
	started, proposed time.Time
}

func (n *Node) agreementStatement(epoch, view, leader uint64, kind string, value []byte) []byte {
	hash := []byte(nil)
	if value != nil {
		h := sha256.Sum256(value)
		hash = h[:]
	}
	data, _ := utils.Encode(struct {
		Domain              string
		Epoch, View, Leader uint64
		Kind                string
		Hash                []byte
	}{"DumboNG/sMVBA/v2", epoch, view, leader, kind, hash})
	return data
}
func (n *Node) thresholdSign(data []byte) []byte {
	if !n.useThresholdCrypto {
		return []byte("simulation")
	}
	return sign.SignTSPartial(n.TsPrivateKey, data)
}
func (n *Node) thresholdVerify(data, sig []byte) bool {
	if len(sig) == 0 {
		return false
	}
	if !n.useThresholdCrypto {
		return true
	}
	ok, err := sign.VerifyTS(n.TsPublicKey, data, sig)
	return err == nil && ok
}
func (n *Node) partialVerify(sender string, data, sig []byte) bool {
	idx, ok := n.ClusterIndex[sender]
	if !ok || len(sig) == 0 {
		return false
	}
	if !n.useThresholdCrypto {
		return true
	}
	ok, err := sign.VerifyTSPartial(n.TsPublicKey, int(idx), data, sig)
	return err == nil && ok
}
func (n *Node) collector() *primitive.CommonCoinContainer {
	return primitive.NewCommonCoinContainer(n.QuorumNum, n.NodeNum, n.TsPublicKey, n.useThresholdCrypto)
}
func (a *ngAgreement) at(n *Node, view uint64) *ngView {
	v := a.views[view]
	if v == nil {
		v = &ngView{
			finishes:       map[uint64]*FINISHMsg{},
			done:           map[string]bool{},
			coinSenders:    map[string]bool{},
			coin:           n.collector(),
			prevotes:       map[string]*PREVOTEMsg{},
			votes:          map[string]*VOTEMsg{},
			prevoteChecked: map[string]bool{},
			prevoteNo:      n.collector(),
			voteChecked:    map[string]bool{},
			voteYesParts:   n.collector(),
			voteNoParts:    n.collector(),
		}
		for i := 0; i < 2; i++ {
			v.values[i] = map[uint64]*spbInput{}
			v.echoShares[i] = map[uint64][]byte{}
			v.echoSeen[i] = map[string]bool{}
			v.parts[i] = n.collector()
		}
		a.views[view] = v
	}
	return v
}
func (n *Node) elected(epoch, view uint64, proof []byte) (uint64, bool) {
	if n.useThresholdCrypto && len(proof) != canonicalElectionProofLen {
		return 0, false
	}
	if !n.thresholdVerify(n.agreementStatement(epoch, view, 0, "election", nil), proof) {
		return 0, false
	}
	h := sha256.Sum256(proof)
	return binary.BigEndian.Uint64(h[:8]) % uint64(n.NodeNum), true
}
func (n *Node) validViewProof(a *ngAgreement, view uint64, value, encoded []byte) bool {
	if _, ok := n.validateVector(value, a.baseline); !ok {
		return false
	}
	var proof []viewProof
	if len(encoded) > 0 && utils.Decode(encoded, &proof) != nil {
		return false
	}
	if view == 0 {
		return len(proof) == 0
	}
	if len(proof) == 0 || uint64(len(proof)) > view {
		return false
	}
	first := proof[0].View
	if first > 0 && !proof[0].Yes {
		return false
	}
	if first+uint64(len(proof)) != view {
		return false
	}
	for i, p := range proof {
		if p.View != first+uint64(i) || p.Leader >= uint64(n.NodeNum) || p.Yes && i != 0 {
			return false
		}
		leader, ok := n.elected(a.epoch, p.View, p.Coin)
		if !ok || leader != p.Leader {
			return false
		}
		kind := "unlocked"
		var val []byte
		if p.Yes {
			kind = "pb1"
			val = value
		}
		if !n.thresholdVerify(n.agreementStatement(a.epoch, p.View, p.Leader, kind, val), p.Signature) {
			return false
		}
	}
	return true
}
func (n *Node) enqueueAgreement(e agreementEvent) {
	if n.isMVBARetired(e.epoch) {
		return
	}
	select {
	case n.safety.events <- e:
	case <-n.stopChan:
	}
}
func (n *Node) parsePB(m *pb.VALMsg, stage int) (uint64, uint64, bool) {
	var epoch, view uint64
	var proposer string
	if _, err := fmt.Sscanf(m.Pbname, "DumboNG-r%d-v%d-smvba-pb"+fmt.Sprint(stage)+"-%s", &epoch, &view, &proposer); err != nil {
		return 0, 0, false
	}
	pid, known := n.ClusterIndex[m.Proposer]
	expected := fmt.Sprintf("DumboNG-r%d-v%d-smvba-pb%d-%s", epoch, view, stage, m.Proposer)
	return epoch, view, known && proposer == m.Proposer && m.Pbname == expected && m.DataSN == epoch*uint64(n.NodeNum)+pid
}
func (n *Node) HandleSMVBAPB1Val(m *pb.VALMsg) {
	if m != nil {
		e, v, ok := n.parsePB(m, 1)
		if ok {
			n.enqueueAgreement(agreementEvent{e, v, SMVBA_PB1_VALTag, *m})
		}
	}
}
func (n *Node) HandleSMVBAPB2Val(m *pb.VALMsg) {
	if m != nil {
		e, v, ok := n.parsePB(m, 2)
		if ok {
			n.enqueueAgreement(agreementEvent{e, v, SMVBA_PB2_VALTag, *m})
		}
	}
}
func (n *Node) enqueueEcho(m *pb.ECHOMsg, stage int, tag uint8) {
	if m == nil {
		return
	}
	val := pb.VALMsg{Pbname: m.Pbname, Proposer: m.Proposer, DataSN: m.DataSN}
	e, v, ok := n.parsePB(&val, stage)
	if ok && m.Proposer == n.Name {
		n.enqueueAgreement(agreementEvent{e, v, tag, *m})
	}
}
func (n *Node) HandleSMVBAPB1Echo(m *pb.ECHOMsg) { n.enqueueEcho(m, 1, SMVBA_PB1_ECHOTag) }
func (n *Node) HandleSMVBAPB2Echo(m *pb.ECHOMsg) { n.enqueueEcho(m, 2, SMVBA_PB2_ECHOTag) }
func (n *Node) HandleLEShareMsg(m *le.SHAREMsg) {
	if m == nil {
		return
	}
	var e, v uint64
	if _, err := fmt.Sscanf(m.Lename, "DumboNG-r%d-v%d-smvba-le-", &e, &v); err != nil {
		return
	}
	if m.Lename != fmt.Sprintf("DumboNG-r%d-v%d-smvba-le-%s", e, v, m.Sender) || m.InstanceID != v {
		return
	}
	n.enqueueAgreement(agreementEvent{e, v, SMVBA_LE_SHARETag, *m})
}
func (n *Node) handleFinishMsg(m *FINISHMsg) {
	if m != nil {
		n.enqueueAgreement(agreementEvent{m.ID, m.View, SMVBA_FINISHTag, *m})
	}
}
func (n *Node) handleDoneMsg(m *DONEMsg) {
	if m != nil {
		n.enqueueAgreement(agreementEvent{m.ID, m.View, SMVBA_DONETag, *m})
	}
}
func (n *Node) handlePreVoteMsg(m *PREVOTEMsg) {
	if m != nil {
		n.enqueueAgreement(agreementEvent{m.ID, m.View, SMVBA_PREVOTETag, *m})
	}
}
func (n *Node) handleVoteMsg(m *VOTEMsg) {
	if m != nil {
		n.enqueueAgreement(agreementEvent{m.ID, m.View, SMVBA_VOTETag, *m})
	}
}
func (n *Node) handleHaltMsg(m *HALTMsg) {
	if m != nil {
		n.enqueueAgreement(agreementEvent{m.ID, m.View, SMVBA_HALTTag, *m})
	}
}

func (n *Node) runAgreement() {
	timer := time.NewTicker(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-n.stopChan:
			return
		case e := <-n.safety.events:
			n.applyAgreement(e)
		case <-n.mvbaReady:
			n.prepareAgreement()
		case <-n.safety.progress:
			n.prepareAgreement()
		case <-timer.C:
			n.retransmitAgreement()
		}
		n.prepareAgreement()
	}
}
func (n *Node) ensureAgreement() *ngAgreement {
	n.broadcastLock.RLock()
	epoch := n.currentMVBAEpoch
	base := map[uint64]uint64{}
	for p, v := range n.orderedIndices {
		base[p] = v
	}
	n.broadcastLock.RUnlock()
	if a := n.safety.agreement; a != nil && a.epoch == epoch {
		return a
	}
	a := &ngAgreement{epoch: epoch, baseline: base, views: map[uint64]*ngView{}, started: time.Now()}
	n.safety.agreement = a
	inst := n.getOrCreateMVBAInstance(epoch)
	if inst != nil {
		n.mvbaLock.Lock()
		inst.AgreementStartTime = a.started.UnixNano()
		n.mvbaLock.Unlock()
	}
	pending := n.safety.future[epoch]
	delete(n.safety.future, epoch)
	for _, e := range pending {
		n.applyAgreement(e)
	}
	return a
}
func (n *Node) prepareAgreement() {
	a := n.ensureAgreement()
	if a.decided {
		return
	}
	v := a.at(n, a.view)
	if v.input == nil && a.view == 0 {
		data, err := n.PrepareWiData(a.epoch)
		if err == nil {
			n.proposeAgreement(a, 0, data, nil)
		}
	}
	n.driveAgreement(a)
}
func (n *Node) proposeAgreement(a *ngAgreement, view uint64, value, proof []byte) {
	if a.decided || !n.validViewProof(a, view, value, proof) {
		return
	}
	v := a.at(n, view)
	if v.input != nil {
		return
	}
	// Keep the first accepted input across view changes. A replica may
	// learn a decision from HALT without ever proposing locally.
	if a.proposed.IsZero() {
		a.proposed = time.Now()
	}
	v.input = &spbInput{bytes.Clone(value), bytes.Clone(proof)}
	m := pb.VALMsg{Pbname: fmt.Sprintf("DumboNG-r%d-v%d-smvba-pb1-%s", a.epoch, view, n.Name), Proposer: n.Name, DataSN: a.epoch*uint64(n.NodeNum) + n.Index, Data: value, Proof: proof}
	_ = n.broadcastMessage(m, SMVBA_PB1_VALTag)
}
func (n *Node) applyAgreement(e agreementEvent) {
	n.broadcastLock.RLock()
	current := n.currentMVBAEpoch
	n.broadcastLock.RUnlock()
	if e.epoch < current {
		return
	}
	if e.epoch > current {
		n.safety.future[e.epoch] = append(n.safety.future[e.epoch], e)
		return
	}
	a := n.ensureAgreement()
	if e.epoch < a.epoch {
		return
	}
	if e.epoch > a.epoch {
		n.safety.future[e.epoch] = append(n.safety.future[e.epoch], e)
		return
	}
	if a.decided {
		return
	}
	v := a.at(n, e.view)
	switch m := e.message.(type) {
	case pb.VALMsg:
		if e.view < a.view || v.abandoned {
			return
		}
		stage := 0
		if e.tag == SMVBA_PB2_VALTag {
			stage = 1
		}
		pid, known := n.ClusterIndex[m.Proposer]
		if !known {
			return
		}
		// Deduplicate before expensive proof/vector verification: a previously
		// accepted (view, stage, pid) entry is immutable, so an identical retransmit
		// can safely reuse the cached echo share without re-running pairings.
		if old := v.values[stage][pid]; old != nil {
			if bytes.Equal(old.Value, m.Data) {
				echo := pb.ECHOMsg{Pbname: m.Pbname, Sender: n.Name, Proposer: m.Proposer, DataSN: m.DataSN, ShareSig: v.echoShares[stage][pid]}
				n.sendAsync(m.Proposer, echo, map[int]uint8{0: SMVBA_PB1_ECHOTag, 1: SMVBA_PB2_ECHOTag}[stage])
			}
			return
		}
		if stage == 0 {
			if !n.validViewProof(a, e.view, m.Data, m.Proof) {
				return
			}
		} else {
			if _, ok := n.validateVector(m.Data, a.baseline); !ok || !n.thresholdVerify(n.agreementStatement(a.epoch, e.view, pid, "pb1", m.Data), m.Proof) {
				return
			}
		}
		v.values[stage][pid] = &spbInput{bytes.Clone(m.Data), bytes.Clone(m.Proof)}
		echo := pb.ECHOMsg{Pbname: m.Pbname, Sender: n.Name, Proposer: m.Proposer, DataSN: m.DataSN, ShareSig: n.thresholdSign(n.agreementStatement(a.epoch, e.view, pid, fmt.Sprintf("pb%d", stage+1), m.Data))}
		v.echoShares[stage][pid] = bytes.Clone(echo.ShareSig)
		n.sendAsync(m.Proposer, echo, map[int]uint8{0: SMVBA_PB1_ECHOTag, 1: SMVBA_PB2_ECHOTag}[stage])
		if stage == 0 && e.view > a.view {
			a.at(n, a.view).abandoned = true
			a.view = e.view
			n.proposeAgreement(a, e.view, m.Data, m.Proof)
		}
	case pb.ECHOMsg:
		if e.view < a.view || v.abandoned || v.input == nil {
			return
		}
		stage := 0
		if e.tag == SMVBA_PB2_ECHOTag {
			stage = 1
		}
		if v.completed[stage] || v.echoSeen[stage][m.Sender] {
			return
		}
		statement := n.agreementStatement(a.epoch, e.view, n.Index, fmt.Sprintf("pb%d", stage+1), v.input.Value)
		if !n.partialVerify(m.Sender, statement, m.ShareSig) {
			return
		}
		v.echoSeen[stage][m.Sender] = true
		v.parts[stage].AddSignature(m.Sender, m.ShareSig)
		if !v.parts[stage].HasQuorum() {
			return
		}
		sigma, err := v.parts[stage].ReconstructSignatureAndVerify(statement)
		if err != nil {
			return
		}
		v.completed[stage] = true
		v.ownSigma[stage] = bytes.Clone(sigma)
		if stage == 0 {
			msg := pb.VALMsg{Pbname: fmt.Sprintf("DumboNG-r%d-v%d-smvba-pb2-%s", a.epoch, e.view, n.Name), Proposer: n.Name, DataSN: a.epoch*uint64(n.NodeNum) + n.Index, Data: v.input.Value, Proof: sigma}
			_ = n.broadcastMessage(msg, SMVBA_PB2_VALTag)
		} else {
			_ = n.broadcastFinishMsg(&FINISHMsg{Proposer: n.Name, ID: a.epoch, View: e.view, V: v.input.Value, Sigma: sigma})
		}
	case FINISHMsg:
		if e.view < a.view {
			return
		}
		pid, known := n.ClusterIndex[m.Proposer]
		if !known || v.finishes[pid] != nil {
			return
		}
		if _, ok := n.validateVector(m.V, a.baseline); !ok || !n.thresholdVerify(n.agreementStatement(a.epoch, e.view, pid, "pb2", m.V), m.Sigma) {
			return
		}
		v.finishes[pid] = &m
	case DONEMsg:
		if e.view < a.view {
			return
		}
		if _, known := n.ClusterIndex[m.Proposer]; !known || v.done[m.Proposer] {
			return
		}
		v.done[m.Proposer] = true
	case le.SHAREMsg:
		if e.view < a.view || v.elected || v.coin.HasQuorum() || v.coinSenders[m.Sender] {
			return
		}
		statement := n.agreementStatement(a.epoch, e.view, 0, "election", nil)
		if !n.partialVerify(m.Sender, statement, m.PartialSig) {
			return
		}
		v.coinSenders[m.Sender] = true
		v.coin.AddSignature(m.Sender, m.PartialSig)
	case PREVOTEMsg:
		if e.view < a.view {
			return
		}
		if _, known := n.ClusterIndex[m.Proposer]; !known {
			return
		}
		if _, exists := v.prevotes[m.Proposer]; !exists {
			v.prevotes[m.Proposer] = &m
		}
	case VOTEMsg:
		if e.view < a.view {
			return
		}
		if _, known := n.ClusterIndex[m.Proposer]; !known {
			return
		}
		if _, exists := v.votes[m.Proposer]; !exists {
			v.votes[m.Proposer] = &m
		}
	case HALTMsg:
		leader, ok := n.elected(a.epoch, e.view, m.Election)
		if !ok || leader != m.Leader {
			return
		}
		if _, ok := n.validateVector(m.V, a.baseline); !ok || !n.thresholdVerify(n.agreementStatement(a.epoch, e.view, m.Leader, "pb2", m.V), m.Sigma2) {
			return
		}
		n.decideAgreement(a, &m)
		return
	}
	n.driveAgreement(a)
}
func (n *Node) driveAgreement(a *ngAgreement) {
	if a.decided {
		return
	}
	v := a.at(n, a.view)
	e, view := a.epoch, a.view
	if !v.doneSent && (len(v.finishes) >= n.QuorumNum || len(v.done) >= n.GetFaultyNum()+1) {
		v.doneSent = true
		v.done[n.Name] = true
		_ = n.broadcastDoneMsg(&DONEMsg{Proposer: n.Name, ID: e, View: view})
		if !v.coinSent {
			v.coinSent = true
			share := n.thresholdSign(n.agreementStatement(e, view, 0, "election", nil))
			v.ownCoinShare = bytes.Clone(share)
			_ = n.broadcastMessage(le.SHAREMsg{Lename: fmt.Sprintf("DumboNG-r%d-v%d-smvba-le-%s", e, view, n.Name), Sender: n.Name, InstanceID: view, PartialSig: share}, SMVBA_LE_SHARETag)
		}
	}
	if len(v.done) >= n.QuorumNum {
		v.abandoned = true
	}
	if len(v.done) < n.QuorumNum || !v.coin.HasQuorum() {
		return
	}
	if !v.elected {
		coin, err := v.coin.ReconstructSignatureAndVerify(n.agreementStatement(e, view, 0, "election", nil))
		if err != nil {
			return
		}
		leader, ok := n.elected(e, view, coin)
		if !ok {
			return
		}
		v.elected = true
		v.leader = leader
		v.coinProof = coin
		v.abandoned = true
	}
	if fin := v.finishes[v.leader]; fin != nil {
		n.decideAgreement(a, &HALTMsg{Proposer: n.Name, ID: e, View: view, Leader: v.leader, V: fin.V, Sigma2: fin.Sigma, Election: v.coinProof})
		return
	}
	if v.prevote == nil {
		m := &PREVOTEMsg{Proposer: n.Name, ID: e, View: view, Leader: v.leader}
		if locked := v.values[1][v.leader]; locked != nil {
			m.Yes = true
			m.V = locked.Value
			m.Sigma = locked.Proof
		} else {
			m.NoShare = n.thresholdSign(n.agreementStatement(e, view, v.leader, "prevote-no", nil))
		}
		v.prevote = m
		_ = n.broadcastPreVoteMsg(m)
	}
	if v.vote == nil {
		var prevoteNoStmt []byte
		for from, m := range v.prevotes {
			if v.prevoteChecked[from] {
				continue
			}
			v.prevoteChecked[from] = true
			if m.Leader != v.leader {
				continue
			}
			if m.Yes {
				if v.prevoteYes != nil {
					continue
				}
				if _, ok := n.validateVector(m.V, a.baseline); ok && n.thresholdVerify(n.agreementStatement(e, view, v.leader, "pb1", m.V), m.Sigma) {
					v.prevoteYes = m
				}
			} else if !v.prevoteNo.HasQuorum() {
				if prevoteNoStmt == nil {
					prevoteNoStmt = n.agreementStatement(e, view, v.leader, "prevote-no", nil)
				}
				if n.partialVerify(from, prevoteNoStmt, m.NoShare) {
					v.prevoteNo.AddSignature(from, m.NoShare)
				}
			}
		}
		if v.prevoteYes != nil {
			v.vote = &VOTEMsg{Proposer: n.Name, ID: e, View: view, Leader: v.leader, Yes: true, V: v.prevoteYes.V, Sigma1: v.prevoteYes.Sigma, Stage2Share: n.thresholdSign(n.agreementStatement(e, view, v.leader, "pb2", v.prevoteYes.V))}
		}
		if v.vote == nil && v.prevoteNo.HasQuorum() {
			sigma, err := v.prevoteNo.ReconstructSignatureAndVerify(n.agreementStatement(e, view, v.leader, "prevote-no", nil))
			if err == nil {
				v.vote = &VOTEMsg{Proposer: n.Name, ID: e, View: view, Leader: v.leader, SigmaPN: sigma, UnlockedShare: n.thresholdSign(n.agreementStatement(e, view, v.leader, "unlocked", nil))}
			}
		}
		if v.vote != nil {
			if v.input == nil && v.prevoteYes != nil {
				v.input = &spbInput{Value: v.prevoteYes.V}
			}
			_ = n.broadcastVoteMsg(v.vote)
		}
	}
	var prevoteNoStmt, unlockedStmt []byte
	for from, m := range v.votes {
		if v.voteChecked[from] {
			continue
		}
		v.voteChecked[from] = true
		if m.Leader != v.leader {
			continue
		}
		if m.Yes {
			valOK := v.voteChosenYes != nil && bytes.Equal(v.voteChosenYes.V, m.V) && bytes.Equal(v.voteChosenYes.Sigma1, m.Sigma1)
			if !valOK {
				_, ok := n.validateVector(m.V, a.baseline)
				valOK = ok && n.thresholdVerify(n.agreementStatement(e, view, v.leader, "pb1", m.V), m.Sigma1)
			}
			if valOK && n.partialVerify(from, n.agreementStatement(e, view, v.leader, "pb2", m.V), m.Stage2Share) {
				v.voteChosenYes = m
				v.voteYesCount++
				v.voteYesParts.AddSignature(from, m.Stage2Share)
			}
		} else {
			pnHash := sha256.Sum256(m.SigmaPN)
			pnOK := v.hasVerifiedNoPN && pnHash == v.verifiedNoPNSigHash
			if !pnOK {
				if prevoteNoStmt == nil {
					prevoteNoStmt = n.agreementStatement(e, view, v.leader, "prevote-no", nil)
				}
				pnOK = n.thresholdVerify(prevoteNoStmt, m.SigmaPN)
				if pnOK {
					v.verifiedNoPNSigHash = pnHash
					v.hasVerifiedNoPN = true
				}
			}
			if pnOK {
				if unlockedStmt == nil {
					unlockedStmt = n.agreementStatement(e, view, v.leader, "unlocked", nil)
				}
				if n.partialVerify(from, unlockedStmt, m.UnlockedShare) {
					v.voteNoCount++
					v.voteNoParts.AddSignature(from, m.UnlockedShare)
				}
			}
		}
	}
	if v.voteYesCount >= n.QuorumNum && v.voteChosenYes != nil {
		sig, err := v.voteYesParts.ReconstructSignatureAndVerify(n.agreementStatement(e, view, v.leader, "pb2", v.voteChosenYes.V))
		if err == nil {
			n.decideAgreement(a, &HALTMsg{Proposer: n.Name, ID: e, View: view, Leader: v.leader, V: v.voteChosenYes.V, Sigma2: sig, Election: v.coinProof})
		}
		return
	}
	if v.voteYesCount+v.voteNoCount < n.QuorumNum {
		return
	}
	var proof []viewProof
	var value []byte
	if v.voteChosenYes != nil {
		proof = []viewProof{{View: view, Leader: v.leader, Yes: true, Coin: v.coinProof, Signature: v.voteChosenYes.Sigma1}}
		value = v.voteChosenYes.V
	} else {
		if v.input == nil {
			return
		}
		sig, err := v.voteNoParts.ReconstructSignatureAndVerify(n.agreementStatement(e, view, v.leader, "unlocked", nil))
		if err != nil {
			return
		}
		if len(v.input.Proof) > 0 && utils.Decode(v.input.Proof, &proof) != nil {
			return
		}
		proof = append(proof, viewProof{View: view, Leader: v.leader, Coin: v.coinProof, Signature: sig})
		value = v.input.Value
	}
	encoded, _ := utils.Encode(proof)
	a.view++
	n.proposeAgreement(a, a.view, value, encoded)
}
func (n *Node) decideAgreement(a *ngAgreement, m *HALTMsg) {
	if a.decided {
		return
	}
	a.decided = true
	timing := base.AgreementTiming{Kind: "mvba", Start: a.epoch, End: a.epoch, View: m.View,
		Entered: a.started, Proposed: a.proposed, Decided: time.Now()}
	m.Proposer = n.Name
	_ = n.broadcastHaltMsg(m)
	n.commitBlocksFromWi(a.epoch, m.V, timing)
}
func (n *Node) retransmitAgreement() {
	a := n.safety.agreement
	if a == nil {
		return
	}
	if a.decided {
		wake(n.safety.delivery)
		return
	}
	v := a.at(n, a.view)
	if v.input != nil && !v.abandoned {
		m := pb.VALMsg{Pbname: fmt.Sprintf("DumboNG-r%d-v%d-smvba-pb1-%s", a.epoch, a.view, n.Name), Proposer: n.Name, DataSN: a.epoch*uint64(n.NodeNum) + n.Index, Data: v.input.Value, Proof: v.input.Proof}
		_ = n.broadcastMessage(m, SMVBA_PB1_VALTag)
	}
	if v.input != nil && len(v.ownSigma[0]) > 0 && !v.abandoned {
		_ = n.broadcastMessage(pb.VALMsg{Pbname: fmt.Sprintf("DumboNG-r%d-v%d-smvba-pb2-%s", a.epoch, a.view, n.Name), Proposer: n.Name, DataSN: a.epoch*uint64(n.NodeNum) + n.Index, Data: v.input.Value, Proof: v.ownSigma[0]}, SMVBA_PB2_VALTag)
	}
	if v.input != nil && len(v.ownSigma[1]) > 0 {
		_ = n.broadcastFinishMsg(&FINISHMsg{Proposer: n.Name, ID: a.epoch, View: a.view, V: v.input.Value, Sigma: v.ownSigma[1]})
	}
	if v.doneSent {
		_ = n.broadcastDoneMsg(&DONEMsg{Proposer: n.Name, ID: a.epoch, View: a.view})
	}
	if v.coinSent && len(v.ownCoinShare) > 0 {
		_ = n.broadcastMessage(le.SHAREMsg{Lename: fmt.Sprintf("DumboNG-r%d-v%d-smvba-le-%s", a.epoch, a.view, n.Name), Sender: n.Name, InstanceID: a.view, PartialSig: v.ownCoinShare}, SMVBA_LE_SHARETag)
	}
	if v.prevote != nil {
		_ = n.broadcastPreVoteMsg(v.prevote)
	}
	if v.vote != nil {
		_ = n.broadcastVoteMsg(v.vote)
	}
}
