package aba

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/share"
)

// Cobalt ABA (From PACE 2022):
// 	upon event propose(v_i )
// 		if r = 0, est_0 ← v_i
// 	round r
// 		bin_values_r ← ∅
// 		broadcast bval_r(est_r)
// 		upon receiving bval_r(v) from f + 1 replicas
// 			if bval_r(v) has not been sent, broadcast bval_r(v)
// 		upon receiving bval_r(v) from n − f replicas
// 			bin_values_r ← bin_values_r ∪ {v}
// 		wait until bin_values_r ≠ ∅
// 			broadcast aux_r(v) where v ∈ bin_values_r
// 		upon receiving n − f aux_r() such that the set of values carried by these messages, vals, is a subset of bin_values_r
// 			broadcast conf_r(vals)
// 		upon receiving n − f conf_r() such that the set of values carried by these messages, vals, is a subset of bin_values_r
// 			s ← coin_r
// 			if vals = {b}
// 				est_r+1 ← b
// 				if b = s, decide(b)
// 			else est_r+1 ← s
// 		r ← r + 1

// AbaMsgType maps message names to numeric tags for the transport layer.
type AbaMsgType map[string]uint8

// AsynchronousBinaryAgreement implements the ABA protocol with a TBLS-based common coin.
type AsynchronousBinaryAgreement struct {
	// identity / networking
	name         string
	abaName      string
	addrWithPort string
	clusterAddr  map[string]string // name -> addr
	clusterPort  map[string]int    // name -> port
	connPool     *conn.NetworkTransport
	msgTypes     AbaMsgType

	// params
	n int
	f int
	t int // threshold for TS: typically n-f (n=3f+1)

	// crypto control
	useThresholdCrypto bool

	// keys
	edPriv ed25519.PrivateKey
	tsPub  *share.PubPoly
	tsPriv *share.PriShare

	// state
	lock sync.Mutex

	// decision channel emits instance-scoped decisions
	decideCh      chan Decision
	requestFinish func(bool) // optional external FINISH protocol, set before processing messages

	// per-instance core state
	round        map[ABAInstanceID]uint64
	est          map[ABAInstanceID]bool
	decided      map[ABAInstanceID]bool
	released     map[ABAInstanceID]bool
	decisionOnce map[ABAInstanceID]*sync.Once
	proposedAt   map[ABAInstanceID]time.Time

	// fast path: input unanimity
	initFrom    map[ABAInstanceID]map[string]bool // inst -> sender -> value (input)
	initValues  map[ABAInstanceID]map[bool]int    // inst -> value -> count
	initSent    map[ABAInstanceID]bool            // inst -> whether we sent INIT
	finishFrom  map[ABAInstanceID]map[string]bool // inst -> sender -> FINISH value
	finishSent  map[ABAInstanceID]bool            // inst -> whether we sent FINISH
	finishValue map[ABAInstanceID]bool            // inst -> the value we finished with
	fastDecided map[ABAInstanceID]bool            // inst -> whether we decided via fast path

	// BVAL tracking: inst -> round -> value -> sender set; and whether we sent BVAL(value)
	bvalFrom  map[ABAInstanceID]map[uint64]map[bool]map[string]bool
	bvalSent  map[ABAInstanceID]map[uint64]map[bool]bool
	binValues map[ABAInstanceID]map[uint64]map[bool]bool

	// AUX tracking: inst -> round -> sender set; and sentAUX flag; and values received (subset of binValues)
	auxFromSender map[ABAInstanceID]map[uint64]map[string]bool
	auxValues     map[ABAInstanceID]map[uint64]map[bool]bool
	auxSent       map[ABAInstanceID]map[uint64]bool
	pendingAUX    map[ABAInstanceID]map[uint64]map[string]AUXMsg

	// CONF tracking: inst -> round -> sender set; union of values across valid CONF; and sentCONF flag
	confFromSender map[ABAInstanceID]map[uint64]map[string]bool
	confValues     map[ABAInstanceID]map[uint64]map[bool]bool
	confSent       map[ABAInstanceID]map[uint64]bool
	pendingCONF    map[ABAInstanceID]map[uint64]map[string]CONFMsg

	// COIN tracking: inst -> round -> container/bit
	coinContainer map[ABAInstanceID]map[uint64]*utils.CommonCoinContainer
	coinBit       map[ABAInstanceID]map[uint64]byte // 0 or 1; only valid when coinReady[inst][round]==true
	coinReady     map[ABAInstanceID]map[uint64]bool

	coinShareSent                                          map[ABAInstanceID]map[uint64]bool
	coinShareAttempts, coinSharesSent, coinShareDuplicates uint64
	customBroadcast                                        func(uint8, interface{}) error
	logger                                                 hclog.Logger
}

// REVIEW - ABA quorum number (n - f)
func (a *AsynchronousBinaryAgreement) quorum() int { return a.n - a.f }

// Decision is local to this process. A remote input can lead to a decision
// before the local replica proposes, leaving ProposedAt zero.
type Decision struct {
	Start                 uint64
	End                   uint64
	Value                 bool
	ProposedAt, DecidedAt time.Time
}

// ABAInstanceID identifies an ABA instance by its [start, end] block range.
type ABAInstanceID struct{ Start, End uint64 }

// NewABA creates an ABA instance.
func NewABA(
	name, abaName, addrWithPort string,
	clusterAddr map[string]string,
	clusterPort map[string]int,
	connPool *conn.NetworkTransport,
	msgTypes AbaMsgType,
	f, n, t, logLevel int,
	edPriv ed25519.PrivateKey,
	tsPub *share.PubPoly,
	tsPriv *share.PriShare,
	useThresholdCrypto bool,
) *AsynchronousBinaryAgreement {
	return &AsynchronousBinaryAgreement{
		name:         name,
		abaName:      abaName,
		addrWithPort: addrWithPort,
		clusterAddr:  clusterAddr,
		clusterPort:  clusterPort,
		connPool:     connPool,
		msgTypes:     msgTypes,
		n:            n,
		f:            f,
		// REVIEW - threshold signature quorum number
		t:                  t,
		edPriv:             edPriv,
		tsPub:              tsPub,
		tsPriv:             tsPriv,
		useThresholdCrypto: useThresholdCrypto,
		decideCh:           make(chan Decision, n),
		proposedAt:         make(map[ABAInstanceID]time.Time),
		round:              make(map[ABAInstanceID]uint64),
		est:                make(map[ABAInstanceID]bool),
		decided:            make(map[ABAInstanceID]bool),
		released:           make(map[ABAInstanceID]bool),
		decisionOnce:       make(map[ABAInstanceID]*sync.Once),
		initFrom:           make(map[ABAInstanceID]map[string]bool),
		initValues:         make(map[ABAInstanceID]map[bool]int),
		initSent:           make(map[ABAInstanceID]bool),
		finishFrom:         make(map[ABAInstanceID]map[string]bool),
		finishSent:         make(map[ABAInstanceID]bool),
		finishValue:        make(map[ABAInstanceID]bool),
		fastDecided:        make(map[ABAInstanceID]bool),
		bvalFrom:           make(map[ABAInstanceID]map[uint64]map[bool]map[string]bool),
		bvalSent:           make(map[ABAInstanceID]map[uint64]map[bool]bool),
		binValues:          make(map[ABAInstanceID]map[uint64]map[bool]bool),
		auxFromSender:      make(map[ABAInstanceID]map[uint64]map[string]bool),
		auxValues:          make(map[ABAInstanceID]map[uint64]map[bool]bool),
		auxSent:            make(map[ABAInstanceID]map[uint64]bool),
		pendingAUX:         make(map[ABAInstanceID]map[uint64]map[string]AUXMsg),
		confFromSender:     make(map[ABAInstanceID]map[uint64]map[string]bool),
		confValues:         make(map[ABAInstanceID]map[uint64]map[bool]bool),
		confSent:           make(map[ABAInstanceID]map[uint64]bool),
		pendingCONF:        make(map[ABAInstanceID]map[uint64]map[string]CONFMsg),
		coinContainer:      make(map[ABAInstanceID]map[uint64]*utils.CommonCoinContainer),
		coinBit:            make(map[ABAInstanceID]map[uint64]byte),
		coinReady:          make(map[ABAInstanceID]map[uint64]bool),
		coinShareSent:      make(map[ABAInstanceID]map[uint64]bool),
		logger: hclog.New(&hclog.LoggerOptions{
			Name:   abaName,
			Output: hclog.DefaultOutput,
			Level:  hclog.Level(logLevel),
		}),
	}
}

// emitDecisionLocked snapshots both timestamps before channel scheduling and
// ReleaseInstance. All decision paths call it under the instance lock and Once.
func (a *AsynchronousBinaryAgreement) emitDecisionLocked(id ABAInstanceID, value bool) {
	d := Decision{Start: id.Start, End: id.End, Value: value, ProposedAt: a.proposedAt[id], DecidedAt: time.Now()}
	go func() { a.decideCh <- d }()
}

// ReturnDecisionChan exposes a channel that delivers the decided bit.
func (a *AsynchronousBinaryAgreement) ReturnDecisionChan() chan Decision { return a.decideCh }

// ReleaseInstance discards all round/message state for a decided range and
// retains only a tombstone so delayed network messages cannot recreate it.
func (a *AsynchronousBinaryAgreement) ReleaseInstance(start, end uint64) {
	id := ABAInstanceID{Start: start, End: end}
	a.lock.Lock()
	defer a.lock.Unlock()
	a.released[id] = true
	delete(a.round, id)
	delete(a.est, id)
	delete(a.decided, id)
	delete(a.decisionOnce, id)
	delete(a.initFrom, id)
	delete(a.initValues, id)
	delete(a.initSent, id)
	delete(a.proposedAt, id)
	delete(a.finishFrom, id)
	delete(a.finishSent, id)
	delete(a.finishValue, id)
	delete(a.fastDecided, id)
	delete(a.bvalFrom, id)
	delete(a.bvalSent, id)
	delete(a.binValues, id)
	delete(a.auxFromSender, id)
	delete(a.auxValues, id)
	delete(a.auxSent, id)
	delete(a.pendingAUX, id)
	delete(a.confFromSender, id)
	delete(a.confValues, id)
	delete(a.confSent, id)
	delete(a.pendingCONF, id)
	delete(a.coinContainer, id)
	delete(a.coinBit, id)
	delete(a.coinReady, id)
	delete(a.coinShareSent, id)
}

// IsReleased reports whether a completed instance has been pruned and reduced
// to its late-message tombstone.
func (a *AsynchronousBinaryAgreement) IsReleased(start, end uint64) bool {
	id := ABAInstanceID{Start: start, End: end}
	a.lock.Lock()
	defer a.lock.Unlock()
	return a.released[id]
}

func (a *AsynchronousBinaryAgreement) terminatedLocked(id ABAInstanceID) bool {
	return a.decided[id] || a.released[id]
}

// Propose starts ABA with an initial estimate v at round 0.
func (a *AsynchronousBinaryAgreement) Propose(start, end uint64, v bool) {
	id := ABAInstanceID{Start: start, End: end}
	a.lock.Lock()
	if a.released[id] {
		a.lock.Unlock()
		return
	}
	if _, ok := a.round[id]; !ok {
		a.round[id] = 0
	}
	if a.round[id] == 0 {
		a.est[id] = v
	}
	r := a.round[id]
	a.ensureInstanceRound(id, r)
	// Fast path: broadcast INIT message with our input
	if !a.initSent[id] {
		a.initSent[id] = true
		a.proposedAt[id] = time.Now()
		a.lock.Unlock()
		a.broadcastINIT(id, v)
		a.lock.Lock()
		if a.terminatedLocked(id) {
			a.lock.Unlock()
			return
		}
	}
	estimate := a.est[id]
	a.lock.Unlock()
	a.broadcastBVAL(id, r, estimate)
}

func (a *AsynchronousBinaryAgreement) ensureInstanceRound(id ABAInstanceID, r uint64) {
	if _, ok := a.bvalFrom[id]; !ok {
		a.bvalFrom[id] = make(map[uint64]map[bool]map[string]bool)
	}
	if _, ok := a.bvalFrom[id][r]; !ok {
		a.bvalFrom[id][r] = map[bool]map[string]bool{false: {}, true: {}}
	}
	if _, ok := a.bvalSent[id]; !ok {
		a.bvalSent[id] = make(map[uint64]map[bool]bool)
	}
	if _, ok := a.bvalSent[id][r]; !ok {
		a.bvalSent[id][r] = map[bool]bool{false: false, true: false}
	}
	if _, ok := a.binValues[id]; !ok {
		a.binValues[id] = make(map[uint64]map[bool]bool)
	}
	if _, ok := a.binValues[id][r]; !ok {
		a.binValues[id][r] = make(map[bool]bool)
	}
	if _, ok := a.auxFromSender[id]; !ok {
		a.auxFromSender[id] = make(map[uint64]map[string]bool)
	}
	if _, ok := a.auxFromSender[id][r]; !ok {
		a.auxFromSender[id][r] = make(map[string]bool)
	}
	if _, ok := a.auxValues[id]; !ok {
		a.auxValues[id] = make(map[uint64]map[bool]bool)
	}
	if _, ok := a.auxValues[id][r]; !ok {
		a.auxValues[id][r] = make(map[bool]bool)
	}
	if _, ok := a.auxSent[id]; !ok {
		a.auxSent[id] = make(map[uint64]bool)
	}
	if _, ok := a.pendingAUX[id]; !ok {
		a.pendingAUX[id] = make(map[uint64]map[string]AUXMsg)
	}
	if _, ok := a.pendingAUX[id][r]; !ok {
		a.pendingAUX[id][r] = make(map[string]AUXMsg)
	}
	if _, ok := a.confFromSender[id]; !ok {
		a.confFromSender[id] = make(map[uint64]map[string]bool)
	}
	if _, ok := a.confFromSender[id][r]; !ok {
		a.confFromSender[id][r] = make(map[string]bool)
	}
	if _, ok := a.confValues[id]; !ok {
		a.confValues[id] = make(map[uint64]map[bool]bool)
	}
	if _, ok := a.confValues[id][r]; !ok {
		a.confValues[id][r] = make(map[bool]bool)
	}
	if _, ok := a.confSent[id]; !ok {
		a.confSent[id] = make(map[uint64]bool)
	}
	if _, ok := a.pendingCONF[id]; !ok {
		a.pendingCONF[id] = make(map[uint64]map[string]CONFMsg)
	}
	if _, ok := a.pendingCONF[id][r]; !ok {
		a.pendingCONF[id][r] = make(map[string]CONFMsg)
	}
	if _, ok := a.coinContainer[id]; !ok {
		a.coinContainer[id] = make(map[uint64]*utils.CommonCoinContainer)
	}
	if _, ok := a.coinContainer[id][r]; !ok {
		a.coinContainer[id][r] = utils.NewCommonCoinContainer(a.t, a.n, a.tsPub, a.useThresholdCrypto)
	}
	if _, ok := a.coinBit[id]; !ok {
		a.coinBit[id] = make(map[uint64]byte)
	}
	if _, ok := a.coinReady[id]; !ok {
		a.coinReady[id] = make(map[uint64]bool)
	}
	if _, ok := a.decisionOnce[id]; !ok {
		a.decisionOnce[id] = &sync.Once{}
	}
	if _, ok := a.initFrom[id]; !ok {
		a.initFrom[id] = make(map[string]bool)
	}
	if _, ok := a.initValues[id]; !ok {
		a.initValues[id] = make(map[bool]int)
	}
	if _, ok := a.finishFrom[id]; !ok {
		a.finishFrom[id] = make(map[string]bool)
	}
}

// SetBroadcaster installs an authenticated transport before exposing this ABA
// container to protocol goroutines. The default transport remains unchanged.
func (a *AsynchronousBinaryAgreement) SetBroadcaster(fn func(uint8, interface{}) error) {
	a.customBroadcast = fn
}
func (a *AsynchronousBinaryAgreement) CoinShareDiagnostics() (attempts, sent, duplicates uint64) {
	a.lock.Lock()
	defer a.lock.Unlock()
	return a.coinShareAttempts, a.coinSharesSent, a.coinShareDuplicates
}

// networking helpers
func (a *AsynchronousBinaryAgreement) broadcast(tagName string, msg interface{}) error {
	msgType, ok := a.msgTypes[tagName]
	if !ok {
		return errors.New("message type not defined: " + tagName)
	}
	if a.customBroadcast != nil {
		return a.customBroadcast(msgType, msg)
	}
	payload, err := utils.EncodeBytes(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(a.edPriv, payload)
	for name, addr := range a.clusterAddr {
		port := a.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := a.connPool.GetConn(target)
		if err != nil {
			continue
		}
		if err := conn.SendMsg(netConn, msgType, msg, sig); err != nil {
			_ = a.connPool.ReturnConn(netConn)
			continue
		}
		if err := a.connPool.ReturnConn(netConn); err != nil {
			continue
		}
	}
	return nil
}

// protocol message senders
func (a *AsynchronousBinaryAgreement) broadcastBVAL(id ABAInstanceID, r uint64, v bool) {
	a.lock.Lock()
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	a.ensureInstanceRound(id, r)
	if a.bvalSent[id][r][v] {
		a.lock.Unlock()
		return
	}
	a.bvalSent[id][r][v] = true
	b := BVALMsg{Abaname: a.abaName, Sender: a.name, Start: id.Start, End: id.End, Round: r, Value: v}
	a.lock.Unlock()
	_ = a.broadcast("BVAL", b)

	a.logger.Debug("broadcast", "BVAL", v, "for ABA instance", fmt.Sprintf("[%d|%d,%d]", r, id.Start, id.End))

}

func (a *AsynchronousBinaryAgreement) broadcastAUX(id ABAInstanceID, r uint64, v bool) {
	a.lock.Lock()
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	if a.auxSent[id][r] {
		a.lock.Unlock()
		return
	}
	a.auxSent[id][r] = true
	msg := AUXMsg{Abaname: a.abaName, Sender: a.name, Start: id.Start, End: id.End, Round: r, Value: v}
	a.lock.Unlock()
	_ = a.broadcast("AUX", msg)

	a.logger.Debug("broadcast", "AUX", v, "for ABA instance", fmt.Sprintf("[%d|%d,%d]", r, id.Start, id.End))
}

func (a *AsynchronousBinaryAgreement) broadcastCONF(id ABAInstanceID, r uint64, values []bool) {
	a.lock.Lock()
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	if a.confSent[id][r] {
		a.lock.Unlock()
		return
	}
	a.confSent[id][r] = true
	msg := CONFMsg{Abaname: a.abaName, Sender: a.name, Start: id.Start, End: id.End, Round: r, Values: values}
	a.lock.Unlock()
	_ = a.broadcast("CONF", msg)

	a.logger.Debug("broadcast", "CONF", values, "for ABA instance", fmt.Sprintf("[%d|%d,%d]", r, id.Start, id.End))
}

func (a *AsynchronousBinaryAgreement) broadcastDECIDE(id ABAInstanceID, r uint64, v bool) {
	msg := DECIDEMsg{Abaname: a.abaName, Sender: a.name, Start: id.Start, End: id.End, Round: r, Value: v}
	_ = a.broadcast("DECIDE", msg)

	a.logger.Debug("broadcast", "DECIDE", v, "for ABA instance", fmt.Sprintf("[%d|%d,%d]", r, id.Start, id.End))
}

func (a *AsynchronousBinaryAgreement) broadcastCOINShare(id ABAInstanceID, r uint64) {
	a.lock.Lock()
	a.coinShareAttempts++
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	if a.coinShareSent[id] == nil {
		a.coinShareSent[id] = make(map[uint64]bool)
	}
	if a.coinShareSent[id][r] {
		a.coinShareDuplicates++
		a.lock.Unlock()
		return
	}
	a.coinShareSent[id][r] = true
	a.coinSharesSent++
	a.lock.Unlock()

	// create TS partial over common coin message
	instanceID := fmt.Sprintf("%d|%d", id.Start, id.End)
	coinMsg := utils.ComputeCommonCoinMessage(instanceID, r)

	var part []byte
	if a.useThresholdCrypto {
		part = sign.SignTSPartial(a.tsPriv, coinMsg)
	} else {
		// Simulation mode: use dummy signature
		part = []byte("dummy_coin_share")
	}

	msg := COINSHAREMsg{Abaname: a.abaName, Sender: a.name, Start: id.Start, End: id.End, Round: r, PartialSig: part}
	_ = a.broadcast("COINSHARE", msg)

	a.logger.Debug("broadcast", "COINSHARE for ABA instance", fmt.Sprintf("[%d|%d %d]", r, id.Start, id.End))
}

func (a *AsynchronousBinaryAgreement) broadcastINIT(id ABAInstanceID, v bool) {
	msg := INITMsg{Abaname: a.abaName, Sender: a.name, Start: id.Start, End: id.End, Value: v}
	_ = a.broadcast("INIT", msg)

	a.logger.Debug("broadcast", "INIT", v, "for ABA instance", fmt.Sprintf("[%d,%d]", id.Start, id.End))
}

func (a *AsynchronousBinaryAgreement) broadcastFINISH(id ABAInstanceID, v bool) {
	a.lock.Lock()
	if a.released[id] {
		a.lock.Unlock()
		return
	}
	if a.finishSent[id] {
		a.lock.Unlock()
		return
	}
	a.finishSent[id] = true
	a.finishValue[id] = v
	msg := FINISHMsg{Abaname: a.abaName, Sender: a.name, Start: id.Start, End: id.End, Value: v}
	a.lock.Unlock()
	_ = a.broadcast("FINISH", msg)

	a.logger.Debug("broadcast", "FINISH", v, "for ABA instance", fmt.Sprintf("[%d,%d]", id.Start, id.End))
}

// Handlers
func (a *AsynchronousBinaryAgreement) HandleBVALMsg(msg *BVALMsg) {
	// Extract prefix without node identifier
	msgNodeIdx := strings.LastIndex(msg.Abaname, "-node")
	myNodeIdx := strings.LastIndex(a.abaName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Abaname[:msgNodeIdx] != a.abaName[:myNodeIdx] {
		return
	}
	a.lock.Lock()
	id := ABAInstanceID{Start: msg.Start, End: msg.End}
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	r := msg.Round
	a.ensureInstanceRound(id, r)
	// de-dup
	if a.bvalFrom[id][r][msg.Value][msg.Sender] {
		a.lock.Unlock()
		return
	}
	a.bvalFrom[id][r][msg.Value][msg.Sender] = true
	count := len(a.bvalFrom[id][r][msg.Value])
	// amplify when f+1
	// REVIEW - ABA quorum number (f + 1)
	if count == a.f+1 && !a.bvalSent[id][r][msg.Value] {
		// broadcast bval(v) if not yet
		a.lock.Unlock()
		a.broadcastBVAL(id, r, msg.Value)
		a.lock.Lock()
		if a.terminatedLocked(id) {
			a.lock.Unlock()
			return
		}
	}
	// bin_values update when n-f
	binValueAdded := false
	if count >= a.quorum() {
		if !a.binValues[id][r][msg.Value] {
			a.binValues[id][r][msg.Value] = true
			binValueAdded = true
		}
	}
	var readyAUX []AUXMsg
	var readyCONF []CONFMsg
	if binValueAdded {
		readyAUX, readyCONF = a.takeReadyPendingLocked(id, r)
	}
	// if bin_values non-empty and AUX not sent, broadcast AUX with a value in bin_values
	shouldBroadcastAUX := false
	vToSend := false
	if len(a.binValues[id][r]) > 0 && !a.auxSent[id][r] {
		// prefer current estimate if present; otherwise pick any present value
		if a.binValues[id][r][a.est[id]] {
			vToSend = a.est[id]
		} else {
			// pick the first key
			for v := range a.binValues[id][r] {
				vToSend = v
				break
			}
		}
		shouldBroadcastAUX = true
	}
	a.lock.Unlock()
	if shouldBroadcastAUX {
		a.broadcastAUX(id, r, vToSend)
	}
	for i := range readyAUX {
		a.HandleAUXMsg(&readyAUX[i])
	}
	for i := range readyCONF {
		a.HandleCONFMsg(&readyCONF[i])
	}
}

// takeReadyPendingLocked removes buffered messages whose bin_values
// preconditions now hold. The caller must hold a.lock and replay the returned
// messages after unlocking.
func (a *AsynchronousBinaryAgreement) takeReadyPendingLocked(
	id ABAInstanceID,
	r uint64,
) ([]AUXMsg, []CONFMsg) {
	readyAUX := make([]AUXMsg, 0, len(a.pendingAUX[id][r]))
	for sender, msg := range a.pendingAUX[id][r] {
		if a.binValues[id][r][msg.Value] {
			readyAUX = append(readyAUX, msg)
			delete(a.pendingAUX[id][r], sender)
		}
	}

	readyCONF := make([]CONFMsg, 0, len(a.pendingCONF[id][r]))
	for sender, msg := range a.pendingCONF[id][r] {
		valid := true
		for _, value := range msg.Values {
			if !a.binValues[id][r][value] {
				valid = false
				break
			}
		}
		if valid {
			readyCONF = append(readyCONF, msg)
			delete(a.pendingCONF[id][r], sender)
		}
	}
	return readyAUX, readyCONF
}

func (a *AsynchronousBinaryAgreement) HandleAUXMsg(msg *AUXMsg) {
	// Extract prefix without node identifier
	msgNodeIdx := strings.LastIndex(msg.Abaname, "-node")
	myNodeIdx := strings.LastIndex(a.abaName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Abaname[:msgNodeIdx] != a.abaName[:myNodeIdx] {
		return
	}
	a.lock.Lock()
	id := ABAInstanceID{Start: msg.Start, End: msg.End}
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	r := msg.Round
	a.ensureInstanceRound(id, r)
	// only count AUX whose value is in our current bin_values
	if !a.binValues[id][r][msg.Value] {
		// Buffer messages that raced ahead of BVAL delivery. Marking the sender as
		// counted here would make the later replay look like a duplicate.
		if !a.auxFromSender[id][r][msg.Sender] {
			if _, exists := a.pendingAUX[id][r][msg.Sender]; !exists {
				a.pendingAUX[id][r][msg.Sender] = *msg
			}
		}
		a.lock.Unlock()
		return
	}
	// de-dup senders
	if a.auxFromSender[id][r][msg.Sender] {
		a.lock.Unlock()
		return
	}
	delete(a.pendingAUX[id][r], msg.Sender)
	a.auxFromSender[id][r][msg.Sender] = true
	a.auxValues[id][r][msg.Value] = true
	count := len(a.auxFromSender[id][r])
	need := a.quorum()
	// when we have n-f AUX messages (whose values are subset of bin_values), broadcast CONF(vals)
	if count >= need && !a.confSent[id][r] {
		// build vals set from auxValues[r]
		vals := make([]bool, 0, 2)
		for v := range a.auxValues[id][r] {
			vals = append(vals, v)
		}
		a.lock.Unlock()
		// send CONF and coin share
		a.broadcastCONF(id, r, vals)
		a.broadcastCOINShare(id, r)
		return
	}
	a.lock.Unlock()
}

func (a *AsynchronousBinaryAgreement) HandleCONFMsg(msg *CONFMsg) {
	// Extract prefix without node identifier
	msgNodeIdx := strings.LastIndex(msg.Abaname, "-node")
	myNodeIdx := strings.LastIndex(a.abaName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Abaname[:msgNodeIdx] != a.abaName[:myNodeIdx] {
		return
	}
	a.lock.Lock()
	id := ABAInstanceID{Start: msg.Start, End: msg.End}
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	r := msg.Round
	a.ensureInstanceRound(id, r)
	// validate: values in msg must be subset of our bin_values
	for _, v := range msg.Values {
		if !a.binValues[id][r][v] {
			if !a.confFromSender[id][r][msg.Sender] {
				if _, exists := a.pendingCONF[id][r][msg.Sender]; !exists {
					copyMsg := *msg
					copyMsg.Values = append([]bool(nil), msg.Values...)
					a.pendingCONF[id][r][msg.Sender] = copyMsg
				}
			}
			a.lock.Unlock()
			return
		}
	}
	// de-dup sender
	if a.confFromSender[id][r][msg.Sender] {
		a.lock.Unlock()
		return
	}
	delete(a.pendingCONF[id][r], msg.Sender)
	a.confFromSender[id][r][msg.Sender] = true
	for _, v := range msg.Values {
		a.confValues[id][r][v] = true
	}
	count := len(a.confFromSender[id][r])
	need := a.quorum()
	valsSnapshot := make(map[bool]bool, 2)
	for v := range a.confValues[id][r] {
		valsSnapshot[v] = true
	}
	a.lock.Unlock()

	if count >= need {
		a.tryCompleteRound(id, r, valsSnapshot)
	}
}

// tryCompleteRound proceeds to coin and transition when both conf quorum and coin bit available.
func (a *AsynchronousBinaryAgreement) tryCompleteRound(id ABAInstanceID, r uint64, vals map[bool]bool) {
	if a.requestFinish != nil {
		a.advanceUntilFinish(id)
		return
	}
	a.lock.Lock()
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	// ensure coin share broadcasted at least once
	if !a.coinReady[id][r] {
		// maybe coin bit already available? check
		// if not, just wait until it arrives via HandleCOINShare
	}
	coinReady := a.coinReady[id][r]
	// take snapshot of vals
	single := false
	var singleVal bool
	if len(vals) == 1 {
		single = true
		for v := range vals {
			singleVal = v
		}
	}
	a.lock.Unlock()

	if !coinReady {
		// wait for coin; will be re-invoked from HandleCOINShare
		return
	}

	a.lock.Lock()
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	s := a.coinBit[id][r]
	if single {
		a.est[id] = singleVal
		if (singleVal && s == 1) || (!singleVal && s == 0) {
			// decide
			val := singleVal
			a.decided[id] = true
			if _, ok := a.decisionOnce[id]; !ok {
				a.decisionOnce[id] = &sync.Once{}
			}
			a.decisionOnce[id].Do(func() {
				a.emitDecisionLocked(id, val)
				a.logger.Debug("finalized", "decision", val, "for ABA instance", fmt.Sprintf("[%d|%d,%d]", r, id.Start, id.End))
			})
			a.lock.Unlock()
			// announce decision
			a.broadcastDECIDE(id, r, val)
			return
		}
	} else {
		// set est to s
		a.est[id] = (s == 1)
	}
	// advance to next round
	a.round[id] = r + 1
	next := a.round[id]
	a.ensureInstanceRound(id, next)
	nextEstimate := a.est[id]
	a.lock.Unlock()
	a.broadcastBVAL(id, next, nextEstimate)
}

// HandleCOINShare processes TBLS partial signatures for the common coin of round r.
func (a *AsynchronousBinaryAgreement) HandleCOINShare(msg *COINSHAREMsg) {
	// Extract prefix without node identifier
	msgNodeIdx := strings.LastIndex(msg.Abaname, "-node")
	myNodeIdx := strings.LastIndex(a.abaName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Abaname[:msgNodeIdx] != a.abaName[:myNodeIdx] {
		return
	}
	a.lock.Lock()
	id := ABAInstanceID{Start: msg.Start, End: msg.End}
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	r := msg.Round
	a.ensureInstanceRound(id, r)
	// add partial; de-dup inside container by sender key
	if a.coinReady[id][r] {
		a.lock.Unlock()
		return
	}
	a.coinContainer[id][r].AddSignature(msg.Sender, msg.PartialSig)
	cont := a.coinContainer[id][r]
	has := cont.HasQuorum()
	// Save reference to container while holding lock to prevent race
	containerRef := a.coinContainer[id][r]
	a.lock.Unlock()

	if has {
		// reconstruct intact and derive bit if not already ready
		instanceID := fmt.Sprintf("%d|%d", id.Start, id.End)
		coinMsg := utils.ComputeCommonCoinMessage(instanceID, r)
		intact, err := containerRef.ReconstructSignatureAndVerify(coinMsg)
		if err != nil {
			// verification failed
			a.logger.Error("failed to reconstruct/verify common coin signature for ABA instance", fmt.Sprintf("[%d|%d %d]", r, id.Start, id.End), "round", r, "error", err)
			return
		}
		seed := utils.DeriveSeedFromSignature(intact)
		bit := byte(seed & 1)
		a.lock.Lock()
		if a.terminatedLocked(id) {
			a.lock.Unlock()
			return
		}
		if !a.coinReady[id][r] {
			a.coinBit[id][r] = bit
			a.coinReady[id][r] = true
			a.logger.Debug("common coin ready", "for ABA instance", fmt.Sprintf("[%d|%d %d]", r, id.Start, id.End), "round", r, "bit", bit)

			// after coin ready, try to complete round if we already have conf quorum
			vals := make(map[bool]bool, 2)
			for v := range a.confValues[id][r] {
				vals[v] = true
			}
			a.lock.Unlock()
			a.tryCompleteRound(id, r, vals)
			return
		}
		a.lock.Unlock()
	}
}

// HandleDECIDE receives a decision announcement.
func (a *AsynchronousBinaryAgreement) HandleDECIDE(msg *DECIDEMsg) {
	// Extract prefix without node identifier
	msgNodeIdx := strings.LastIndex(msg.Abaname, "-node")
	myNodeIdx := strings.LastIndex(a.abaName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Abaname[:msgNodeIdx] != a.abaName[:myNodeIdx] {
		return
	}
	// Finalize decision upon receiving DECIDE message
	a.lock.Lock()
	id := ABAInstanceID{Start: msg.Start, End: msg.End}
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	a.decided[id] = true
	val := msg.Value
	if _, ok := a.decisionOnce[id]; !ok {
		a.decisionOnce[id] = &sync.Once{}
	}
	a.decisionOnce[id].Do(func() {
		a.emitDecisionLocked(id, val)
		a.logger.Debug("finalized from DECIDE", "decision", val, "for ABA instance", fmt.Sprintf("[%d,%d]", id.Start, id.End))
	})
	a.lock.Unlock()
}

// HandleINITMsg processes INIT messages for the fast path.
// When q=n-f replicas provide the same input value v, we can deliver v immediately.
func (a *AsynchronousBinaryAgreement) HandleINITMsg(msg *INITMsg) {
	// Extract prefix without node identifier
	msgNodeIdx := strings.LastIndex(msg.Abaname, "-node")
	myNodeIdx := strings.LastIndex(a.abaName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Abaname[:msgNodeIdx] != a.abaName[:myNodeIdx] {
		return
	}
	a.lock.Lock()
	id := ABAInstanceID{Start: msg.Start, End: msg.End}
	if a.terminatedLocked(id) || a.fastDecided[id] {
		a.lock.Unlock()
		return
	}
	a.ensureInstanceRound(id, 0)
	// De-dup sender
	if _, ok := a.initFrom[id][msg.Sender]; ok {
		a.lock.Unlock()
		return
	}
	a.initFrom[id][msg.Sender] = msg.Value
	a.initValues[id][msg.Value]++

	// Use the same q=n-f threshold as the core ABA and threshold signature.
	// This keeps non-3f+1 experiment committees on one quorum definition.
	if a.initValues[id][msg.Value] >= a.quorum() {
		// Input unanimity detected! Deliver value immediately and broadcast FINISH
		val := msg.Value
		a.fastDecided[id] = true
		a.logger.Debug("fast path triggered", "value", val, "for ABA instance", fmt.Sprintf("[%d,%d]", id.Start, id.End))
		a.lock.Unlock()
		// Broadcast FINISH to announce our early delivery
		a.broadcastFINISH(id, val)
		// Continue executing the ABA protocol normally until receiving q=n-f
		// matching FINISH messages.
		// (This ensures all correct replicas can eventually terminate)
		return
	}
	a.lock.Unlock()
}

// HandleFINISHMsg processes FINISH messages.
// Upon receiving q=n-f FINISH messages, we can finalize the decision.
func (a *AsynchronousBinaryAgreement) HandleFINISHMsg(msg *FINISHMsg) {
	// Extract prefix without node identifier
	msgNodeIdx := strings.LastIndex(msg.Abaname, "-node")
	myNodeIdx := strings.LastIndex(a.abaName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Abaname[:msgNodeIdx] != a.abaName[:myNodeIdx] {
		return
	}
	a.lock.Lock()
	id := ABAInstanceID{Start: msg.Start, End: msg.End}
	if a.terminatedLocked(id) {
		a.lock.Unlock()
		return
	}
	a.ensureInstanceRound(id, 0)
	// De-dup sender
	if _, seen := a.finishFrom[id][msg.Sender]; seen {
		a.lock.Unlock()
		return
	}
	a.finishFrom[id][msg.Sender] = msg.Value
	count := 0
	for _, value := range a.finishFrom[id] {
		if value == msg.Value {
			count++
		}
	}

	// A quorum must agree on the value. Counting arbitrary FINISH messages would
	// let a Byzantine sender make the last message select the decided bit.
	if count >= a.quorum() {
		// All correct replicas can now terminate
		if !a.decided[id] {
			a.decided[id] = true
			val := msg.Value
			if _, ok := a.decisionOnce[id]; !ok {
				a.decisionOnce[id] = &sync.Once{}
			}
			a.decisionOnce[id].Do(func() {
				a.emitDecisionLocked(id, val)
				a.logger.Debug("finalized via fast path", "decision", val, "for ABA instance", fmt.Sprintf("[%d,%d]", id.Start, id.End))
			})
		}
	}
	a.lock.Unlock()
}
