package aba

import (
	"crypto/ed25519"
	"errors"
	"strconv"
	"sync"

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

	// keys
	edPriv ed25519.PrivateKey
	tsPub  *share.PubPoly
	tsPriv *share.PriShare

	// state
	lock sync.Mutex

	round        uint64
	est          bool
	decided      bool
	decisionOnce sync.Once
	decideCh     chan bool

	// BVAL tracking: round -> value -> sender set; and whether we sent BVAL(value)
	bvalFrom  map[uint64]map[bool]map[string]bool
	bvalSent  map[uint64]map[bool]bool
	binValues map[uint64]map[bool]bool

	// AUX tracking: round -> sender set; and sentAUX flag; and values received (subset of binValues)
	auxFromSender map[uint64]map[string]bool
	auxValues     map[uint64]map[bool]bool
	auxSent       map[uint64]bool

	// CONF tracking: round -> sender set; union of values across valid CONF; and sentCONF flag
	confFromSender map[uint64]map[string]bool
	confValues     map[uint64]map[bool]bool
	confSent       map[uint64]bool

	// COIN tracking: collect TS partials and compute bit per round
	coinContainer map[uint64]*CommonCoinContainer
	coinBit       map[uint64]byte // 0 or 1; only valid when coinReady[round]==true
	coinReady     map[uint64]bool

	logger hclog.Logger
}

func (a *AsynchronousBinaryAgreement) quorum() int { return a.n - a.f }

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
) *AsynchronousBinaryAgreement {
	return &AsynchronousBinaryAgreement{
		name:           name,
		abaName:        abaName,
		addrWithPort:   addrWithPort,
		clusterAddr:    clusterAddr,
		clusterPort:    clusterPort,
		connPool:       connPool,
		msgTypes:       msgTypes,
		n:              n,
		f:              f,
		t:              t,
		edPriv:         edPriv,
		tsPub:          tsPub,
		tsPriv:         tsPriv,
		round:          0,
		decideCh:       make(chan bool),
		bvalFrom:       make(map[uint64]map[bool]map[string]bool),
		bvalSent:       make(map[uint64]map[bool]bool),
		binValues:      make(map[uint64]map[bool]bool),
		auxFromSender:  make(map[uint64]map[string]bool),
		auxValues:      make(map[uint64]map[bool]bool),
		auxSent:        make(map[uint64]bool),
		confFromSender: make(map[uint64]map[string]bool),
		confValues:     make(map[uint64]map[bool]bool),
		confSent:       make(map[uint64]bool),
		coinContainer:  make(map[uint64]*CommonCoinContainer),
		coinBit:        make(map[uint64]byte),
		coinReady:      make(map[uint64]bool),
		logger: hclog.New(&hclog.LoggerOptions{
			Name:   "BFT-aba",
			Output: hclog.DefaultOutput,
			Level:  hclog.Level(logLevel),
		}),
	}
}

// ReturnDecisionChan exposes a channel that delivers the decided bit.
func (a *AsynchronousBinaryAgreement) ReturnDecisionChan() chan bool { return a.decideCh }

// Propose starts ABA with an initial estimate v at round 0.
func (a *AsynchronousBinaryAgreement) Propose(v bool) {
	a.lock.Lock()
	if a.round == 0 {
		a.est = v
	}
	r := a.round
	a.ensureRound(r)
	a.lock.Unlock()
	a.broadcastBVAL(r, a.est)
}

func (a *AsynchronousBinaryAgreement) ensureRound(r uint64) {
	if _, ok := a.bvalFrom[r]; !ok {
		a.bvalFrom[r] = map[bool]map[string]bool{false: {}, true: {}}
	}
	if _, ok := a.bvalSent[r]; !ok {
		a.bvalSent[r] = map[bool]bool{false: false, true: false}
	}
	if _, ok := a.binValues[r]; !ok {
		a.binValues[r] = make(map[bool]bool)
	}
	if _, ok := a.auxFromSender[r]; !ok {
		a.auxFromSender[r] = make(map[string]bool)
	}
	if _, ok := a.auxValues[r]; !ok {
		a.auxValues[r] = make(map[bool]bool)
	}
	if _, ok := a.confFromSender[r]; !ok {
		a.confFromSender[r] = make(map[string]bool)
	}
	if _, ok := a.confValues[r]; !ok {
		a.confValues[r] = make(map[bool]bool)
	}
	if _, ok := a.coinContainer[r]; !ok {
		a.coinContainer[r] = NewCommonCoinContainer(a.t, a.n, a.tsPub)
	}
}

// networking helpers
func (a *AsynchronousBinaryAgreement) broadcast(tagName string, msg interface{}) error {
	msgType, ok := a.msgTypes[tagName]
	if !ok {
		return errors.New("message type not defined: " + tagName)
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
			return err
		}
		if err := conn.SendMsg(netConn, msgType, msg, sig); err != nil {
			return err
		}
		if err := a.connPool.ReturnConn(netConn); err != nil {
			return err
		}
	}
	return nil
}

// protocol message senders
func (a *AsynchronousBinaryAgreement) broadcastBVAL(r uint64, v bool) {
	a.lock.Lock()
	a.ensureRound(r)
	if a.bvalSent[r][v] {
		a.lock.Unlock()
		return
	}
	a.bvalSent[r][v] = true
	b := BVALMsg{Abaname: a.abaName, Sender: a.name, Round: r, Value: v}
	a.lock.Unlock()
	_ = a.broadcast("BVAL", b)
}

func (a *AsynchronousBinaryAgreement) broadcastAUX(r uint64, v bool) {
	a.lock.Lock()
	if a.auxSent[r] {
		a.lock.Unlock()
		return
	}
	a.auxSent[r] = true
	msg := AUXMsg{Abaname: a.abaName, Sender: a.name, Round: r, Value: v}
	a.lock.Unlock()
	_ = a.broadcast("AUX", msg)
}

func (a *AsynchronousBinaryAgreement) broadcastCONF(r uint64, values []bool) {
	a.lock.Lock()
	if a.confSent[r] {
		a.lock.Unlock()
		return
	}
	a.confSent[r] = true
	msg := CONFMsg{Abaname: a.abaName, Sender: a.name, Round: r, Values: values}
	a.lock.Unlock()
	_ = a.broadcast("CONF", msg)
}

func (a *AsynchronousBinaryAgreement) broadcastDECIDE(r uint64, v bool) {
	msg := DECIDEMsg{Abaname: a.abaName, Sender: a.name, Round: r, Value: v}
	_ = a.broadcast("DECIDE", msg)
}

func (a *AsynchronousBinaryAgreement) broadcastCOINShare(r uint64) {
	// create TS partial over common coin message
	coinMsg := ComputeCommonCoinMessage(a.abaName, r)
	part := sign.SignTSPartial(a.tsPriv, coinMsg)
	msg := COINSHAREMsg{Abaname: a.abaName, Sender: a.name, Round: r, PartialSig: part}
	_ = a.broadcast("COINSHARE", msg)
}

// Handlers
func (a *AsynchronousBinaryAgreement) HandleBVALMsg(msg *BVALMsg) {
	a.lock.Lock()
	if a.decided {
		a.lock.Unlock()
		return
	}
	r := msg.Round
	a.ensureRound(r)
	// de-dup
	if a.bvalFrom[r][msg.Value][msg.Sender] {
		a.lock.Unlock()
		return
	}
	a.bvalFrom[r][msg.Value][msg.Sender] = true
	count := len(a.bvalFrom[r][msg.Value])
	// amplify when f+1
	if count == a.f+1 && !a.bvalSent[r][msg.Value] {
		// broadcast bval(v) if not yet
		a.lock.Unlock()
		a.broadcastBVAL(r, msg.Value)
		a.lock.Lock()
	}
	// bin_values update when n-f
	if count >= a.quorum() {
		a.binValues[r][msg.Value] = true
	}
	// if bin_values non-empty and AUX not sent, broadcast AUX with a value in bin_values
	if len(a.binValues[r]) > 0 && !a.auxSent[r] {
		// prefer current estimate if present; otherwise pick any present value
		vToSend := false
		if a.binValues[r][a.est] {
			vToSend = a.est
		} else {
			// pick the first key
			for v := range a.binValues[r] {
				vToSend = v
				break
			}
		}
		a.lock.Unlock()
		a.broadcastAUX(r, vToSend)
		return
	}
	a.lock.Unlock()
}

func (a *AsynchronousBinaryAgreement) HandleAUXMsg(msg *AUXMsg) {
	a.lock.Lock()
	if a.decided {
		a.lock.Unlock()
		return
	}
	r := msg.Round
	a.ensureRound(r)
	// only count AUX whose value is in our current bin_values
	if !a.binValues[r][msg.Value] {
		// not part of our bin_values yet; buffer the sender but don't count towards quorum
		// We still record sender to avoid duplicates once bin_values grows later.
		if !a.auxFromSender[r][msg.Sender] {
			a.auxFromSender[r][msg.Sender] = true
		}
		a.lock.Unlock()
		return
	}
	// de-dup senders
	if a.auxFromSender[r][msg.Sender] {
		a.lock.Unlock()
		return
	}
	a.auxFromSender[r][msg.Sender] = true
	a.auxValues[r][msg.Value] = true
	count := len(a.auxFromSender[r])
	need := a.quorum()
	// when we have n-f AUX messages (whose values are subset of bin_values), broadcast CONF(vals)
	if count >= need && !a.confSent[r] {
		// build vals set from auxValues[r]
		vals := make([]bool, 0, 2)
		for v := range a.auxValues[r] {
			vals = append(vals, v)
		}
		a.lock.Unlock()
		// send CONF and coin share
		a.broadcastCONF(r, vals)
		a.broadcastCOINShare(r)
		return
	}
	a.lock.Unlock()
}

func (a *AsynchronousBinaryAgreement) HandleCONFMsg(msg *CONFMsg) {
	a.lock.Lock()
	if a.decided {
		a.lock.Unlock()
		return
	}
	r := msg.Round
	a.ensureRound(r)
	// validate: values in msg must be subset of our bin_values
	for _, v := range msg.Values {
		if !a.binValues[r][v] {
			a.lock.Unlock()
			return
		}
	}
	// de-dup sender
	if a.confFromSender[r][msg.Sender] {
		a.lock.Unlock()
		return
	}
	a.confFromSender[r][msg.Sender] = true
	for _, v := range msg.Values {
		a.confValues[r][v] = true
	}
	count := len(a.confFromSender[r])
	need := a.quorum()
	valsSnapshot := make(map[bool]bool, 2)
	for v := range a.confValues[r] {
		valsSnapshot[v] = true
	}
	a.lock.Unlock()

	if count >= need {
		a.tryCompleteRound(r, valsSnapshot)
	}
}

// tryCompleteRound proceeds to coin and transition when both conf quorum and coin bit available.
func (a *AsynchronousBinaryAgreement) tryCompleteRound(r uint64, vals map[bool]bool) {
	a.lock.Lock()
	if a.decided {
		a.lock.Unlock()
		return
	}
	// ensure coin share broadcasted at least once
	if !a.coinReady[r] {
		// maybe coin bit already available? check
		// if not, just wait until it arrives via HandleCOINShare
	}
	coinReady := a.coinReady[r]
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
	s := a.coinBit[r]
	if single {
		a.est = singleVal
		if (singleVal && s == 1) || (!singleVal && s == 0) {
			// decide
			val := singleVal
			a.decided = true
			a.decisionOnce.Do(func() {
				go func() { a.decideCh <- val }()
			})
			a.lock.Unlock()
			// announce decision
			a.broadcastDECIDE(r, val)
			return
		}
	} else {
		// set est to s
		a.est = (s == 1)
	}
	// advance to next round
	a.round = r + 1
	next := a.round
	a.ensureRound(next)
	a.lock.Unlock()
	a.broadcastBVAL(next, a.est)
}

// HandleCOINShare processes TBLS partial signatures for the common coin of round r.
func (a *AsynchronousBinaryAgreement) HandleCOINShare(msg *COINSHAREMsg) {
	a.lock.Lock()
	if a.decided {
		a.lock.Unlock()
		return
	}
	r := msg.Round
	a.ensureRound(r)
	// add partial; de-dup inside container by sender key
	a.coinContainer[r].AddSignature(msg.Sender, msg.PartialSig)
	cont := a.coinContainer[r]
	has := cont.HasQuorum()
	a.lock.Unlock()

	if has {
		// reconstruct intact and derive bit if not already ready
		coinMsg := ComputeCommonCoinMessage(a.abaName, r)
		intact, err := a.coinContainer[r].ReconstructSignatureAndVerify(coinMsg)
		if err != nil {
			// verification failed; ignore
			return
		}
		seed := DeriveSeedFromSignature(intact)
		bit := byte(seed & 1)
		a.lock.Lock()
		if !a.coinReady[r] {
			a.coinBit[r] = bit
			a.coinReady[r] = true
			// after coin ready, try to complete round if we already have conf quorum
			vals := make(map[bool]bool, 2)
			for v := range a.confValues[r] {
				vals[v] = true
			}
			a.lock.Unlock()
			a.tryCompleteRound(r, vals)
			return
		}
		a.lock.Unlock()
	}
}

// HandleDECIDE receives a decision announcement; finalize locally.
func (a *AsynchronousBinaryAgreement) HandleDECIDE(msg *DECIDEMsg) {
	a.lock.Lock()
	if a.decided {
		a.lock.Unlock()
		return
	}
	a.decided = true
	val := msg.Value
	a.decisionOnce.Do(func() { go func() { a.decideCh <- val }() })
	a.lock.Unlock()
}
