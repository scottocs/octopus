package pb

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
	"sync"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/share"
)

// Implementation of PB using BLS threshold signatures
//
// Provable broadcast[sDumbo]
//  upon receiving input value (v_s, π)          // only P_s:
//      multicast (Value, ID, v_s, π)
//  upon receiving (Value, ID, v_s, π) from P_s for the first time:
//      if ValueValidation(ID, v_s, π) = true then
//          output value := <v_s, π>
//          let h_s := H(v_s)
//          ρ_i ← SignShare(sk_i‖<ID, h_s>)
//          send (Echo, ID, ρ_i) to P_s
//  upon receiving (Echo, ID, ρ_j) from P_j for the first time:    // only P_s
//      if VerifyShare(<ID, h_s>, (j, ρ_j)) = true then
//          S_s ← S_s ∪ {j, ρ_j}
//      if |S_s| = 2f + 1 then
//          σ_s ← Combine(<>ID, h_s>, S_s)
//          output lock := <h_s, σ_s>

// PbMsgType maps logical message names to transport byte tags.
type PbMsgType map[string]uint8

// ValueOutput captures the value output of PB once validation succeeds.
type ValueOutput struct {
	Proposer string
	DataSN   uint64
	Data     []byte
	Proof    []byte
}

// LockOutput captures the lock output once 2f+1 echoes are aggregated.
type LockOutput struct {
	Proposer  string
	DataSN    uint64
	ValueHash []byte
	LockSig   []byte
}

type EchoDigest struct {
	Tag       string
	Proposer  string
	DataSN    uint64
	ValueHash []byte
}

// ProvableBroadcaster implements provable broadcast with TS-based locks.
type ProvableBroadcaster struct {
	name                 string
	pbName               string
	addrWithPort         string
	clusterAddr          map[string]string
	clusterPort          map[string]int
	clusterAddrWithPorts map[string]uint8
	connPool             *conn.NetworkTransport
	msgTypes             PbMsgType

	f         int
	n         int
	threshold int

	tsPub  *share.PubPoly
	tsPriv *share.PriShare

	// crypto control
	useThresholdCrypto bool

	lock sync.Mutex

	valueHandled   map[uint64]map[string]bool
	valueDelivered map[uint64]map[string]bool
	lockDelivered  map[uint64]map[string]bool

	valCache       map[uint64]map[string][]byte
	proofCache     map[uint64]map[string][]byte
	valueHashCache map[uint64]map[string][]byte

	echoSigs       map[uint64]map[string][][]byte
	echoFromSender map[uint64]map[string]map[string]bool

	logger  hclog.Logger
	valueCh chan ValueOutput
	lockCh  chan LockOutput
}

// NewPBer constructs a PB instance.
func NewPBer(
	name, pbName, addrWithPort string,
	clusterAddr map[string]string,
	clusterPort map[string]int,
	clusterAddrWithPorts map[string]uint8,
	msgTypes PbMsgType,
	connPool *conn.NetworkTransport,
	f, n, logLevel int,
	tsPub *share.PubPoly,
	tsPriv *share.PriShare,
	useThresholdCrypto bool,
) *ProvableBroadcaster {
	threshold := 2*f + 1
	if threshold > n {
		threshold = n
	}

	return &ProvableBroadcaster{
		name:                 name,
		pbName:               pbName,
		addrWithPort:         addrWithPort,
		clusterAddr:          clusterAddr,
		clusterPort:          clusterPort,
		clusterAddrWithPorts: clusterAddrWithPorts,
		connPool:             connPool,
		msgTypes:             msgTypes,
		f:                    f,
		n:                    n,
		threshold:            threshold,
		tsPub:                tsPub,
		tsPriv:               tsPriv,
		useThresholdCrypto:   useThresholdCrypto,
		valueHandled:         make(map[uint64]map[string]bool),
		valueDelivered:       make(map[uint64]map[string]bool),
		lockDelivered:        make(map[uint64]map[string]bool),
		valCache:             make(map[uint64]map[string][]byte),
		proofCache:           make(map[uint64]map[string][]byte),
		valueHashCache:       make(map[uint64]map[string][]byte),
		echoSigs:             make(map[uint64]map[string][][]byte),
		echoFromSender:       make(map[uint64]map[string]map[string]bool),
		logger: hclog.New(&hclog.LoggerOptions{
			Name:   pbName,
			Output: hclog.DefaultOutput,
			Level:  hclog.Level(logLevel),
		}),
		valueCh: make(chan ValueOutput, n),
		lockCh:  make(chan LockOutput, n),
	}
}

// ReturnValueChan exposes the value output channel.
func (p *ProvableBroadcaster) ReturnValueChan() chan ValueOutput { return p.valueCh }

// ReturnLockChan exposes the lock output channel.
func (p *ProvableBroadcaster) ReturnLockChan() chan LockOutput { return p.lockCh }

// ValueValidation currently always accepts the provided value and proof.
func ValueValidation(pbName string, dataSN uint64, data, proof []byte) bool {
	_ = pbName
	_ = dataSN
	_ = data
	_ = proof
	return true
}

// BroadcastVALMsg disseminates the value-proposal to all peers.
func (p *ProvableBroadcaster) BroadcastVALMsg(priKey ed25519.PrivateKey, dataSN uint64, data, proof []byte) error {
	p.logger.Debug("broadcasting VAL message", "DataSN", dataSN)

	msgType, ok := p.msgTypes["VAL"]
	if !ok {
		return errors.New("type of 'VAL' is not defined")
	}

	val := VALMsg{Pbname: p.pbName, Proposer: p.name, DataSN: dataSN, Data: data, Proof: proof}
	payload, err := utils.EncodeBytes(val)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(priKey, payload)

	for name, addr := range p.clusterAddr {
		port := p.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := p.connPool.GetConn(target)
		if err != nil {
			return err
		}
		if err := conn.SendMsg(netConn, msgType, val, sig); err != nil {
			_ = p.connPool.ReturnConn(netConn)
			return err
		}
		if err := p.connPool.ReturnConn(netConn); err != nil {
			return err
		}
	}

	hash := hashValue(data)
	p.lock.Lock()
	p.ensureInstance(dataSN, p.name)
	p.valCache[dataSN][p.name] = cloneBytes(data)
	p.proofCache[dataSN][p.name] = cloneBytes(proof)
	p.valueHashCache[dataSN][p.name] = cloneBytes(hash)
	p.lock.Unlock()

	return nil
}

// HandlePBValMsg processes a VAL message.
func (p *ProvableBroadcaster) HandlePBValMsg(priKey ed25519.PrivateKey, msg *VALMsg) error {
	if msg == nil {
		return errors.New("nil VAL message")
	}

	// Verify message belongs to this instance (compare prefix without node identifier)
	msgNodeIdx := strings.LastIndex(msg.Pbname, "-node")
	myNodeIdx := strings.LastIndex(p.pbName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Pbname[:msgNodeIdx] != p.pbName[:myNodeIdx] {
		return nil // Silently ignore messages for other instances
	}

	if !ValueValidation(p.pbName, msg.DataSN, msg.Data, msg.Proof) {
		p.logger.Debug("value validation failed", "proposer", msg.Proposer, "DataSN", msg.DataSN)
		return nil
	}

	valueHash := hashValue(msg.Data)

	var (
		shouldOutput   bool
		shouldSendEcho bool
	)

	p.lock.Lock()
	p.ensureInstance(msg.DataSN, msg.Proposer)
	if p.valueHandled[msg.DataSN][msg.Proposer] {
		p.lock.Unlock()
		return nil
	}
	p.valueHandled[msg.DataSN][msg.Proposer] = true
	if !p.valueDelivered[msg.DataSN][msg.Proposer] {
		p.valueDelivered[msg.DataSN][msg.Proposer] = true
		shouldOutput = true
	}
	p.valCache[msg.DataSN][msg.Proposer] = cloneBytes(msg.Data)
	p.proofCache[msg.DataSN][msg.Proposer] = cloneBytes(msg.Proof)
	p.valueHashCache[msg.DataSN][msg.Proposer] = cloneBytes(valueHash)
	shouldSendEcho = true
	p.lock.Unlock()

	if shouldOutput {
		//p.logger.Debug("output value", "proposer", msg.Proposer, "DataSN", msg.DataSN)
		out := ValueOutput{
			Proposer: msg.Proposer,
			DataSN:   msg.DataSN,
			Data:     cloneBytes(msg.Data),
			Proof:    cloneBytes(msg.Proof),
		}
		p.valueCh <- out
	}

	if shouldSendEcho {
		if err := p.sendEcho(priKey, msg.Proposer, msg.DataSN, valueHash); err != nil {
			return err
		}

		p.logger.Debug("sent ECHO to "+msg.Proposer, "DataSN", msg.DataSN)
	}
	return nil
}

// HandlePBEchoMsg handles ECHO messages (only meaningful for the proposer).
func (p *ProvableBroadcaster) HandlePBEchoMsg(msg *ECHOMsg) error {
	if msg == nil {
		return errors.New("nil ECHO message")
	}

	// Verify message belongs to this instance (compare prefix without node identifier)
	msgNodeIdx := strings.LastIndex(msg.Pbname, "-node")
	myNodeIdx := strings.LastIndex(p.pbName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Pbname[:msgNodeIdx] != p.pbName[:myNodeIdx] {
		return nil // Silently ignore messages for other instances
	}

	if msg.Proposer != p.name {
		return nil
	}

	p.lock.Lock()
	p.ensureInstance(msg.DataSN, msg.Proposer)

	if p.lockDelivered[msg.DataSN][msg.Proposer] {
		p.lock.Unlock()
		return nil
	}
	if p.echoFromSender[msg.DataSN][msg.Proposer][msg.Sender] {
		p.lock.Unlock()
		return nil
	}

	p.echoFromSender[msg.DataSN][msg.Proposer][msg.Sender] = true
	p.echoSigs[msg.DataSN][msg.Proposer] = append(p.echoSigs[msg.DataSN][msg.Proposer], cloneBytes(msg.ShareSig))

	if len(p.echoSigs[msg.DataSN][msg.Proposer]) < p.threshold {
		p.lock.Unlock()
		return nil
	}

	valueHash := p.valueHashCache[msg.DataSN][msg.Proposer]
	if len(valueHash) == 0 {
		if data := p.valCache[msg.DataSN][msg.Proposer]; len(data) > 0 {
			valueHash = hashValue(data)
			p.valueHashCache[msg.DataSN][msg.Proposer] = cloneBytes(valueHash)
		}
	}
	if len(valueHash) == 0 {
		p.lock.Unlock()
		return errors.New("missing value hash for lock output")
	}

	partials := append([][]byte(nil), p.echoSigs[msg.DataSN][msg.Proposer]...)
	p.lockDelivered[msg.DataSN][msg.Proposer] = true
	p.lock.Unlock()

	digestBytes, err := p.echoDigestBytes(msg.Proposer, msg.DataSN, valueHash)
	if err != nil {
		p.resetLockState(msg.DataSN, msg.Proposer)
		return err
	}

	var finalSig []byte
	if p.useThresholdCrypto {
		finalSig = sign.AssembleIntactTSPartial(partials, p.tsPub, digestBytes, p.threshold, p.n)
		ok, verr := sign.VerifyTS(p.tsPub, digestBytes, finalSig)
		if verr != nil || !ok {
			p.resetLockState(msg.DataSN, msg.Proposer)
			if verr != nil {
				return verr
			}
			return errors.New("invalid lock threshold signature")
		}
	} else {
		// Simulation mode: use dummy signature
		finalSig = []byte("dummy_pb_lock_sig")
	}

	out := LockOutput{
		Proposer:  msg.Proposer,
		DataSN:    msg.DataSN,
		ValueHash: cloneBytes(valueHash),
		LockSig:   cloneBytes(finalSig),
	}
	p.logger.Debug("output lock", "proposer", msg.Proposer, "DataSN", msg.DataSN)
	p.lockCh <- out

	return nil
}

func (p *ProvableBroadcaster) sendEcho(priKey ed25519.PrivateKey, proposer string, dataSN uint64, valueHash []byte) error {
	msgType, ok := p.msgTypes["ECHO"]
	if !ok {
		return errors.New("type of 'ECHO' is not defined")
	}

	digestBytes, err := p.echoDigestBytes(proposer, dataSN, valueHash)
	if err != nil {
		return err
	}

	var partialSig []byte
	if p.useThresholdCrypto {
		if p.tsPriv == nil {
			return errors.New("ts private key not set")
		}
		partialSig = sign.SignTSPartial(p.tsPriv, digestBytes)
	} else {
		// Simulation mode: use dummy signature
		partialSig = []byte("dummy_pb_echo_sig")
	}

	echo := ECHOMsg{
		Pbname:   p.pbName,
		Sender:   p.name,
		Proposer: proposer,
		DataSN:   dataSN,
		ShareSig: partialSig,
	}

	payload, err := utils.EncodeBytes(echo)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(priKey, payload)

	addr, ok1 := p.clusterAddr[proposer]
	port, ok2 := p.clusterPort[proposer]
	if !ok1 || !ok2 {
		return errors.New("unknown proposer address")
	}

	target := addr + ":" + strconv.Itoa(port)
	netConn, err := p.connPool.GetConn(target)
	if err != nil {
		return err
	}
	if err := conn.SendMsg(netConn, msgType, echo, sig); err != nil {
		_ = p.connPool.ReturnConn(netConn)
		return err
	}
	if err := p.connPool.ReturnConn(netConn); err != nil {
		return err
	}

	return nil
}

func (p *ProvableBroadcaster) ensureInstance(sn uint64, proposer string) {
	if _, ok := p.valueHandled[sn]; !ok {
		p.valueHandled[sn] = make(map[string]bool)
	}
	if _, ok := p.valueDelivered[sn]; !ok {
		p.valueDelivered[sn] = make(map[string]bool)
	}
	if _, ok := p.lockDelivered[sn]; !ok {
		p.lockDelivered[sn] = make(map[string]bool)
	}
	if _, ok := p.valCache[sn]; !ok {
		p.valCache[sn] = make(map[string][]byte)
	}
	if _, ok := p.proofCache[sn]; !ok {
		p.proofCache[sn] = make(map[string][]byte)
	}
	if _, ok := p.valueHashCache[sn]; !ok {
		p.valueHashCache[sn] = make(map[string][]byte)
	}
	if _, ok := p.echoSigs[sn]; !ok {
		p.echoSigs[sn] = make(map[string][][]byte)
	}
	if _, ok := p.echoFromSender[sn]; !ok {
		p.echoFromSender[sn] = make(map[string]map[string]bool)
	}
	if _, ok := p.echoFromSender[sn][proposer]; !ok {
		p.echoFromSender[sn][proposer] = make(map[string]bool)
	}
}

func (p *ProvableBroadcaster) echoDigestBytes(proposer string, dataSN uint64, valueHash []byte) ([]byte, error) {
	digest := EchoDigest{
		Tag:       "LOCK",
		Proposer:  proposer,
		DataSN:    dataSN,
		ValueHash: valueHash,
	}
	return utils.EncodeBytes(digest)
}

func (p *ProvableBroadcaster) resetLockState(sn uint64, proposer string) {
	p.lock.Lock()
	if _, ok := p.lockDelivered[sn]; ok {
		p.lockDelivered[sn][proposer] = false
	}
	p.lock.Unlock()
}

func hashValue(data []byte) []byte {
	sum := sha256.Sum256(data)
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

func cloneBytes(src []byte) []byte {
	if src == nil {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}
