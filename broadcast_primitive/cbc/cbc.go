package cbc

import (
	"bytes"
	"crypto/ed25519"
	"errors"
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

// Implementation of CBC using BLS threshold signatures

// Echo Broadcast[Rei, 1994]
// 	upon c-broadcast(m): 												// only Ps
// 		send message (SEND, m) to all
// 	upon receiving a message (SEND, m) from Ps:
// 		σ ← sign_i(ECHO‖s‖m)
// 		send message (ECHO, m, σ) to Ps
// 	upon receiving (n+f+1)/2 messages (ECHO, m, σ_j) with valid σ_j:	// only Ps
//		let Σ be the list of all received signatures σ_j
// 		send message (FINAL, m, Σ) to all
// 	upon receiving a message (FINAL, m, Σ) from Ps with d ((n+f+1)/2) valid signatures in Σ:
// 		c-deliver(m)

// The proposer alone broadcasts FINAL. Receivers verify and notify local
// consumers without relaying it: CBC does not require totality for a faulty
// proposer. With compact threshold certificates, one CBC uses O(n) messages.
// Certificate and payload recovery are handled by the consumer of this primitive.

type CbcMsgType map[string]uint8

type Decision struct {
	Proposer string
	DataSN   uint64
	Data     []byte
	DataHash []byte
	FinalSig []byte
}

// Certificate is emitted as soon as a FINAL threshold signature is verified.
// It intentionally does not require the proposal payload to be locally present.
type Certificate struct {
	PayloadAvailable bool // Matching VAL is already being delivered on dataCh.
	DataSN           uint64
	Proposer         string
	DataHash         []byte
	FinalSig         []byte
}

// Diagnostics contains observation-only CBC counters. These values do not
// participate in protocol decisions and are safe to export at benchmark end.
type Diagnostics struct {
	FinalBeforeValueCount    uint64
	FinalBeforeValueWaitTime time.Duration
	VALSendFailures          uint64
	FINALSendFailures        uint64
}

type ConsistentBroadcaster struct {
	name                 string
	cbcName              string
	addrWithPort         string
	clusterAddr          map[string]string // name -> addr
	clusterPort          map[string]int    // name -> port
	clusterAddrWithPorts map[string]uint8  // addr:port -> index
	connPool             *conn.NetworkTransport
	msgTypes             CbcMsgType

	// parameters
	n int
	f int
	t int // threshold parameter for TS (t=n-f assume n=3f+1)

	// crypto control
	useThresholdCrypto bool

	// threshold signature keys
	tsPub  *share.PubPoly
	tsPriv *share.PriShare

	// state
	lock           sync.Mutex
	echoedHashes   map[uint64]map[string][]byte          // first signed digest; never changed by recovery
	certHashes     map[uint64]map[string][]byte          // first verified certificate digest
	echoSigs       map[uint64]map[string][][]byte        // DataSN -> Proposer -> partial sig list
	echoFromSender map[uint64]map[string]map[string]bool // DataSN -> Proposer -> sender -> seen
	valCache       map[uint64]map[string][]byte          // DataSN -> Proposer -> data
	finalSent      map[uint64]map[string]bool            // proposer-only: whether FINAL was sent
	certified      map[uint64]map[string]bool            // whether a valid FINAL certificate was emitted
	delivered      map[uint64]map[string]bool            // whether delivered already
	pendingFinal   map[uint64]map[string]*FINALMsg       // DataSN -> Proposer -> FINAL message (arrived before VAL)
	pendingFinalAt map[uint64]map[string]time.Time       // first arrival time for a FINAL waiting on VAL
	released       map[uint64]bool                       // delivered DataSNs whose message caches were discarded
	diagnostics    Diagnostics

	logger        hclog.Logger
	dataCh        chan Decision
	certificateCh chan Certificate
}

func (c *ConsistentBroadcaster) ReturnDataChan() chan Decision { return c.dataCh }

// ReturnCertificateChan exposes verified FINAL certificates independently of
// payload delivery. Consumers that only need complete values may ignore it.
func (c *ConsistentBroadcaster) ReturnCertificateChan() chan Certificate { return c.certificateCh }

// NewCBCer constructs a CBC instance.
func NewCBCer(name, cbcName, addrWithPort string,
	clusterAddr map[string]string,
	clusterPort map[string]int,
	clusterAddrWithPorts map[string]uint8,
	msgTypes CbcMsgType,
	connPool *conn.NetworkTransport,
	f, n, t, logLevel int,
	tsPub *share.PubPoly,
	tsPriv *share.PriShare,
	useThresholdCrypto bool,
) *ConsistentBroadcaster {
	return &ConsistentBroadcaster{
		name:                 name,
		cbcName:              cbcName,
		addrWithPort:         addrWithPort,
		clusterAddr:          clusterAddr,
		clusterPort:          clusterPort,
		clusterAddrWithPorts: clusterAddrWithPorts,
		connPool:             connPool,
		msgTypes:             msgTypes,
		f:                    f,
		n:                    n,
		// REVIEW - threshold signature quorum number
		t:                  t,
		tsPub:              tsPub,
		tsPriv:             tsPriv,
		useThresholdCrypto: useThresholdCrypto,
		echoedHashes:       make(map[uint64]map[string][]byte),
		certHashes:         make(map[uint64]map[string][]byte),
		echoSigs:           make(map[uint64]map[string][][]byte),
		echoFromSender:     make(map[uint64]map[string]map[string]bool),
		valCache:           make(map[uint64]map[string][]byte),
		finalSent:          make(map[uint64]map[string]bool),
		certified:          make(map[uint64]map[string]bool),
		delivered:          make(map[uint64]map[string]bool),
		pendingFinal:       make(map[uint64]map[string]*FINALMsg),
		pendingFinalAt:     make(map[uint64]map[string]time.Time),
		released:           make(map[uint64]bool),
		logger: hclog.New(&hclog.LoggerOptions{
			Name:   cbcName,
			Output: hclog.DefaultOutput,
			Level:  hclog.Level(logLevel),
		}),
		dataCh:        make(chan Decision, n),
		certificateCh: make(chan Certificate, n),
	}
}

// CachedPayload allows a READY voter to answer a digest-specific lookup even
// if the proposer never sent it the certificate. This does not certify a VAL.
func (c *ConsistentBroadcaster) CachedPayload(proposer string, sn uint64, digest []byte) []byte {
	c.lock.Lock()
	data := c.valCache[sn][proposer]
	c.lock.Unlock()
	// Cache entries are immutable copies. Release only removes the map entry.
	if len(data) == 0 || !bytes.Equal(utils.GenMsgHashSum(data), digest) {
		return nil
	}
	return bytes.Clone(data)
}

// Release discards all message and payload caches for a delivered DataSN while
// retaining a small tombstone so late duplicates cannot recreate the state.
func (c *ConsistentBroadcaster) Release(dataSN uint64) {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.released[dataSN] = true
	delete(c.echoedHashes, dataSN)
	delete(c.certHashes, dataSN)
	delete(c.echoSigs, dataSN)
	delete(c.echoFromSender, dataSN)
	delete(c.valCache, dataSN)
	delete(c.finalSent, dataSN)
	delete(c.certified, dataSN)
	delete(c.delivered, dataSN)
	delete(c.pendingFinal, dataSN)
	delete(c.pendingFinalAt, dataSN)
}

// DiagnosticsSnapshot returns a consistent copy of observation-only counters.
func (c *ConsistentBroadcaster) DiagnosticsSnapshot() Diagnostics {
	c.lock.Lock()
	defer c.lock.Unlock()
	return c.diagnostics
}

// IsReleased reports whether a DataSN has already been delivered and pruned.
func (c *ConsistentBroadcaster) IsReleased(dataSN uint64) bool {
	c.lock.Lock()
	defer c.lock.Unlock()
	return c.released[dataSN]
}

// ensure maps exist
func (c *ConsistentBroadcaster) ensureMaps(sn uint64, proposer string) {
	if c.echoedHashes[sn] == nil {
		c.echoedHashes[sn] = make(map[string][]byte)
	}
	if c.certHashes[sn] == nil {
		c.certHashes[sn] = make(map[string][]byte)
	}
	if _, ok := c.echoSigs[sn]; !ok {
		c.echoSigs[sn] = make(map[string][][]byte)
	}
	if _, ok := c.echoFromSender[sn]; !ok {
		c.echoFromSender[sn] = make(map[string]map[string]bool)
	}
	if _, ok := c.echoFromSender[sn][proposer]; !ok {
		c.echoFromSender[sn][proposer] = make(map[string]bool)
	}
	if _, ok := c.valCache[sn]; !ok {
		c.valCache[sn] = make(map[string][]byte)
	}
	if _, ok := c.finalSent[sn]; !ok {
		c.finalSent[sn] = make(map[string]bool)
	}
	if _, ok := c.certified[sn]; !ok {
		c.certified[sn] = make(map[string]bool)
	}
	if _, ok := c.delivered[sn]; !ok {
		c.delivered[sn] = make(map[string]bool)
	}
	if _, ok := c.pendingFinal[sn]; !ok {
		c.pendingFinal[sn] = make(map[string]*FINALMsg)
	}
	if _, ok := c.pendingFinalAt[sn]; !ok {
		c.pendingFinalAt[sn] = make(map[string]time.Time)
	}
}

// REVIEW - cbc quorum number (n+f+1)/2
func (c *ConsistentBroadcaster) quorum() int {
	// quorum is n-f assume n=3f+1
	return c.n - c.f
}

func (c *ConsistentBroadcaster) echoDigestBytes(proposer string, sn uint64, data []byte) ([]byte, error) {
	return c.echoDigestFromHash(proposer, sn, utils.GenMsgHashSum(data))
}

func (c *ConsistentBroadcaster) echoDigestFromHash(proposer string, sn uint64, dataHash []byte) ([]byte, error) {
	context := c.cbcName
	if i := strings.LastIndex(context, "-node"); i >= 0 {
		context = context[:i]
	}
	digest := EchoDigest{
		Context:  context,
		Tag:      "ECHO",
		Proposer: proposer,
		DataSN:   sn,
		DataHash: dataHash,
	}
	return utils.EncodeBytes(digest)
}

// VerifyCertificate verifies that finalSig certifies dataHash for the given
// proposer and DataSN. In simulation mode the cryptographic check is skipped.
func (c *ConsistentBroadcaster) VerifyCertificate(proposer string, sn uint64, dataHash, finalSig []byte) error {
	if len(dataHash) == 0 {
		return errors.New("CBC certificate is missing its data hash")
	}
	if !c.useThresholdCrypto {
		return nil
	}
	if len(finalSig) == 0 {
		return errors.New("CBC certificate is missing its threshold signature")
	}
	digestBytes, err := c.echoDigestFromHash(proposer, sn, dataHash)
	if err != nil {
		return err
	}
	ok, err := sign.VerifyTS(c.tsPub, digestBytes, finalSig)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("invalid CBC threshold signature")
	}
	return nil
}

// BroadcastVALMsg: proposer sends (VAL, data) to all.
func (c *ConsistentBroadcaster) BroadcastVALMsg(priKey ed25519.PrivateKey, dataSN uint64, data []byte) error {
	c.logger.Debug("broadcast VAL for", "DataSN", dataSN)

	msgType, ok := c.msgTypes["VAL"]
	if !ok {
		return errors.New("type of 'VAL' is not defined")
	}
	val := VALMsg{Cbcname: c.cbcName, Proposer: c.name, DataSN: dataSN, Data: data}
	payload, err := utils.EncodeBytes(val)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(priKey, payload)
	// Cache before sending. ECHOs can return while the sequential VAL fan-out is
	// still in progress; the quorum-crossing ECHO must always see proposer data.
	c.lock.Lock()
	if c.released[dataSN] {
		c.lock.Unlock()
		return nil
	}
	c.ensureMaps(dataSN, c.name)
	if old := c.valCache[dataSN][c.name]; old != nil && !bytes.Equal(old, data) {
		c.lock.Unlock()
		return errors.New("conflicting local CBC proposal")
	}
	c.valCache[dataSN][c.name] = bytes.Clone(data)
	c.lock.Unlock()
	for name, addr := range c.clusterAddr {
		_ = name // iteration order; not used here beyond building address
		port := c.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := c.connPool.GetConn(target)
		if err != nil {
			c.lock.Lock()
			c.diagnostics.VALSendFailures++
			c.lock.Unlock()
			continue
		}
		if err := conn.SendMsg(netConn, msgType, val, sig); err != nil {
			c.lock.Lock()
			c.diagnostics.VALSendFailures++
			c.lock.Unlock()
			_ = c.connPool.ReturnConn(netConn)
			continue
		}
		if err := c.connPool.ReturnConn(netConn); err != nil {
			continue
		}
	}
	return nil
}

// HandleCBCValMsg: upon receiving VAL from proposer, sign and send ECHO back to proposer only.
func (c *ConsistentBroadcaster) HandleCBCValMsg(priKey ed25519.PrivateKey, msg *VALMsg) error {
	// Verify message belongs to this instance (compare prefix without node identifier)
	msgNodeIdx := strings.LastIndex(msg.Cbcname, "-node")
	myNodeIdx := strings.LastIndex(c.cbcName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Cbcname[:msgNodeIdx] != c.cbcName[:myNodeIdx] {
		return nil // Silently ignore messages for other instances
	}

	// Cache the data for later verification when FINAL arrives
	c.lock.Lock()
	if c.released[msg.DataSN] {
		c.lock.Unlock()
		return nil
	}
	c.ensureMaps(msg.DataSN, msg.Proposer)
	incomingHash := utils.GenMsgHashSum(msg.Data)
	if certified := c.certHashes[msg.DataSN][msg.Proposer]; len(certified) > 0 && !bytes.Equal(certified, incomingHash) {
		c.lock.Unlock()
		return errors.New("CBC VAL does not match the certified value")
	}
	previous := c.echoedHashes[msg.DataSN][msg.Proposer]
	shouldEcho := len(previous) == 0 || bytes.Equal(previous, incomingHash)
	if !shouldEcho && !bytes.Equal(c.certHashes[msg.DataSN][msg.Proposer], incomingHash) {
		c.lock.Unlock()
		return errors.New("conflicting CBC VAL for an already signed position")
	}
	if shouldEcho && len(previous) == 0 {
		c.echoedHashes[msg.DataSN][msg.Proposer] = bytes.Clone(incomingHash)
	}
	// Recovery may replace a previously voted payload only with the certified
	// value; it must never produce a second ECHO for that different value.
	c.valCache[msg.DataSN][msg.Proposer] = bytes.Clone(msg.Data)
	// Check if there's a pending FINAL message for this data
	pendingFinalMsg := c.pendingFinal[msg.DataSN][msg.Proposer]
	pendingSince := c.pendingFinalAt[msg.DataSN][msg.Proposer]
	if pendingFinalMsg != nil {
		// Remove from pending
		delete(c.pendingFinal[msg.DataSN], msg.Proposer)
		delete(c.pendingFinalAt[msg.DataSN], msg.Proposer)
	}
	c.lock.Unlock()
	if !pendingSince.IsZero() {
		c.lock.Lock()
		c.diagnostics.FinalBeforeValueWaitTime += time.Since(pendingSince)
		c.lock.Unlock()
	}

	// If there was a pending FINAL message, process it now that we have the VAL data
	if pendingFinalMsg != nil {
		c.logger.Debug("processing pending FINAL after VAL received", "DataSN", msg.DataSN, "proposer", msg.Proposer)
		go c.HandleCBCFinalMsg(priKey, pendingFinalMsg)
	}

	if !shouldEcho {
		return nil
	}
	// compute digest to sign
	digestBytes, err := c.echoDigestBytes(msg.Proposer, msg.DataSN, msg.Data)
	if err != nil {
		return err
	}
	// create TS partial signature or dummy value
	var parSig []byte
	if c.useThresholdCrypto {
		if c.tsPriv == nil {
			return errors.New("ts private key not set")
		}
		parSig = sign.SignTSPartial(c.tsPriv, digestBytes)
	} else {
		// Simulation mode: use dummy signature
		parSig = []byte("dummy_cbc_echo_sig")
	}

	echo := ECHOMsg{
		Cbcname:    c.cbcName,
		Sender:     c.name,
		Proposer:   msg.Proposer,
		DataSN:     msg.DataSN,
		PartialSig: parSig,
	}

	payload, err := utils.EncodeBytes(echo)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(priKey, payload)

	// send only to proposer
	addr, ok1 := c.clusterAddr[msg.Proposer]
	port, ok2 := c.clusterPort[msg.Proposer]
	if !ok1 || !ok2 {
		return errors.New("unknown proposer address")
	}
	target := addr + ":" + strconv.Itoa(port)
	netConn, err := c.connPool.GetConn(target)
	if err != nil {
		return err
	}
	if err := conn.SendMsg(netConn, c.msgTypes["ECHO"], echo, sig); err != nil {
		_ = c.connPool.ReturnConn(netConn)
		return err
	}
	if err := c.connPool.ReturnConn(netConn); err != nil {
		return err
	}

	c.logger.Debug("sent ECHO to "+msg.Proposer, "DataSN", msg.DataSN)

	return nil
}

// HandleCBCEchoMsg: proposer collects partial signatures; once quorum achieved, assemble and broadcast FINAL to all.
func (c *ConsistentBroadcaster) HandleCBCEchoMsg(priKey ed25519.PrivateKey, msg *ECHOMsg) error {
	// Verify message belongs to this instance (compare prefix without node identifier)
	msgNodeIdx := strings.LastIndex(msg.Cbcname, "-node")
	myNodeIdx := strings.LastIndex(c.cbcName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Cbcname[:msgNodeIdx] != c.cbcName[:myNodeIdx] {
		return nil // Silently ignore messages for other instances
	}

	// only proposer for this instance should aggregate
	if msg.Proposer != c.name {
		// ignore echoes not addressed to us
		return nil
	}

	var (
		data     []byte
		partials [][]byte
	)

	c.lock.Lock()
	if c.released[msg.DataSN] {
		c.lock.Unlock()
		return nil
	}
	c.ensureMaps(msg.DataSN, msg.Proposer)
	// de-dup senders
	if c.echoFromSender[msg.DataSN][msg.Proposer][msg.Sender] {
		c.lock.Unlock()
		return nil
	}
	c.echoFromSender[msg.DataSN][msg.Proposer][msg.Sender] = true
	c.echoSigs[msg.DataSN][msg.Proposer] = append(c.echoSigs[msg.DataSN][msg.Proposer], msg.PartialSig)
	data = c.valCache[msg.DataSN][msg.Proposer]
	haveData := (data != nil)
	count := len(c.echoSigs[msg.DataSN][msg.Proposer])
	need := c.quorum()
	alreadySent := c.finalSent[msg.DataSN][msg.Proposer]
	if alreadySent || !haveData || count < need {
		c.lock.Unlock()
		return nil
	}
	partials = append([][]byte(nil), c.echoSigs[msg.DataSN][msg.Proposer]...)
	c.finalSent[msg.DataSN][msg.Proposer] = true // mark before unlocking to avoid duplicate broadcasts
	c.lock.Unlock()

	resetFinalSent := func() {
		c.lock.Lock()
		if !c.released[msg.DataSN] {
			c.ensureMaps(msg.DataSN, msg.Proposer)
			c.finalSent[msg.DataSN][msg.Proposer] = false
		}
		c.lock.Unlock()
	}

	// Compute digest for threshold signature
	digestBytes, err := c.echoDigestBytes(msg.Proposer, msg.DataSN, data)
	if err != nil {
		resetFinalSent()
		return err
	}

	var intact []byte
	if c.useThresholdCrypto {
		intact = sign.AssembleIntactTSPartial(partials, c.tsPub, digestBytes, c.t, c.n)
		ok, verr := sign.VerifyTS(c.tsPub, digestBytes, intact)
		if verr != nil || !ok {
			resetFinalSent()
			if verr != nil {
				return verr
			}
			return errors.New("failed to verify assembled TS signature")
		}
	} else {
		// Simulation mode: use dummy signature
		intact = []byte("dummy_cbc_final_sig")
	}

	c.logger.Debug("broadcast FINAL for", "DataSN", msg.DataSN, "proposer", msg.Proposer)
	if err := c.broadcastFINAL(priKey, msg.DataSN, msg.Proposer, data, intact); err != nil {
		resetFinalSent()
		c.logger.Error("failed to broadcast FINAL", "error", err)
		return err
	}
	return nil
}

func (c *ConsistentBroadcaster) broadcastFINAL(priKey ed25519.PrivateKey, dataSN uint64, proposer string, data []byte, finalSig []byte) error {
	return c.broadcastFINALCertificate(priKey, dataSN, proposer, utils.GenMsgHashSum(data), finalSig)
}

func (c *ConsistentBroadcaster) broadcastFINALCertificate(
	priKey ed25519.PrivateKey,
	dataSN uint64,
	proposer string,
	dataHash []byte,
	finalSig []byte,
) error {
	msgType, ok := c.msgTypes["FINAL"]
	if !ok {
		return errors.New("type of 'FINAL' is not defined")
	}
	fin := FINALMsg{
		Cbcname:  c.cbcName,
		Sender:   c.name,
		Proposer: proposer,
		DataSN:   dataSN,
		DataHash: append([]byte(nil), dataHash...),
		FinalSig: finalSig,
	}
	payload, err := utils.EncodeBytes(fin)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(priKey, payload)
	for name, addr := range c.clusterAddr {
		port := c.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := c.connPool.GetConn(target)
		if err != nil {
			c.lock.Lock()
			c.diagnostics.FINALSendFailures++
			c.lock.Unlock()
			continue
		}
		if err := conn.SendMsg(netConn, msgType, fin, sig); err != nil {
			c.lock.Lock()
			c.diagnostics.FINALSendFailures++
			c.lock.Unlock()
			_ = c.connPool.ReturnConn(netConn)
			continue
		}
		if err := c.connPool.ReturnConn(netConn); err != nil {
			continue
		}
	}
	c.lock.Lock()
	if c.released[dataSN] {
		c.lock.Unlock()
		return nil
	}
	c.ensureMaps(dataSN, proposer)
	c.finalSent[dataSN][proposer] = true
	c.lock.Unlock()
	return nil
}

// HandleCBCFinalMsg verifies and emits the FINAL certificate immediately. Full
// payload delivery remains deferred until a matching VAL is locally available.
// Receiving FINAL never broadcasts it; only the proposer quorum path sends FINAL.
func (c *ConsistentBroadcaster) HandleCBCFinalMsg(priKey ed25519.PrivateKey, msg *FINALMsg) error {
	// Verify message belongs to this instance (compare prefix without node identifier)
	msgNodeIdx := strings.LastIndex(msg.Cbcname, "-node")
	myNodeIdx := strings.LastIndex(c.cbcName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Cbcname[:msgNodeIdx] != c.cbcName[:myNodeIdx] {
		return nil // Silently ignore messages for other instances
	}
	// Released slots cannot produce another output. Avoid even a cache lookup
	// for their late FINALs; VerifyCertificate itself still validates PULL proofs.
	if c.IsReleased(msg.DataSN) {
		return nil
	}
	if err := c.VerifyCertificate(msg.Proposer, msg.DataSN, msg.DataHash, msg.FinalSig); err != nil {
		c.logger.Error("failed to verify FINAL threshold signature", "error", err)
		return err
	}

	c.lock.Lock()
	if c.released[msg.DataSN] {
		c.lock.Unlock()
		return nil
	}
	c.ensureMaps(msg.DataSN, msg.Proposer)
	if old := c.certHashes[msg.DataSN][msg.Proposer]; len(old) > 0 && !bytes.Equal(old, msg.DataHash) {
		c.lock.Unlock()
		return errors.New("conflicting CBC FINAL certificate")
	}
	c.certHashes[msg.DataSN][msg.Proposer] = bytes.Clone(msg.DataHash)
	emitCertificate := !c.certified[msg.DataSN][msg.Proposer]
	if emitCertificate {
		c.certified[msg.DataSN][msg.Proposer] = true
	}
	valData := c.valCache[msg.DataSN][msg.Proposer]
	if valData == nil || !bytes.Equal(utils.GenMsgHashSum(valData), msg.DataHash) {
		c.logger.Debug("caching FINAL message until VAL arrives", "DataSN", msg.DataSN, "proposer", msg.Proposer)
		if c.pendingFinal[msg.DataSN][msg.Proposer] == nil {
			c.diagnostics.FinalBeforeValueCount++
			c.pendingFinalAt[msg.DataSN][msg.Proposer] = time.Now()
		}
		c.pendingFinal[msg.DataSN][msg.Proposer] = msg
		c.lock.Unlock()
		if emitCertificate {
			c.certificateCh <- Certificate{
				DataSN:   msg.DataSN,
				Proposer: msg.Proposer,
				DataHash: append([]byte(nil), msg.DataHash...),
				FinalSig: append([]byte(nil), msg.FinalSig...),
			}
		}
		return nil
	}
	c.lock.Unlock()
	if emitCertificate {
		c.certificateCh <- Certificate{
			PayloadAvailable: true,
			DataSN:           msg.DataSN,
			Proposer:         msg.Proposer,
			DataHash:         append([]byte(nil), msg.DataHash...),
			FinalSig:         append([]byte(nil), msg.FinalSig...),
		}
	}
	if !bytes.Equal(utils.GenMsgHashSum(valData), msg.DataHash) {
		return errors.New("CBC VAL payload does not match the certified data hash")
	}

	c.lock.Lock()
	if c.released[msg.DataSN] {
		c.lock.Unlock()
		return nil
	}
	c.ensureMaps(msg.DataSN, msg.Proposer)
	if c.delivered[msg.DataSN][msg.Proposer] {
		c.lock.Unlock()
		c.logger.Debug("already delivered data for", "DataSN", msg.DataSN, "proposer", msg.Proposer)
		return nil
	}

	c.delivered[msg.DataSN][msg.Proposer] = true
	deliverData := bytes.Clone(valData)
	c.lock.Unlock()
	// deliver
	c.dataCh <- Decision{
		Proposer: msg.Proposer,
		DataSN:   msg.DataSN,
		Data:     deliverData,
		DataHash: append([]byte(nil), msg.DataHash...),
		FinalSig: append([]byte(nil), msg.FinalSig...),
	}

	c.logger.Debug("delivered data for", "DataSN", msg.DataSN, "proposer", msg.Proposer)

	return nil
}
