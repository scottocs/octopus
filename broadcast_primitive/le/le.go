package le

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/share"
)

// LeMsgType maps logical message names to transport byte tags.
type LeMsgType map[string]uint8

// LeaderDecision represents the deterministic leader selection outcome for a given instance.
type LeaderDecision struct {
	InstanceID uint64
	Leader     string
	Proof      []byte
}

// shareDigest is the domain separated message signed via TBLS for a leader election instance.
type shareDigest struct {
	Tag        string
	InstanceID uint64
}

// LeaderElection handles the distributed leader election flow using TBLS shares.
type LeaderElection struct {
	name                 string
	leName               string
	addrWithPort         string
	clusterAddr          map[string]string
	clusterPort          map[string]int
	clusterAddrWithPorts map[string]uint8
	connPool             *conn.NetworkTransport
	msgTypes             LeMsgType

	f         int
	n         int
	threshold int

	tsPub  *share.PubPoly
	tsPriv *share.PriShare

	// crypto control
	useThresholdCrypto bool

	peers []string

	lock sync.Mutex

	shareSent       map[uint64]bool
	customBroadcast func(uint8, interface{}) error
	shareFrom       map[uint64]map[string]bool
	shareCoins      map[uint64]*utils.CommonCoinContainer
	decided         map[uint64]bool

	logger   hclog.Logger
	decideCh chan LeaderDecision
}

// NewLeaderElection constructs a LeaderElection instance mirroring the PB wiring style.
func NewLeaderElection(
	name, leName, addrWithPort string,
	clusterAddr map[string]string,
	clusterPort map[string]int,
	clusterAddrWithPorts map[string]uint8,
	msgTypes LeMsgType,
	connPool *conn.NetworkTransport,
	f, n, logLevel int,
	tsPub *share.PubPoly,
	tsPriv *share.PriShare,
	useThresholdCrypto bool,
) *LeaderElection {
	threshold := n - f
	if threshold > n {
		threshold = n
	}

	peerNames := make([]string, 0, len(clusterAddr))
	for name := range clusterAddr {
		peerNames = append(peerNames, name)
	}
	sort.Strings(peerNames)

	return &LeaderElection{
		name:                 name,
		leName:               leName,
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
		peers:                peerNames,
		shareSent:            make(map[uint64]bool),
		shareFrom:            make(map[uint64]map[string]bool),
		shareCoins:           make(map[uint64]*utils.CommonCoinContainer),
		decided:              make(map[uint64]bool),
		logger: hclog.New(&hclog.LoggerOptions{
			Name:   leName,
			Output: hclog.DefaultOutput,
			Level:  hclog.Level(logLevel),
		}),
		decideCh: make(chan LeaderDecision, n),
	}
}

// ReturnDecisionChan exposes the channel that delivers the elected leader results.
func (l *LeaderElection) ReturnDecisionChan() chan LeaderDecision { return l.decideCh }

func (l *LeaderElection) SetBroadcaster(fn func(uint8, interface{}) error) { l.customBroadcast = fn }

// StartElection broadcasts the caller's TBLS share for the given instance ID.
func (l *LeaderElection) StartElection(priKey ed25519.PrivateKey, instanceID uint64) error {
	msgType, ok := l.msgTypes["SHARE"]
	if !ok {
		return errors.New("type of 'SHARE' is not defined")
	}

	if l.useThresholdCrypto && l.tsPriv == nil {
		return errors.New("ts private key not set")
	}
	l.lock.Lock()
	if l.shareSent[instanceID] {
		l.lock.Unlock()
		return nil
	}
	l.shareSent[instanceID] = true
	l.lock.Unlock()
	digest, err := l.shareDigestBytes(instanceID)
	if err != nil {
		return err
	}

	var partial []byte
	if l.useThresholdCrypto {
		if l.tsPriv == nil {
			return errors.New("ts private key not set")
		}
		partial = sign.SignTSPartial(l.tsPriv, digest)
	} else {
		// Simulation mode: use dummy signature
		partial = []byte("dummy_le_share_sig")
	}

	share := SHAREMsg{Lename: l.leName, Sender: l.name, InstanceID: instanceID, PartialSig: partial}
	if l.customBroadcast != nil {
		return l.customBroadcast(msgType, share)
	}
	payload, err := utils.EncodeBytes(share)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(priKey, payload)

	for name, addr := range l.clusterAddr {
		port := l.clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := l.connPool.GetConn(target)
		if err != nil {
			continue
		}
		if err := conn.SendMsg(netConn, msgType, share, sig); err != nil {
			_ = l.connPool.ReturnConn(netConn)
			continue
		}
		if err := l.connPool.ReturnConn(netConn); err != nil {
			continue
		}
	}

	l.logger.Debug("broadcast SHARE", "instance", instanceID)
	return nil
}

// HandleShareMsg records TBLS shares and outputs the elected leader once a quorum is met.
func (l *LeaderElection) HandleShareMsg(msg *SHAREMsg) error {
	if msg == nil {
		return errors.New("nil SHARE message")
	}

	// Verify message belongs to this instance (compare prefix without node identifier)
	msgNodeIdx := strings.LastIndex(msg.Lename, "-node")
	myNodeIdx := strings.LastIndex(l.leName, "-node")
	if msgNodeIdx == -1 || myNodeIdx == -1 || msg.Lename[:msgNodeIdx] != l.leName[:myNodeIdx] {
		return nil // Silently ignore messages for other instances
	}

	l.lock.Lock()
	l.ensureInstance(msg.InstanceID)
	if l.decided[msg.InstanceID] {
		l.lock.Unlock()
		return nil
	}
	if l.shareFrom[msg.InstanceID][msg.Sender] {
		l.lock.Unlock()
		return nil
	}

	l.shareFrom[msg.InstanceID][msg.Sender] = true
	container := l.shareCoins[msg.InstanceID]
	container.AddSignature(msg.Sender, msg.PartialSig)

	if !container.HasQuorum() {
		l.lock.Unlock()
		return nil
	}

	l.lock.Unlock()

	digest, err := l.shareDigestBytes(msg.InstanceID)
	if err != nil {
		l.logger.Error("failed to build digest", "instance", msg.InstanceID, "error", err)
		return err
	}

	var intact []byte
	if l.useThresholdCrypto {
		intact, err = container.ReconstructSignatureAndVerify(digest)
		if err != nil {
			return err
		}
	} else {
		// Simulation mode: generate deterministic random value from instance ID
		// This ensures all nodes derive the same random leader
		intact = digest // Use digest as pseudo-random value
	}
	l.lock.Lock()
	if l.decided[msg.InstanceID] {
		l.lock.Unlock()
		return nil
	}
	// Only successful recovery is terminal. Shares arriving during a failed
	// recovery remain available to the next retry instead of being discarded.
	l.decided[msg.InstanceID] = true
	l.lock.Unlock()

	leader := l.leaderFromSignature(intact)
	decision := LeaderDecision{InstanceID: msg.InstanceID, Leader: leader, Proof: cloneBytes(intact)}
	l.logger.Debug("leader elected", "instance", msg.InstanceID, "leader", leader)
	l.decideCh <- decision
	return nil
}

func (l *LeaderElection) leaderFromSignature(intact []byte) string {
	if len(l.peers) == 0 {
		return ""
	}
	hash := utils.HashBytes(intact)
	idx := binary.BigEndian.Uint64(hash[:8]) % uint64(len(l.peers))
	return l.peers[idx]
}

func (l *LeaderElection) ensureInstance(instanceID uint64) {
	if _, ok := l.shareFrom[instanceID]; !ok {
		l.shareFrom[instanceID] = make(map[string]bool)
	}
	if l.shareCoins[instanceID] == nil {
		l.shareCoins[instanceID] = utils.NewCommonCoinContainer(l.threshold, l.n, l.tsPub, l.useThresholdCrypto)
	}
}

func (l *LeaderElection) shareDigestBytes(instanceID uint64) ([]byte, error) {
	digest := shareDigest{Tag: "LEADER", InstanceID: instanceID}
	return utils.EncodeBytes(digest)
}

func cloneBytes(src []byte) []byte {
	if src == nil {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}
