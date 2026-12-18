// Package replica supplies the existing authenticated transport, threshold
// crypto and statistics to FIN. It contains no consensus decisions.
package replica

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/go-msgpack/codec"

	"go.dedis.ch/kyber/v3/sign/tbls"
	"octopus/broadcast_primitive/utils"
	"octopus/common/base"
	"octopus/common/control"
	"octopus/config"
	"octopus/conn"
	"octopus/sign"
)

const WireTag uint8 = 240

type Message struct {
	Sender string
	Kind   string
	ID     string
	Epoch  uint64
	Round  uint64
	Body   []byte
}

type Commit struct {
	ID           uint64 `json:"id"`
	Hash         string `json:"hash"`
	Transactions int    `json:"transactions"`
	Kind         string `json:"kind"`
}

type outbound struct {
	msg Message
	sig []byte
}
type coinState struct {
	sent   bool
	shares *utils.CommonCoinContainer
	seen   map[string]bool
	value  []byte
}

// Runtime state outside the exported statistics is owned by the protocol loop.
// Network writers are bounded per destination, as in the shared TCP transport.
type Runtime struct {
	control *control.Transport
	*base.BaseNode
	Conf        *config.Config
	Protocol    string
	In          chan Message
	Finished    chan bool
	stats       *base.Statistics
	writers     map[string]chan outbound
	coins       map[string]*coinState
	committed   map[uint64]bool
	mu          sync.Mutex
	Events      map[string]int64
	Order       []Commit
	finished    bool
	lastDone    time.Time
	stop        chan struct{}
	stopOnce    sync.Once
	measured    map[string]bool
	barrier     chan struct{}
	barrierOnce sync.Once
}

func New(conf *config.Config, protocol string) *Runtime {
	indices, count, q, index := base.PrepareBaseNodeParams(conf)
	b := base.NewBaseNode(conf.Name, index, count, q, indices, conf.ClusterAddr, conf.ClusterPort, conf.ClusterAddrWithPorts, conf.PublicKeyMap, conf.PrivateKey, conf.TsPublicKey, conf.TsPrivateKey, conf.IsFaulty, conf.MaxPool, conf.BatchSize, conf.TxSize, conf.LogLevel, protocol)
	b.ConfigureSilentFaults(conf.FaultyNumber, conf.FaultyNodes)
	b.ReflectedTypesMap = map[uint8]reflect.Type{WireTag: reflect.TypeOf(Message{}), control.Tag: reflect.TypeOf(control.Envelope{})}
	r := &Runtime{BaseNode: b, Conf: conf, Protocol: protocol, In: make(chan Message, 8192), Finished: make(chan bool, 1), stats: base.NewStatistics(), writers: map[string]chan outbound{}, coins: map[string]*coinState{}, committed: map[uint64]bool{}, Events: map[string]int64{}, stop: make(chan struct{})}
	r.control = control.New(b, protocol, b.ReflectedTypesMap, func(tag uint8, value interface{}) bool {
		m, ok := value.(Message)
		return tag == WireTag && ok && (m.Kind == "coin" || m.Kind == "raba" || m.Kind == "tcv" || m.Kind == "align" || m.Kind == "measured-done")
	})
	r.measured = map[string]bool{}
	r.barrier = make(chan struct{})
	return r
}

func (r *Runtime) Stats() *base.Statistics { return r.stats }

// PayloadCommitted is called only from the owning protocol event loop.
func (r *Runtime) PayloadCommitted(slot, producer uint64) bool {
	return r.committed[slot*uint64(r.NodeNum)+producer]
}
func (r *Runtime) StatisticsFinish() chan bool { return r.Finished }
func Encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Pack uses the same binary codec as conn.NetworkTransport. Payload bytes must
// not acquire an extra base64 layer inside a JSON-encoded opaque body.
func Pack(v any) []byte {
	var b bytes.Buffer
	if err := codec.NewEncoder(&b, &codec.MsgpackHandle{}).Encode(v); err != nil {
		panic(err)
	}
	return b.Bytes()
}
func Unpack(data []byte, v any) error {
	return codec.NewDecoder(bytes.NewReader(data), &codec.MsgpackHandle{}).Decode(v)
}
func Hash(v any) string { h := sha256.Sum256(Encode(v)); return hex.EncodeToString(h[:]) }

// Start installs the authenticated receiver before starting the protocol loop.
func (r *Runtime) Start(handle func(Message), tick func(), begin func()) {
	for name, addr := range r.ClusterAddr {
		ch := make(chan outbound, 4096)
		r.writers[name] = ch
		target := addr + ":" + strconv.Itoa(r.ClusterPort[name])
		go func() {
			for {
				select {
				case <-r.stop:
					return
				case job := <-ch:
					c, err := r.Trans.GetConn(target)
					if err == nil {
						err = conn.SendMsg(c, WireTag, job.msg, job.sig)
						_ = r.Trans.ReturnConn(c)
					}
					if err != nil {
						r.Count("send_errors", 1)
						r.Logger.Error("message send failed", "target", target, "error", err)
					}
				}
			}
		}()
	}
	go func() {
		for {
			select {
			case <-r.stop:
				return
			case raw := <-r.Trans.MsgChan():
				r.receiveWire(raw)

			}
		}
	}()
	r.stats.StartTime = time.Now()
	go func() {
		begin()
		timer := time.NewTicker(20 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-r.stop:
				return
			case m := <-r.In:
				if m.Kind == "measured-done" {
					r.recordMeasured(m.Sender)
				} else if m.Kind == "coin" {
					r.handleCoin(m)
				} else {
					handle(m)
				}
				tick()
			case <-timer.C:
				if r.finished && !r.AllMeasured() && time.Since(r.lastDone) >= 500*time.Millisecond {
					r.lastDone = time.Now()
					r.Broadcast(Message{Kind: "measured-done"})
				}
				tick()
			}
		}
	}()
}

func (r *Runtime) Send(to string, m Message) {
	m.Sender = r.Name
	job := outbound{m, sign.SignEd25519(r.PrivateKey, append(Encode(m), '\n'))}
	if ch, ok := r.writers[to]; ok {
		select {
		case ch <- job:
		case <-r.stop:
			return
		}
		r.Count("sent."+m.Kind, 1)
	}
}
func (r *Runtime) Broadcast(m Message) {
	m.Sender = r.Name
	if m.Kind == "coin" || m.Kind == "raba" || m.Kind == "tcv" || m.Kind == "align" || m.Kind == "measured-done" {
		if err := r.control.Broadcast(WireTag, m); err != nil {
			r.Count("send_errors", 1)
		}
		r.Count("sent."+m.Kind, int64(len(r.ClusterAddr)))
		return
	}
	job := outbound{m, sign.SignEd25519(r.PrivateKey, append(Encode(m), '\n'))}
	// Rotate destination order by sender to avoid a systematic node-0 advantage.
	for offset := 0; offset < r.NodeNum; offset++ {
		name := r.ClusterName[(r.Index+uint64(offset))%uint64(r.NodeNum)]
		if ch, ok := r.writers[name]; ok {
			select {
			case ch <- job:
			case <-r.stop:
				return
			}
			r.Count("sent."+m.Kind, 1)
		}
	}
}
func (r *Runtime) Count(name string, v int64) { r.mu.Lock(); r.Events[name] += v; r.mu.Unlock() }

func (r *Runtime) OrderSnapshot() []Commit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Commit(nil), r.Order...)
}
func (r *Runtime) EventSnapshot() map[string]int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]int64{}
	for k, v := range r.Events {
		out[k] = v
	}
	return out
}

// CheckPartialIndex checks authenticated sender/index binding only. The shared
// recovery backend verifies each cryptographic share, filters invalid shares on
// failure, and verifies the reconstructed signature. Pre-verifying here would
// duplicate pairing work compared with the existing protocols.
func (r *Runtime) CheckPartialIndex(sender string, sig []byte) bool {
	index, ok := r.ClusterIndex[sender]
	if !ok {
		return false
	}
	if !r.Conf.UseThresholdCrypto {
		return len(sig) > 0
	}
	i, err := tbls.SigShare(sig).Index()
	if err != nil || i != int(index) {
		return false
	}
	return true
}
func (r *Runtime) Partial(msg []byte) []byte {
	if !r.Conf.UseThresholdCrypto {
		return []byte("simulation")
	}
	return sign.SignTSPartial(r.TsPrivateKey, msg)
}

func (r *Runtime) coin(id string) *coinState {
	c := r.coins[id]
	if c == nil {
		c = &coinState{shares: utils.NewCommonCoinContainer(r.QuorumNum, r.NodeNum, r.TsPublicKey, r.Conf.UseThresholdCrypto), seen: map[string]bool{}}
		r.coins[id] = c
	}
	return c
}
func (r *Runtime) coinMessage(id string) []byte {
	return []byte("octopus-comparison/" + r.Protocol + "/coin/" + id)
}
func (r *Runtime) Coin(id string) ([]byte, bool) {
	c := r.coin(id)
	if !c.sent {
		c.sent = true
		r.Broadcast(Message{Kind: "coin", ID: id, Body: r.Partial(r.coinMessage(id))})
	}
	return c.value, len(c.value) > 0
}
func (r *Runtime) handleCoin(m Message) {
	c := r.coin(m.ID)
	if c.seen[m.Sender] || len(c.value) > 0 {
		return
	}
	msg := r.coinMessage(m.ID)
	if !r.CheckPartialIndex(m.Sender, m.Body) {
		r.Count("invalid_coin_shares", 1)
		return
	}
	c.seen[m.Sender] = true
	c.shares.AddSignature(m.Sender, m.Body)
	if !c.shares.HasQuorum() {
		return
	}
	if !r.Conf.UseThresholdCrypto {
		h := sha256.Sum256(msg)
		c.value = h[:]
		return
	}
	start := time.Now()
	s, err := c.shares.ReconstructSignatureAndVerify(msg)
	r.Count("coin_reconstruction_ns", time.Since(start).Nanoseconds())
	if err == nil {
		h := sha256.Sum256(s)
		c.value = h[:]
		r.Count("coin_reconstructions", 1)
	} else {
		r.Count("coin_reconstruction_errors", 1)
	}
}
func CoinIndex(value []byte, n int) int { return int(binary.BigEndian.Uint64(value[:8]) % uint64(n)) }

// Payload retains the established block/transaction accounting. Logical tx IDs
// are (producer,slot,position), so equal synthetic bytes are not extra commits.
func (r *Runtime) Payload(slot uint64) *base.Block {
	tx := make([][]byte, r.BatchSize)
	for i := range tx {
		tx[i] = make([]byte, r.TxSize)
		h := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%d", r.Name, slot, i)))
		copy(tx[i], h[:])
		for j := len(h); j < len(tx[i]); j++ {
			tx[i][j] = h[j%len(h)]
		}
	}
	return &base.Block{Proposer: r.Name, ProposerID: r.Index, Epoch: slot, Timestamp: time.Now().UnixNano(), Transactions: tx}
}
func (r *Runtime) PayloadValid(b *base.Block) bool {
	if b == nil || b.ProposerID >= uint64(r.NodeNum) || r.ClusterName[b.ProposerID] != b.Proposer || b.Timestamp <= 0 || len(b.Transactions) != r.BatchSize {
		return false
	}
	for _, tx := range b.Transactions {
		if len(tx) != r.TxSize {
			return false
		}
	}
	return true
}
func (r *Runtime) CommitBlock(b *base.Block, certified, agreement int64, kind string) {
	if b == nil || len(b.Transactions) == 0 || b.Epoch >= uint64(r.Conf.Round) {
		return
	}
	id := b.Epoch*uint64(r.NodeNum) + b.ProposerID
	if r.committed[id] {
		return
	}
	r.committed[id] = true
	now := time.Now().UnixNano()
	if certified < b.Timestamp {
		certified = b.Timestamp
	}
	if agreement < certified {
		agreement = certified
	}
	if agreement > now {
		agreement = now
	}
	r.stats.SetBroadcastStartTime(id, b.Timestamp)
	r.stats.SetBroadcastEndTime(id, certified)
	r.stats.SetAgreementStartTime(id, agreement)
	r.stats.SetFinalCommitTime(id, now)
	r.mu.Lock()
	r.Order = append(r.Order, Commit{ID: id, Hash: Hash(b), Transactions: len(b.Transactions), Kind: kind})
	r.Events["committed."+kind]++
	r.mu.Unlock()
}
func (r *Runtime) recordMeasured(sender string) {
	r.measured[sender] = true
	if len(r.measured) >= r.ActiveNodeCount() {
		r.barrierOnce.Do(func() { close(r.barrier) })
	}
}

func (r *Runtime) Complete() {
	if r.finished {
		return
	}
	r.finished = true
	r.lastDone = time.Now()
	r.recordMeasured(r.Name)
	r.Broadcast(Message{Kind: "measured-done"})
	r.BaseNode.CalculateAndLogStatistics(r.stats, r.BatchSize, uint64(r.Conf.Round), r.Finished)
}

func (r *Runtime) CompletionBarrier() <-chan struct{} { return r.barrier }
func (r *Runtime) AllMeasured() bool {
	select {
	case <-r.barrier:
		return true
	default:
		return false
	}
}
func (r *Runtime) ExportDetails(dir string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := sha256.Sum256(Encode(logEntries(r.Order)))
	data := map[string]any{"control_transport": r.control.Snapshot(), "protocol": r.Protocol, "quorum": r.QuorumNum, "events": r.Events, "order": r.Order, "ordered_log_hash": hex.EncodeToString(h[:]), "threshold_crypto": r.Conf.UseThresholdCrypto}
	return os.WriteFile(filepath.Join(dir, r.Name+"_protocol.json"), Encode(data), 0644)
}

func logEntries(order []Commit) []string {
	out := make([]string, len(order))
	for i, c := range order {
		out[i] = fmt.Sprintf("%d/%s", c.ID, c.Hash)
	}
	return out
}
func (r *Runtime) PayloadLogHash() string { return Hash(logEntries(r.OrderSnapshot())) }
func (r *Runtime) Close() {
	if r.control != nil {
		r.control.Close()
	}
	r.stopOnce.Do(func() {
		close(r.stop)
		if r.Trans != nil {
			_ = r.Trans.Close()
		}
	})
}

func (r *Runtime) receiveWire(raw conn.MsgWithSig) {
	frames, err := r.control.Expand(raw)
	if err != nil {
		r.Count("invalid_envelopes", 1)
		return
	}
	for _, frame := range frames {
		m, ok := frame.Msg.(Message)
		if !ok || frame.RpcType != WireTag {
			continue
		}
		if (frame.VerifiedSender == "" || frame.VerifiedSender != m.Sender) && !r.VerifySigED25519(m.Sender, m, frame.Sig) {
			r.Count("invalid_envelopes", 1)
			continue
		}
		select {
		case r.In <- m:
		case <-r.stop:
			return
		}
	}
}
