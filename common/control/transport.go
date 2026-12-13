package control

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-msgpack/codec"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

var ErrItemTooLarge = errors.New("oversized ABA control message")

const Tag uint8 = 241
const BatchLimit = 64
const ItemLimit = 16384
const BatchDelay = 200 * time.Microsecond

type Item struct {
	Tag     uint8
	Payload []byte
}

// One signature authenticates the entire immutable collection. Items are not
// transferable quorum certificates; sender identity is bound to every item.
type Envelope struct {
	Domain string
	Sender string
	Items  []Item
}
type job struct {
	Message   Envelope
	Signature []byte
}
type Transport struct {
	domain  string
	types   map[uint8]reflect.Type
	allowed func(uint8, interface{}) bool

	n                                                                      *base.BaseNode
	once                                                                   sync.Once
	closeOnce                                                              sync.Once
	stop                                                                   chan struct{}
	in                                                                     chan Item
	peers                                                                  map[string]*mailbox
	logical, signed, received, verifiedItems, rejected, writes, sendErrors atomic.Uint64
}

func New(n *base.BaseNode, domain string, types map[uint8]reflect.Type, allowed func(uint8, interface{}) bool) *Transport {
	return &Transport{n: n, domain: domain, types: types, allowed: allowed, stop: make(chan struct{}), in: make(chan Item, 8192), peers: map[string]*mailbox{}}
}
func (t *Transport) Close() { t.closeOnce.Do(func() { close(t.stop) }) }
func (t *Transport) start() {
	for name, addr := range t.n.ClusterAddr {
		queue := &mailbox{wake: make(chan struct{}, 1)}
		t.peers[name] = queue
		target := addr + ":" + strconv.Itoa(t.n.ClusterPort[name])
		go func() {
			for {
				select {
				case <-t.stop:
					return
				case <-queue.wake:
					for {
						job, ok := queue.pop()
						if !ok {
							break
						}
						// Retry independently. A silent target must not block other peers.
						// Duplicate retries are harmless under per-instance sender dedup.
						for {
							c, err := t.n.Trans.GetConn(target)
							if err == nil {
								err = conn.SendMsg(c, Tag, job.Message, job.Signature)
								_ = t.n.Trans.ReturnConn(c)
							}
							if err == nil {
								t.writes.Add(1)
								break
							}
							if t.n.Trans.IsShutdown() {
								t.Close()
								return
							}
							t.sendErrors.Add(1)
							select {
							case <-t.stop:
								return
							case <-time.After(25 * time.Millisecond):
							}
						}
					}
				}
			}
		}()
	}
	go t.collect()
}
func (t *Transport) Broadcast(tag uint8, msg interface{}) error {
	if t.n.Trans == nil {
		return errors.New("transport not started")
	}
	if !t.allowed(tag, msg) {
		return errors.New("not an ABA control tag")
	}
	var b bytes.Buffer
	if err := codec.NewEncoder(&b, &codec.MsgpackHandle{}).Encode(msg); err != nil {
		return err
	}
	if b.Len() > ItemLimit {
		return ErrItemTooLarge
	}
	t.once.Do(t.start)
	select {
	case <-t.stop:
		return errors.New("ABA sender closed")
	case t.in <- Item{tag, b.Bytes()}:
		t.logical.Add(1)
		return nil
	}
}
func (t *Transport) collect() {
	for {
		var first Item
		select {
		case <-t.stop:
			return
		case first = <-t.in:
		}
		items := make([]Item, 1, BatchLimit)
		items[0] = first
		timer := time.NewTimer(BatchDelay)
	collect:
		for len(items) < BatchLimit {
			select {
			case <-t.stop:
				timer.Stop()
				return
			case item := <-t.in:
				items = append(items, item)
			case <-timer.C:
				break collect
			}
		}
		timer.Stop()
		message := Envelope{t.domain, t.n.Name, items}
		payload, err := utils.Encode(message)
		if err != nil {
			panic(err)
		} // fixed serializable struct, no user-defined encoder
		job := job{message, sign.SignEd25519(t.n.PrivateKey, payload)}
		t.signed.Add(1)
		for offset := 0; offset < t.n.NodeNum; offset++ {
			peer := t.n.ClusterName[(t.n.Index+uint64(offset))%uint64(t.n.NodeNum)]
			if queue, ok := t.peers[peer]; ok {
				queue.push(job)
			}
		}
	}
}
func (t *Transport) Snapshot() string {
	return fmt.Sprintf("logical=%d signed=%d received=%d verifiedItems=%d rejected=%d writes=%d sendErrors=%d", t.logical.Load(), t.signed.Load(), t.received.Load(), t.verifiedItems.Load(), t.rejected.Load(), t.writes.Load(), t.sendErrors.Load())
}

// Expand verifies a batch once, then validates the sender and allowed message
// kind of every item before exposing any authenticated local dispatch frame.
// Wire RPC decoding never populates conn.MsgWithSig.VerifiedSender.
func (t *Transport) Expand(raw conn.MsgWithSig) ([]conn.MsgWithSig, error) {
	if raw.RpcType != Tag {
		return []conn.MsgWithSig{raw}, nil
	}
	reject := func() ([]conn.MsgWithSig, error) {
		t.rejected.Add(1)
		return nil, errors.New("invalid authenticated control batch")
	}
	batch, ok := raw.Msg.(Envelope)
	if !ok || batch.Domain != t.domain || len(batch.Items) == 0 || len(batch.Items) > BatchLimit {
		return reject()
	}
	for _, item := range batch.Items {
		if len(item.Payload) > ItemLimit {
			return reject()
		}
	}
	if !t.n.VerifySigED25519(batch.Sender, batch, raw.Sig) {
		return reject()
	}
	out := make([]conn.MsgWithSig, 0, len(batch.Items))
	for _, item := range batch.Items {
		typ, known := t.types[item.Tag]
		if !known || item.Tag == Tag {
			return reject()
		}
		target := reflect.New(typ)
		if err := codec.NewDecoderBytes(item.Payload, &codec.MsgpackHandle{}).Decode(target.Interface()); err != nil {
			return reject()
		}
		value := target.Elem()
		sender := value.FieldByName("Sender")
		if !sender.IsValid() {
			sender = value.FieldByName("Proposer")
		}
		if !sender.IsValid() || sender.Kind() != reflect.String || sender.String() != batch.Sender || !t.allowed(item.Tag, value.Interface()) {
			return reject()
		}
		out = append(out, conn.MsgWithSig{Msg: value.Interface(), RpcType: item.Tag, VerifiedSender: batch.Sender})
	}
	t.received.Add(1)
	t.verifiedItems.Add(uint64(len(out)))
	return out, nil
}

// Mailboxes isolate unavailable destinations. The ingress queue and frame sizes
// are bounded; pending per-peer control metadata is retained for reliable retry.
// The experiment is finite. A long-running deployment needs acknowledged
// retirement/GC before imposing a hard bound on each destination's backlog.
type mailbox struct {
	mu      sync.Mutex
	pending []job
	head    int
	wake    chan struct{}
}

func (q *mailbox) push(j job) {
	q.mu.Lock()
	q.pending = append(q.pending, j)
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}
func (q *mailbox) pop() (job, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.head == len(q.pending) {
		q.pending = nil
		q.head = 0
		return job{}, false
	}
	j := q.pending[q.head]
	q.pending[q.head] = job{}
	q.head++
	if q.head >= 256 && q.head*2 >= len(q.pending) {
		q.pending = append([]job(nil), q.pending[q.head:]...)
		q.head = 0
	}
	return j, true
}
