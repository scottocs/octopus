package octopus

import (
	"sort"
	"sync"
	"time"
)

// octopusPacerPhase spreads active proposers uniformly across one pacing
// period to avoid synchronized n-way receiver incast.
func (n *Node) octopusPacerPhase() float64 {
	names := make([]string, 0, len(n.ClusterAddr))
	for name := range n.ClusterAddr {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		return n.ClusterIndex[names[i]] < n.ClusterIndex[names[j]]
	})
	for rank, name := range names {
		if name == n.Name {
			return float64(rank) / float64(len(names))
		}
	}
	return 0
}

// Leave enough of a 100 Mbps WAN link for CBC ECHO/FINAL and agreement traffic.
// Driving VAL alone at 90 Mbps caused persistent control-message queueing at
// n=32 even though the long-run average link utilization looked moderate.
const octopusBulkEgressMbps = 70

// bulkEgressPacer spaces Octopus VAL fan-outs at the configured WAN budget.
// It is deliberately local to Octopus: control traffic and every other
// protocol continue to use the existing transport without modification.
type bulkEgressPacer struct {
	mu            sync.Mutex
	bitsPerSecond float64
	phaseFraction float64
	next          time.Time
}

func newBulkEgressPacer(megabitsPerSecond, phaseFraction float64) *bulkEgressPacer {
	if phaseFraction < 0 || phaseFraction >= 1 {
		phaseFraction = 0
	}
	return &bulkEgressPacer{
		bitsPerSecond: megabitsPerSecond * 1_000_000,
		phaseFraction: phaseFraction,
	}
}

func (p *bulkEgressPacer) reserveAt(now time.Time, payloadBytes, recipients int) time.Duration {
	if p == nil || p.bitsPerSecond <= 0 || payloadBytes <= 0 || recipients <= 0 {
		return 0
	}

	fanoutBits := float64(payloadBytes) * float64(recipients) * 8
	cost := time.Duration(fanoutBits / p.bitsPerSecond * float64(time.Second))
	p.mu.Lock()
	defer p.mu.Unlock()

	start := now
	var delay time.Duration
	if p.next.IsZero() && p.phaseFraction > 0 {
		delay = time.Duration(float64(cost) * p.phaseFraction)
		start = now.Add(delay)
	} else if p.next.After(now) {
		start = p.next
		delay = p.next.Sub(now)
	}
	p.next = start.Add(cost)
	return delay
}

func (p *bulkEgressPacer) Wait(payloadBytes, recipients int) {
	if delay := p.reserveAt(time.Now(), payloadBytes, recipients); delay > 0 {
		time.Sleep(delay)
	}
}

// targetSpacing smooths one large fan-out instead of letting every connection
// burst at line rate simultaneously. The full set of recipients still consumes
// exactly the same pacing reservation made by Wait.
func (p *bulkEgressPacer) targetSpacing(payloadBytes int) time.Duration {
	if p == nil || p.bitsPerSecond <= 0 || payloadBytes <= 0 {
		return 0
	}
	return time.Duration(float64(payloadBytes*8) / p.bitsPerSecond * float64(time.Second))
}
