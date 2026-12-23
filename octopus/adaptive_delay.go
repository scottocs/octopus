package octopus

import (
	"sync"
	"time"

	"octopus/broadcast_primitive/aba"
)

const (
	maxAdaptiveZeroDelay = 200 * time.Millisecond
	maxAdaptiveRowDelay  = 150 * time.Millisecond
	adaptiveZeroMargin   = 10 * time.Millisecond
	adaptiveRootBumpStep = 30 * time.Millisecond
	maxTrackedRecent     = 32
)

type pendingZero struct {
	req         abaStartRequest
	triggeredAt time.Time
	timer       *time.Timer
	submitted   bool
}

type rowDelayKey struct {
	startCol uint64
	endCol   uint64
	pid      uint64
}

// adaptiveZeroDelay adjusts the grace period before a node submits a tentative
// 0 to ABA based on local certificate arrival observations and per-proposer
// liveness:
//   - Early wakeup: if all certificates for a pending range arrive before the
//     timer expires, the node cancels the timer and submits 1 immediately.
//   - Slow honest peers: if all n proposers are actively producing certificates
//     (no silent proposer), a root decision 0 or late full-batch arrival adapts
//     rootDelay upward rather than decaying it, preventing fast-quorum lock-out.
//   - Silent crash faults: if at least one proposer has produced no certificate
//     within the recent liveness window, rootDelay decays rapidly toward 0 and
//     row/refinement ABAs for confirmed-silent proposers skip waiting entirely.
//
// The delay is strictly bounded in [0, maxAdaptiveZeroDelay], preserving both
// safety and asynchronous liveness. Its mutex is a leaf lock and never calls
// into Node.Lock or Node.abaLock while held.
type adaptiveZeroDelay struct {
	mu            sync.Mutex
	rootInit      bool
	rowInit       bool
	rootDelay     time.Duration
	rowDelay      time.Duration
	pending       map[aba.ABAInstanceID]*pendingZero
	pendingByCol  map[uint64][]aba.ABAInstanceID
	recentRoots   map[uint64]time.Time
	recentRows    map[rowDelayKey]time.Time
	maxSeenCol    map[uint64]uint64
	seenProposer  map[uint64]bool
	lastBumpedCol uint64
	hasBumpedCol  bool
}

func newAdaptiveZeroDelay() *adaptiveZeroDelay {
	return &adaptiveZeroDelay{
		pending:      make(map[aba.ABAInstanceID]*pendingZero),
		pendingByCol: make(map[uint64][]aba.ABAInstanceID),
		recentRoots:  make(map[uint64]time.Time),
		recentRows:   make(map[rowDelayKey]time.Time),
		maxSeenCol:   make(map[uint64]uint64),
		seenProposer: make(map[uint64]bool),
	}
}

func (z *adaptiveZeroDelay) observeProposerCert(col, pid uint64) {
	z.mu.Lock()
	if !z.seenProposer[pid] || col > z.maxSeenCol[pid] {
		z.seenProposer[pid] = true
		z.maxSeenCol[pid] = col
	}
	z.mu.Unlock()
}

func staleLivenessGap(window, width uint64) uint64 {
	gap := 2 * width
	if window > gap {
		gap = window
	}
	return gap + width
}

func (z *adaptiveZeroDelay) isProposerSilentLocked(pid, currentCol, window, width uint64) bool {
	if width == 0 {
		return false
	}
	// Allow two full root batches at startup before classifying a never-seen
	// proposer as silent so slow cross-WAN peers are not misclassified on col 0.
	if !z.seenProposer[pid] {
		return currentCol >= 2*width
	}
	gap := staleLivenessGap(window, width)
	return z.maxSeenCol[pid]+gap < currentCol
}

func (z *adaptiveZeroDelay) hasSilentProposerLocked(nodeNum, currentCol, window, width uint64) bool {
	for pid := uint64(0); pid < nodeNum; pid++ {
		if z.isProposerSilentLocked(pid, currentCol, window, width) {
			return true
		}
	}
	return false
}

func (z *adaptiveZeroDelay) currentDelay(root bool, pid, startCol, window, width uint64, configured time.Duration) time.Duration {
	if configured <= 0 {
		return 0
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if root {
		if !z.rootInit {
			return configured
		}
		return z.rootDelay
	}
	if z.isProposerSilentLocked(pid, startCol, window, width) {
		return 0
	}
	if !z.rowInit {
		return configured
	}
	return z.rowDelay
}

func (z *adaptiveZeroDelay) registerPending(
	id aba.ABAInstanceID,
	req abaStartRequest,
	startCol, endCol, pid uint64,
	delay time.Duration,
	now time.Time,
	onExpire func(),
) {
	z.mu.Lock()
	if req.root {
		z.recordRecentRootLocked(startCol, now)
	} else {
		z.recordRecentRowLocked(rowDelayKey{startCol: startCol, endCol: endCol, pid: pid}, now)
	}
	if delay <= 0 {
		z.mu.Unlock()
		return
	}
	p := &pendingZero{req: req, triggeredAt: now}
	z.pending[id] = p
	for col := startCol; col <= endCol; col++ {
		z.pendingByCol[col] = append(z.pendingByCol[col], id)
	}
	p.timer = time.AfterFunc(delay, onExpire)
	z.mu.Unlock()
}

func (z *adaptiveZeroDelay) recordRecentRootLocked(startCol uint64, now time.Time) {
	if _, exists := z.recentRoots[startCol]; !exists {
		z.recentRoots[startCol] = now
		if len(z.recentRoots) > maxTrackedRecent {
			var oldest uint64
			first := true
			for c := range z.recentRoots {
				if first || c < oldest {
					oldest = c
					first = false
				}
			}
			delete(z.recentRoots, oldest)
		}
	}
}

func (z *adaptiveZeroDelay) recordRecentRowLocked(k rowDelayKey, now time.Time) {
	if _, exists := z.recentRows[k]; !exists {
		z.recentRows[k] = now
		if len(z.recentRows) > maxTrackedRecent*8 {
			for old := range z.recentRows {
				if old.endCol+4 < k.startCol {
					delete(z.recentRows, old)
				}
			}
		}
	}
}

func (z *adaptiveZeroDelay) popExpired(id aba.ABAInstanceID, nodeNum uint64) (abaStartRequest, bool) {
	z.mu.Lock()
	defer z.mu.Unlock()
	p, ok := z.pending[id]
	if !ok || p.submitted {
		return abaStartRequest{}, false
	}
	p.submitted = true
	z.removePendingLocked(id, p.req, nodeNum)
	return p.req, true
}

func (z *adaptiveZeroDelay) removePendingLocked(id aba.ABAInstanceID, req abaStartRequest, nodeNum uint64) {
	delete(z.pending, id)
	if nodeNum == 0 {
		return
	}
	startCol, endCol := req.start/nodeNum, req.end/nodeNum
	for col := startCol; col <= endCol; col++ {
		ids := z.pendingByCol[col]
		out := ids[:0]
		for _, cur := range ids {
			if cur != id {
				out = append(out, cur)
			}
		}
		if len(out) == 0 {
			delete(z.pendingByCol, col)
		} else {
			z.pendingByCol[col] = out
		}
	}
}

func (z *adaptiveZeroDelay) candidatesForColumn(col uint64) []abaStartRequest {
	z.mu.Lock()
	defer z.mu.Unlock()
	ids := z.pendingByCol[col]
	if len(ids) == 0 {
		return nil
	}
	out := make([]abaStartRequest, 0, len(ids))
	for _, id := range ids {
		if p, ok := z.pending[id]; ok && !p.submitted {
			out = append(out, p.req)
		}
	}
	return out
}

func (z *adaptiveZeroDelay) claimEarlyWakeup(
	id aba.ABAInstanceID,
	nodeNum uint64,
	configured time.Duration,
	now time.Time,
) (abaStartRequest, bool) {
	z.mu.Lock()
	defer z.mu.Unlock()
	p, ok := z.pending[id]
	if !ok || p.submitted {
		return abaStartRequest{}, false
	}
	p.submitted = true
	if p.timer != nil {
		p.timer.Stop()
	}
	z.removePendingLocked(id, p.req, nodeNum)
	lag := now.Sub(p.triggeredAt)
	if lag < 0 {
		lag = 0
	}
	if p.req.root && nodeNum > 0 {
		delete(z.recentRoots, p.req.start/nodeNum)
	} else if nodeNum > 0 {
		delete(z.recentRows, rowDelayKey{startCol: p.req.start / nodeNum, endCol: p.req.end / nodeNum, pid: p.req.start % nodeNum})
	}
	z.observeTailLagLocked(p.req.root, configured, lag)
	return p.req, true
}

func (z *adaptiveZeroDelay) observeLateRootComplete(startCol uint64, configured time.Duration, now time.Time) {
	if configured <= 0 {
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	t0, ok := z.recentRoots[startCol]
	if !ok {
		return
	}
	delete(z.recentRoots, startCol)
	lag := now.Sub(t0)
	if lag < 0 {
		lag = 0
	}
	z.observeTailLagLocked(true, configured, lag)
}

func (z *adaptiveZeroDelay) observeLateRowsComplete(col, pid uint64, isComplete func(startCol, endCol uint64) bool, configured time.Duration, now time.Time) {
	if configured <= 0 {
		return
	}
	z.mu.Lock()
	var matching []rowDelayKey
	for k := range z.recentRows {
		if k.pid == pid && col >= k.startCol && col <= k.endCol {
			matching = append(matching, k)
		}
	}
	z.mu.Unlock()
	for _, k := range matching {
		if !isComplete(k.startCol, k.endCol) {
			continue
		}
		z.mu.Lock()
		if t0, ok := z.recentRows[k]; ok {
			delete(z.recentRows, k)
			lag := now.Sub(t0)
			if lag < 0 {
				lag = 0
			}
			z.observeTailLagLocked(false, configured, lag)
		}
		z.mu.Unlock()
	}
}

// observeRootDecidedFalse distinguishes genuine silent crash faults from slow
// honest peers using per-proposer certificate liveness:
//   - If at least one proposer is confirmed silent (no certificates within the
//     liveness window), decay rootDelay rapidly toward 0.
//   - If all n proposers are actively producing certificates, a false root
//     decision indicates rootDelay was too short to cover WAN tail skew, so
//     bump rootDelay upward (bounded by maxAdaptiveZeroDelay).
func (z *adaptiveZeroDelay) observeRootDecidedFalse(currentStartCol, width, nodeNum, window uint64, configured time.Duration) {
	if configured <= 0 || nodeNum == 0 || width == 0 {
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	for oldStart := range z.recentRoots {
		if oldStart+width <= currentStartCol {
			delete(z.recentRoots, oldStart)
		}
	}
	if !z.rootInit {
		z.rootDelay = configured
		z.rootInit = true
	}
	if z.hasSilentProposerLocked(nodeNum, currentStartCol, window, width) {
		z.rootDelay /= 2
		if z.rootDelay < 2*time.Millisecond {
			z.rootDelay = 0
		}
		return
	}
	if z.hasBumpedCol && currentStartCol <= z.lastBumpedCol {
		return
	}
	z.hasBumpedCol = true
	z.lastBumpedCol = currentStartCol
	next := z.rootDelay + adaptiveRootBumpStep
	if scaled := z.rootDelay * 3 / 2; scaled > next {
		next = scaled
	}
	if next > maxAdaptiveZeroDelay {
		next = maxAdaptiveZeroDelay
	}
	z.rootDelay = next
}

func (z *adaptiveZeroDelay) observeTailLagLocked(root bool, configured, lag time.Duration) {
	limit := maxAdaptiveZeroDelay
	if !root {
		limit = maxAdaptiveRowDelay
	}
	if lag > limit {
		lag = limit
	}
	target := time.Duration(float64(lag)*1.25) + adaptiveZeroMargin
	if target > limit {
		target = limit
	}
	if root {
		if !z.rootInit {
			z.rootDelay = configured
			z.rootInit = true
		}
		if target > z.rootDelay {
			// Adapt upward quickly within 1-2 batches to prevent slow-node lock-out.
			z.rootDelay = (z.rootDelay + 2*target) / 3
		} else {
			z.rootDelay = (3*z.rootDelay + target) / 4
		}
		if z.rootDelay > limit {
			z.rootDelay = limit
		}
		return
	}
	if !z.rowInit {
		z.rowDelay = configured
		z.rowInit = true
	}
	if target > z.rowDelay {
		z.rowDelay = (z.rowDelay + 2*target) / 3
	} else {
		z.rowDelay = (3*z.rowDelay + target) / 4
	}
	if z.rowDelay > limit {
		z.rowDelay = limit
	}
}

func (z *adaptiveZeroDelay) stopAll() {
	z.mu.Lock()
	defer z.mu.Unlock()
	for id, p := range z.pending {
		p.submitted = true
		if p.timer != nil {
			p.timer.Stop()
		}
		delete(z.pending, id)
	}
	clear(z.pendingByCol)
}
