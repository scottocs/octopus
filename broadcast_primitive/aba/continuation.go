package aba

// ContinueFromINIT starts a fresh, single-instance ABA whose caller already
// broadcast INIT(v). The caller feeds authenticated INITs as round-zero BVALs,
// handles FINISH and calls ReleaseInstance when FINISH reaches quorum.
// It must serialize calls and install this mode before handing us any messages.
func (a *AsynchronousBinaryAgreement) ContinueFromINIT(start, end uint64, v bool, requestFinish func(bool)) {
	id := ABAInstanceID{Start: start, End: end}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.terminatedLocked(id) || a.initSent[id] {
		return
	}
	a.requestFinish = requestFinish
	a.round[id], a.est[id] = 0, v
	a.ensureInstanceRound(id, 0)
	a.initSent[id], a.bvalSent[id][0][v] = true, true
}

// A local decision requests FINISH but does not stop participation. Peers
// may need another coin round before enough of them can send FINISH.
func (a *AsynchronousBinaryAgreement) advanceUntilFinish(id ABAInstanceID) {
	for {
		a.lock.Lock()
		r := a.round[id]
		if a.terminatedLocked(id) || !a.coinReady[id][r] || len(a.confFromSender[id][r]) < a.quorum() {
			a.lock.Unlock()
			return
		}
		coin := a.coinBit[id][r] == 1
		estimate := coin
		single := len(a.confValues[id][r]) == 1
		if single {
			estimate = a.confValues[id][r][true]
		}
		finish := single && estimate == coin && !a.finishSent[id]
		if finish {
			a.finishSent[id] = true
		}
		a.round[id], a.est[id] = r+1, estimate
		a.ensureInstanceRound(id, r+1)
		a.lock.Unlock()
		if finish {
			a.requestFinish(estimate)
		}
		a.broadcastBVAL(id, r+1, estimate)
		// A later round's quorum and coin may have arrived out of order.
	}
}
