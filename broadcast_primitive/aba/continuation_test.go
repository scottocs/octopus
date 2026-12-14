package aba

import "testing"

func TestContinueFromINITWaitsForCONFAndKeepsParticipating(t *testing.T) {
	a := newPendingMessageTestABA(t, "continue")
	id := ABAInstanceID{Start: 4, End: 4}
	var sent []uint8
	a.SetBroadcaster(func(tag uint8, _ any) error {
		sent = append(sent, tag)
		return nil
	})
	var finishes []bool
	a.ContinueFromINIT(4, 4, true, func(v bool) { finishes = append(finishes, v) })
	if len(sent) != 0 || !a.bvalSent[id][0][true] {
		t.Fatal("resuming re-sent INIT or the original BVAL")
	}
	for r := uint64(0); r < 2; r++ {
		a.coinReady[id][r] = true
		a.coinBit[id][r] = 1
		a.confValues[id][r][true] = true
		a.confFromSender[id][r] = map[string]bool{"node0": true, "node1": true}
		a.tryCompleteRound(id, r, a.confValues[id][r])
		if a.round[id] != r {
			t.Fatal("advanced before CONF quorum")
		}
		a.confFromSender[id][r]["node2"] = true
		a.tryCompleteRound(id, r, a.confValues[id][r])
		if a.round[id] != r+1 || len(finishes) != 1 || !finishes[0] || len(sent) != int(r)+1 || sent[r] != abaMsgTypes["BVAL"] {
			t.Fatal("should request FINISH once and continue BVAL until released")
		}
	}
	a.ReleaseInstance(4, 4)
	a.tryCompleteRound(id, 0, nil)
	if len(sent) != 2 || !a.IsReleased(4, 4) {
		t.Fatal("released instance advanced")
	}
}
