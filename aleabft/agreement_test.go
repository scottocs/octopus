package aleabft

import (
	"strconv"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"github.com/scottocs/octopus/broadcast_primitive/cbc"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/sign"
)

func windowNode(size int) (*Node, *[]uint8) {
	n := &Node{
		BaseNode:    &base.BaseNode{Name: "node0", NodeNum: size, QuorumNum: size - (size-1)/3, Logger: hclog.NewNullLogger(), ClusterName: make(map[uint64]string)},
		roundNumber: 2, queues: NewQueueManager(size, 3), stats: base.NewStatistics(),
	}
	for i := 0; i < size; i++ {
		n.ClusterName[uint64(i)] = "node" + strconv.Itoa(i)
	}
	var sent []uint8
	n.agreement = newAgreement(n, func(tag uint8, _ any) error {
		sent = append(sent, tag)
		return nil
	})
	return n, &sent
}

func TestWindowRequiresUnanimityAndOrderedDelivery(t *testing.T) {
	n, sent := windowNode(8)
	a := n.agreement
	n.queues.Enqueue(1, 0, []byte("first"))
	n.queues.Enqueue(1, 1, []byte("second"))
	a.scanHeads()
	a.advance()
	for i := 0; i < 7; i++ {
		a.receive(1, aba.INITMsg{Sender: n.ClusterName[uint64(i)], Value: true})
	}
	a.receive(1, aba.INITMsg{Sender: "node0", Value: true})
	if a.rounds[1].decided || a.rounds[1].core != nil || len(*sent) != 2 {
		t.Fatal("a quorum or duplicate replaced unanimity")
	}
	a.receive(1, aba.INITMsg{Sender: "node7", Value: true})
	if !a.rounds[1].decided || len(*sent) != 3 || (*sent)[2] != ABA_FINISHTag {
		t.Fatal("unanimity did not produce a single FINISH")
	}
	for i := 0; i < 5; i++ {
		a.receive(1, aba.FINISHMsg{Sender: n.ClusterName[uint64(i)], Value: true})
	}
	a.advance()
	if a.rounds[1].done || len(n.delivered) != 0 || len(*sent) != 3 || a.rounds[9] != nil {
		t.Fatal("early delivery, duplicate FINISH or termination at 2f+1 instead of n-f")
	}
	a.receive(1, aba.FINISHMsg{Sender: "node5", Value: true})
	for i := 0; i < 6; i++ {
		a.receive(0, aba.FINISHMsg{Sender: n.ClusterName[uint64(i)]})
	}
	a.advance()
	if a.current != 2 || len(n.delivered) != 1 || n.delivered[0].ID != 1 || a.rounds[9].slot != 1 || n.queues.HeadSlot(0) != 0 {
		t.Fatal("wrong cursor, head or delivery order")
	}
}

func TestFutureTrafficWaitsForOrderedPromotion(t *testing.T) {
	n, sent := windowNode(4)
	a := n.agreement
	n.queues.Enqueue(0, 0, []byte("zero"))
	a.scanHeads()
	a.advance()
	// A future queue is empty. Buffer even a quorum of BVALs, without
	// committing a speculative zero or relaying a single core message.
	for i := uint64(0); i < 3; i++ {
		name := n.ClusterName[i]
		a.receive(1, aba.BVALMsg{Abaname: abaName(1, name), Sender: name, Start: 1, End: 1})
	}
	a.receive(5, aba.INITMsg{Sender: "node1", Value: true})
	if a.rounds[1] != nil || a.rounds[5] != nil || len(*sent) != 1 {
		t.Fatal("an empty or out-of-window round started early")
	}
	n.queues.Enqueue(1, 0, []byte("one"))
	a.scanHeads()
	a.scanHeads()
	r := a.rounds[1]
	if !r.input || r.core != nil || len(r.pending) != 3 || len(*sent) != 2 {
		t.Fatal("expected exactly one eager INIT(1) and a buffered fallback")
	}
	for i := uint64(0); i < 3; i++ {
		a.receive(0, aba.FINISHMsg{Sender: n.ClusterName[i]})
	}
	a.advance()
	if a.current != 1 || r.core == nil || len(r.pending) != 0 || r.decided || len(a.early[5]) != 1 {
		t.Fatal("failed to replay the normal path on promotion")
	}
	if got := *sent; len(got) != 6 || got[2] != ABA_FINISHTag || got[3] != ABA_INITTag || got[4] != ABA_BVALTag || got[5] != ABA_AUXTag {
		t.Fatalf("expected relay, retried queue head, and BVAL/AUX only on promotion: %v", got)
	}
	if a.rounds[4].slot != 0 || a.rounds[4].start < a.rounds[1].start {
		t.Fatal("a zero decision removed the original head")
	}
}

func TestFinishRelayCountsDistinctMatchingMembers(t *testing.T) {
	n, sent := windowNode(4)
	a := n.agreement
	n.queues.Enqueue(2, 0, []byte("block"))
	a.scanHeads()
	for _, m := range []aba.FINISHMsg{
		{Sender: "node1", Value: true}, {Sender: "node1", Value: true}, {Sender: "node2"}, {Sender: "node2", Value: true},
	} {
		a.receive(2, m)
	}
	if len(*sent) != 2 {
		t.Fatal("relayed duplicate or conflicting FINISH")
	}
	a.receive(2, aba.FINISHMsg{Sender: "node3", Value: true})
	if len(*sent) != 3 || (*sent)[2] != ABA_FINISHTag || a.rounds[2].decided {
		t.Fatal("f+1 matching FINISH should relay once without deciding")
	}
	a.receive(2, aba.FINISHMsg{Sender: "node0", Value: true})
	if len(*sent) != 3 || !a.rounds[2].done || !a.rounds[2].value {
		t.Fatal("a matching quorum must terminate")
	}
}

func TestMissingHeadRequiresCertifiedPayload(t *testing.T) {
	n, _ := windowNode(4)
	n.PrivateKey, _ = sign.GenED25519Keys()
	n.BatchSize = 1
	shares, pub := sign.GenTSKeys(3, 4)
	n.useThresholdCrypto = true
	n.vcbcInstances = map[uint64]*cbc.ConsistentBroadcaster{
		0: cbc.NewCBCer(n.Name, "Alea-r0-vcbc-node0", "", nil, nil, nil, nil, nil, 1, 4, 3, 0, pub, shares[0], true),
	}
	a := n.agreement
	n.queues.Enqueue(1, 0, []byte("next"))
	a.scanHeads()
	for i := uint64(1); i <= 3; i++ {
		a.receive(0, aba.FINISHMsg{Sender: n.ClusterName[i], Value: true})
	}
	a.advance()
	r := a.rounds[0]
	if !r.gapRequested || a.current != 0 || len(n.delivered) != 0 || a.rounds[1].core != nil {
		t.Fatal("missing head must block delivery and promotion")
	}
	data, err := utils.Encode(&base.Block{Proposer: "node0", Timestamp: 1, Transactions: [][]byte{[]byte("tx")}})
	if err != nil {
		t.Fatal(err)
	}
	filler := FillerMsg{Value: data, Sender: "node2"}
	n.onFiller(filler)
	if _, ok := n.queues.HeadStatus(0); ok {
		t.Fatal("accepted uncertified filler")
	}
	digest, err := utils.Encode(cbc.EchoDigest{Context: "Alea-r0-vcbc", Tag: "ECHO", Proposer: "node0", DataHash: utils.GenMsgHashSum(data)})
	if err != nil {
		t.Fatal(err)
	}
	var parts [][]byte
	for _, s := range shares[:3] {
		parts = append(parts, sign.SignTSPartial(s, digest))
	}
	filler.FinalSig = sign.AssembleIntactTSPartial(parts, pub, digest, 3, 4)
	n.onFiller(filler)
	a.advance()
	if a.current != 1 || len(n.delivered) != 1 || n.delivered[0].Hash != hashValue(data) || n.stats.AgreementStartTimes[0] != r.start {
		t.Fatal("certified data did not unblock ordered delivery or preserve the input timestamp")
	}
}

func TestNegativeInputBoundAndRecheck(t *testing.T) {
	n, _ := windowNode(4)
	a := n.agreement
	start := time.Now()
	if !a.deferZero(0, 0, start) || a.deferZero(0, 0, start.Add(11*time.Second)) {
		t.Fatal("idle deferral is missing or unbounded")
	}
	n.queues.Enqueue(1, 0, []byte("another"))
	if a.deferZero(0, 0, start) {
		t.Fatal("silent proposer with no in-flight VCBC delayed another head")
	}
	n.timing.start(0, start)
	n.timing.finish(0, 0, start.Add(time.Second))
	n.timing.start(4, start)
	n.timing.start(4, start.Add(500*time.Millisecond))
	if !a.deferZero(0, 1, start) || a.deferZero(0, 1, start.Add(time.Second)) {
		t.Fatal("prediction must use recent completed broadcasts and ignore repeated VALs")
	}
}

func TestUnanimousOutputStillHelpsLaggingPeers(t *testing.T) {
	n, sent := windowNode(4)
	a := n.agreement
	n.queues.Enqueue(0, 0, []byte("zero"))
	n.queues.Enqueue(1, 0, []byte("one"))
	a.scanHeads()
	for i := uint64(0); i < 4; i++ {
		a.receive(1, aba.INITMsg{Sender: n.ClusterName[i], Value: true})
	}
	for i := uint64(0); i < 3; i++ {
		a.receive(0, aba.FINISHMsg{Sender: n.ClusterName[i]})
	}
	a.advance()
	if a.current != 2 || len(n.delivered) != 1 || n.delivered[0].ID != 1 || a.rounds[1].done {
		t.Fatal("unanimous output should advance delivery before FINISH quorum")
	}
	before := len(*sent)
	name := n.ClusterName[2]
	a.receive(1, aba.AUXMsg{Abaname: abaName(1, name), Start: 1, End: 1, Sender: name, Value: true})
	if len(*sent) != before+1 || (*sent)[before] != ABA_AUXTag {
		t.Fatal("early delivery stopped participation before FINISH quorum")
	}
	for i := uint64(0); i < 3; i++ {
		a.receive(1, aba.FINISHMsg{Sender: n.ClusterName[i], Value: true})
	}
	if a.rounds[1] != nil || len(n.delivered) != 1 {
		t.Fatal("closing FINISH must release the instance without another delivery")
	}
}

func TestAgreementMessagesBoundToSenderAndRound(t *testing.T) {
	n, _ := windowNode(4)
	m := aba.INITMsg{Sender: "node1", Abaname: abaName(3, "node1"), Start: 3, End: 3}
	if sender, id, ok := n.messageSigner(ABA_INITTag, m); !ok || id != 3 || sender != "node1" {
		t.Fatal("rejected matching INIT")
	}
	m.Sender = "node2"
	if _, _, ok := n.messageSigner(ABA_INITTag, m); ok {
		t.Fatal("accepted INIT carrying a different instance owner's name")
	}
	m.Sender, m.End = "node1", 4
	if _, _, ok := n.messageSigner(ABA_INITTag, m); ok {
		t.Fatal("accepted a range instead of a single round")
	}
	if _, _, ok := n.messageSigner(ABA_DECIDETag, aba.DECIDEMsg{Sender: "node1", Abaname: abaName(0, "node1")}); ok {
		t.Fatal("single DECIDE bypassed the FINISH quorum")
	}
}
