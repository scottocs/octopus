package smvba

import (
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
)

type testProtocol struct {
	commitCh chan []byte
}

func (p *testProtocol) PrepareWiData(epoch uint64) ([]byte, error) { return []byte("wi"), nil }
func (p *testProtocol) CommitBlocksFromWi(epoch uint64, wiData []byte) {
	if p.commitCh != nil {
		select {
		case p.commitCh <- wiData:
		default:
		}
	}
}
func (p *testProtocol) HandleSMVBAPB1Val(m *pb.VALMsg)   {}
func (p *testProtocol) HandleSMVBAPB1Echo(m *pb.ECHOMsg) {}
func (p *testProtocol) HandleSMVBAPB2Val(m *pb.VALMsg)   {}
func (p *testProtocol) HandleSMVBAPB2Echo(m *pb.ECHOMsg) {}
func (p *testProtocol) HandleLEShareMsg(m *le.SHAREMsg)  {}

type noopLogger struct{}

func (l *noopLogger) Debug(msg string, keysAndValues ...interface{}) {}
func (l *noopLogger) Info(msg string, keysAndValues ...interface{})  {}
func (l *noopLogger) Warn(msg string, keysAndValues ...interface{})  {}
func (l *noopLogger) Error(msg string, keysAndValues ...interface{}) {}

type testState struct {
	lock       sync.RWMutex
	mvba       *BaseMVBAInstance
	haltCount  int
	finishSent int
}

func newTestManager(quorum, nodeNum int, view uint64, p *testProtocol, s *testState) *SMVBAManager {
	clusterName := map[uint64]string{}
	clusterIndex := map[string]uint64{}
	for i := 0; i < nodeNum; i++ {
		name := "n" + string(rune('0'+i))
		clusterName[uint64(i)] = name
		clusterIndex[name] = uint64(i)
	}

	ctx := &SMVBAContext{
		NodeName:     "n0",
		NodeIndex:    0,
		NodeNum:      nodeNum,
		QuorumNum:    quorum,
		ClusterName:  clusterName,
		ClusterIndex: clusterIndex,
		PrivateKey:   make(ed25519.PrivateKey, 0),
		GetOrCreateMVBAInstance: func(epoch uint64) interface{} {
			return s.mvba
		},
		GetOrCreateSMVBAPB1: func(epoch uint64, view uint64) *pb.ProvableBroadcaster {
			return nil
		},
		GetOrCreateSMVBAPB2: func(epoch uint64, view uint64) *pb.ProvableBroadcaster {
			return nil
		},
		GetOrCreateSMVBALE: func(epoch uint64, view uint64) *le.LeaderElection {
			return nil
		},
		BroadcastFinishMsg: func(msg interface{}) error {
			s.finishSent++
			return nil
		},
		BroadcastDoneMsg: func(msg interface{}) error { return nil },
		BroadcastPreVoteMsg: func(msg interface{}) error {
			return nil
		},
		BroadcastVoteMsg: func(msg interface{}) error { return nil },
		BroadcastHaltMsg: func(msg interface{}) error {
			s.haltCount++
			return nil
		},
		CommitBlock: func(epoch uint64, block interface{}) {},
		Logger:      &noopLogger{},
		MVBALock:    &s.lock,
	}

	s.mvba.View = view
	return NewSMVBAManager(p, ctx)
}

func TestResetViewStatePreservesLockedValue(t *testing.T) {
	inst := NewBaseMVBAInstance(1)
	inst.LockedValue = []byte("locked")
	inst.LockedSigma1 = []byte("sigma1")

	inst.ResetViewState()

	if string(inst.LockedValue) != "locked" {
		t.Fatalf("locked value should be preserved across view reset")
	}
	if string(inst.LockedSigma1) != "sigma1" {
		t.Fatalf("locked sigma1 should be preserved across view reset")
	}
}

func TestHandleFinishMsgIgnoresDifferentView(t *testing.T) {
	p := &testProtocol{}
	s := &testState{mvba: NewBaseMVBAInstance(1)}
	mgr := newTestManager(2, 4, 1, p, s)

	mgr.HandleFinishMsg(&FINISHMsg{Proposer: "n1", ID: 1, View: 0, V: []byte("v")}, s.mvba)
	if got := s.mvba.GetPB2ValueReceivedCount(); got != 0 {
		t.Fatalf("expected no FINISH recorded for wrong view, got %d", got)
	}

	mgr.HandleFinishMsg(&FINISHMsg{Proposer: "n1", ID: 1, View: 1, V: []byte("v")}, s.mvba)
	if got := s.mvba.GetPB2ValueReceivedCount(); got != 1 {
		t.Fatalf("expected FINISH recorded for current view, got %d", got)
	}
}

func TestHandlePreVoteMsgIgnoresDifferentView(t *testing.T) {
	p := &testProtocol{}
	s := &testState{mvba: NewBaseMVBAInstance(2)}
	mgr := newTestManager(2, 4, 2, p, s)

	mgr.HandlePreVoteMsg(&PREVOTEMsg{Proposer: "n1", ID: 2, View: 1, Leader: 0, Yes: false, NoShare: []byte("x")}, s.mvba)
	if got := s.mvba.GetPreVoteNoCount(); got != 0 {
		t.Fatalf("expected prevote from wrong view to be ignored, got noCount=%d", got)
	}
}

func TestHandleVoteMsgThresholdAtOrAboveQuorumSendsHalt(t *testing.T) {
	commitCh := make(chan []byte, 1)
	p := &testProtocol{commitCh: commitCh}
	s := &testState{mvba: NewBaseMVBAInstance(3)}
	mgr := newTestManager(2, 4, 1, p, s)

	s.mvba.SetLockedValue([]byte("lockhash"))
	s.mvba.SetPB1Value("n0", []byte("wi"))
	s.mvba.SetElectedLeader(0)

	mgr.HandleVoteMsg(&VOTEMsg{Proposer: "n1", ID: 3, View: 1, Leader: 0, Yes: true, Stage2Share: []byte("s1")}, s.mvba)
	mgr.HandleVoteMsg(&VOTEMsg{Proposer: "n2", ID: 3, View: 1, Leader: 0, Yes: true, Stage2Share: []byte("s2")}, s.mvba)
	mgr.HandleVoteMsg(&VOTEMsg{Proposer: "n3", ID: 3, View: 1, Leader: 0, Yes: true, Stage2Share: []byte("s3")}, s.mvba)

	deadline := time.After(2 * time.Second)
	for {
		if s.haltCount > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("expected HALT broadcast after vote-yes quorum")
		case <-time.After(20 * time.Millisecond):
		}
	}

	if !s.mvba.GetHalted() {
		t.Fatalf("expected instance halted after HALT aggregation")
	}
	if s.mvba.GetStatus() != MVBAStatusDecided {
		t.Fatalf("expected status decided, got %v", s.mvba.GetStatus())
	}
	if string(s.mvba.GetDecidedValue()) != "lockhash" {
		t.Fatalf("expected decided value from locked value")
	}

	select {
	case <-commitCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected CommitBlocksFromWi to be called")
	}
}

func TestHandleHaltMsgAcceptsCrossView(t *testing.T) {
	commitCh := make(chan []byte, 1)
	p := &testProtocol{commitCh: commitCh}
	s := &testState{mvba: NewBaseMVBAInstance(4)}
	mgr := newTestManager(2, 4, 2, p, s)

	s.mvba.SetPB1Value("n0", []byte("wi"))
	s.mvba.SetElectedLeader(0)
	s.mvba.SetLeaderDecided(true)

	msg := &HALTMsg{
		Proposer: "n1",
		ID:       4,
		View:     1,
		Leader:   0,
		V:        []byte("dummy_sigma2"),
		Sigma2:   []byte("dummy_sigma2"),
	}

	mgr.HandleHaltMsg(msg, s.mvba)
	mgr.HandleHaltMsg(&HALTMsg{Proposer: "n2", ID: 4, View: 1, Leader: 0, V: []byte("dummy_sigma2"), Sigma2: []byte("dummy_sigma2")}, s.mvba)

	deadline := time.After(2 * time.Second)
	for {
		if s.mvba.GetHalted() {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("expected cross-view HALT to be accepted and decide")
		case <-time.After(20 * time.Millisecond):
		}
	}
}
