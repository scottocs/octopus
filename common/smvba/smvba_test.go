package smvba

import (
	"testing"

	"github.com/scottocs/octopus/conn"
)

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

func TestRetireReleasesPayloadState(t *testing.T) {
	inst := NewBaseMVBAInstance(9)
	inst.CurrentViewInput = []byte("current")
	inst.OriginalWiData = []byte("original")
	inst.LockedValue = []byte("locked")
	inst.DecidedValue = []byte("decided")
	inst.PB1Values["n0"] = []byte("wi")
	inst.PB2ValueReceived["n0"] = &FINISHMsg{V: []byte("value")}
	inst.PrevoteReceived["n0"] = &PREVOTEMsg{V: []byte("prevote")}
	inst.VoteReceived["n0"] = &VOTEMsg{V: []byte("vote")}
	inst.HaltReceived["n0"] = &HALTMsg{V: []byte("halt")}

	inst.Retire()
	inst.Retire()

	select {
	case <-inst.Done():
	default:
		t.Fatal("retirement did not close Done")
	}
	if !inst.IsRetired() {
		t.Fatal("instance does not report retired")
	}
	if inst.CurrentViewInput != nil || inst.OriginalWiData != nil || inst.LockedValue != nil || inst.DecidedValue != nil {
		t.Fatal("large scalar payloads survived retirement")
	}
	if len(inst.PB1Values) != 0 || len(inst.PB2ValueReceived) != 0 ||
		len(inst.PrevoteReceived) != 0 || len(inst.VoteReceived) != 0 || len(inst.HaltReceived) != 0 {
		t.Fatal("message maps survived retirement")
	}
}

func TestComponentFactoryReleaseEpochPreventsRecreation(t *testing.T) {
	config := &ComponentConfig{
		NodeName:             "node0",
		ProtocolName:         "DumboNG",
		ClusterAddr:          map[string]string{"node0": "127.0.0.1"},
		ClusterPort:          map[string]int{"node0": 9000},
		ClusterAddrWithPorts: map[string]uint8{"127.0.0.1:9000": 0},
		NodeNum:              1,
		QuorumNum:            1,
		GetTransport:         func() *conn.NetworkTransport { return nil },
	}
	factory := NewSMVBAComponentFactory(config, nil, nil, nil)

	if factory.GetOrCreatePB1(3, 0) == nil || factory.GetOrCreatePB2(3, 0) == nil || factory.GetOrCreateLE(3, 0) == nil {
		t.Fatal("failed to create initial epoch components")
	}
	factory.ReleaseEpoch(3)

	if len(factory.pb1Instances) != 0 || len(factory.pb2Instances) != 0 || len(factory.leInstances) != 0 {
		t.Fatal("component maps survived epoch release")
	}
	if !factory.retiredEpochs[3] {
		t.Fatal("factory did not retain retired epoch tombstone")
	}
	if factory.GetOrCreatePB1(3, 1) != nil || factory.GetOrCreatePB2(3, 1) != nil || factory.GetOrCreateLE(3, 1) != nil {
		t.Fatal("released epoch components were recreated")
	}
}
