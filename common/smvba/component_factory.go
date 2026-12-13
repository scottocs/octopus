package smvba

import (
	"strconv"
	"sync"

	"go.dedis.ch/kyber/v3/share"

	"github.com/scottocs/octopus/broadcast_primitive/le"
	"github.com/scottocs/octopus/broadcast_primitive/pb"
	"github.com/scottocs/octopus/conn"
)

// ComponentConfig holds the configuration for creating SMVBA components
type ComponentConfig struct {
	ControlBroadcast     func(uint8, interface{}) error
	NodeName             string
	ProtocolName         string
	ClusterAddr          map[string]string
	ClusterPort          map[string]int
	ClusterAddrWithPorts map[string]uint8
	GetTransport         func() *conn.NetworkTransport // Function to get transport dynamically
	NodeNum              int
	QuorumNum            int
	LogLevel             int
	TsPublicKey          *share.PubPoly
	TsPrivateKey         *share.PriShare
	UseThresholdCrypto   bool // whether to use threshold signatures
}

// SMVBAComponentFactory manages the creation and storage of SMVBA components (PB1, PB2, LE)
// This eliminates the duplicated getOrCreate methods across different protocols
type SMVBAComponentFactory struct {
	pb1Instances  map[uint64]map[uint64]*pb.ProvableBroadcaster
	pb2Instances  map[uint64]map[uint64]*pb.ProvableBroadcaster
	leInstances   map[uint64]map[uint64]*le.LeaderElection
	retiredEpochs map[uint64]bool
	lock          sync.RWMutex
	config        *ComponentConfig

	// Message type tags for different components
	pb1MsgType pb.PbMsgType
	pb2MsgType pb.PbMsgType
	leMsgType  le.LeMsgType
}

// NewSMVBAComponentFactory creates a new component factory
func NewSMVBAComponentFactory(config *ComponentConfig, pb1MsgType, pb2MsgType pb.PbMsgType, leMsgType le.LeMsgType) *SMVBAComponentFactory {
	return &SMVBAComponentFactory{
		pb1Instances:  make(map[uint64]map[uint64]*pb.ProvableBroadcaster),
		pb2Instances:  make(map[uint64]map[uint64]*pb.ProvableBroadcaster),
		leInstances:   make(map[uint64]map[uint64]*le.LeaderElection),
		retiredEpochs: make(map[uint64]bool),
		config:        config,
		pb1MsgType:    pb1MsgType,
		pb2MsgType:    pb2MsgType,
		leMsgType:     leMsgType,
	}
}

// buildInstanceName constructs the instance name for SMVBA components
func (f *SMVBAComponentFactory) buildInstanceName(epoch, view uint64, component string) string {
	return f.config.ProtocolName + "-r" + strconv.FormatUint(epoch, 10) +
		"-v" + strconv.FormatUint(view, 10) + "-smvba-" + component + "-" + f.config.NodeName
}

// GetOrCreatePB1 returns or creates a PB1 instance for SMVBA (epoch, view)
func (f *SMVBAComponentFactory) GetOrCreatePB1(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.retiredEpochs[epoch] {
		return nil
	}

	if _, exists := f.pb1Instances[epoch]; !exists {
		f.pb1Instances[epoch] = make(map[uint64]*pb.ProvableBroadcaster)
	}

	if inst, exists := f.pb1Instances[epoch][view]; exists {
		return inst
	}

	faultTolerance := f.config.NodeNum - f.config.QuorumNum
	local := f.config.ClusterAddr[f.config.NodeName] + ":" + strconv.Itoa(f.config.ClusterPort[f.config.NodeName])

	inst := pb.NewPBer(
		f.config.NodeName,
		f.buildInstanceName(epoch, view, "pb1"),
		local,
		f.config.ClusterAddr,
		f.config.ClusterPort,
		f.config.ClusterAddrWithPorts,
		f.pb1MsgType,
		f.config.GetTransport(),
		faultTolerance, f.config.NodeNum, f.config.LogLevel,
		f.config.TsPublicKey,
		f.config.TsPrivateKey,
		f.config.UseThresholdCrypto,
	)

	f.pb1Instances[epoch][view] = inst
	return inst
}

// GetOrCreatePB2 returns or creates a PB2 instance for SMVBA (epoch, view)
func (f *SMVBAComponentFactory) GetOrCreatePB2(epoch uint64, view uint64) *pb.ProvableBroadcaster {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.retiredEpochs[epoch] {
		return nil
	}

	if _, exists := f.pb2Instances[epoch]; !exists {
		f.pb2Instances[epoch] = make(map[uint64]*pb.ProvableBroadcaster)
	}

	if inst, exists := f.pb2Instances[epoch][view]; exists {
		return inst
	}

	faultTolerance := f.config.NodeNum - f.config.QuorumNum
	local := f.config.ClusterAddr[f.config.NodeName] + ":" + strconv.Itoa(f.config.ClusterPort[f.config.NodeName])

	inst := pb.NewPBer(
		f.config.NodeName,
		f.buildInstanceName(epoch, view, "pb2"),
		local,
		f.config.ClusterAddr,
		f.config.ClusterPort,
		f.config.ClusterAddrWithPorts,
		f.pb2MsgType,
		f.config.GetTransport(),
		faultTolerance, f.config.NodeNum, f.config.LogLevel,
		f.config.TsPublicKey,
		f.config.TsPrivateKey,
		f.config.UseThresholdCrypto,
	)

	f.pb2Instances[epoch][view] = inst
	return inst
}

// GetOrCreateLE returns or creates a leader election instance for SMVBA (epoch, view)
func (f *SMVBAComponentFactory) GetOrCreateLE(epoch uint64, view uint64) *le.LeaderElection {
	f.lock.Lock()
	defer f.lock.Unlock()
	if f.retiredEpochs[epoch] {
		return nil
	}

	if _, exists := f.leInstances[epoch]; !exists {
		f.leInstances[epoch] = make(map[uint64]*le.LeaderElection)
	}

	if inst, exists := f.leInstances[epoch][view]; exists {
		return inst
	}

	faultTolerance := f.config.NodeNum - f.config.QuorumNum
	local := f.config.ClusterAddr[f.config.NodeName] + ":" + strconv.Itoa(f.config.ClusterPort[f.config.NodeName])

	inst := le.NewLeaderElection(
		f.config.NodeName,
		f.buildInstanceName(epoch, view, "le"),
		local,
		f.config.ClusterAddr,
		f.config.ClusterPort,
		f.config.ClusterAddrWithPorts,
		f.leMsgType,
		f.config.GetTransport(),
		faultTolerance, f.config.NodeNum, f.config.LogLevel,
		f.config.TsPublicKey,
		f.config.TsPrivateKey,
		f.config.UseThresholdCrypto,
	)

	if f.config.ControlBroadcast != nil {
		inst.SetBroadcaster(f.config.ControlBroadcast)
	}
	f.leInstances[epoch][view] = inst
	return inst
}

// ReleaseEpoch drops every PB/LE component for a completed or abandoned MVBA
// epoch. The protocol layer must reject late messages for the retired epoch.
func (f *SMVBAComponentFactory) ReleaseEpoch(epoch uint64) {
	f.lock.Lock()
	defer f.lock.Unlock()
	f.retiredEpochs[epoch] = true
	delete(f.pb1Instances, epoch)
	delete(f.pb2Instances, epoch)
	delete(f.leInstances, epoch)
}
