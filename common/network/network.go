package network

import (
	"errors"
	"reflect"
	"strconv"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/conn"
)

// NetworkManager handles P2P network connections for BFT nodes
type NetworkManager struct {
	nodeName             string
	clusterPort          map[string]int
	clusterAddrWithPorts map[string]uint8
	maxPool              int
	trans                *conn.NetworkTransport
	logger               hclog.Logger
}

// NewNetworkManager creates a new network manager
func NewNetworkManager(nodeName string, clusterPort map[string]int,
	clusterAddrWithPorts map[string]uint8, maxPool int, logger hclog.Logger) *NetworkManager {
	return &NetworkManager{
		nodeName:             nodeName,
		clusterPort:          clusterPort,
		clusterAddrWithPorts: clusterAddrWithPorts,
		maxPool:              maxPool,
		logger:               logger,
	}
}

// StartP2PListen starts the node to listen for P2P connections
func (nm *NetworkManager) StartP2PListen(reflectedTypesMap map[uint8]reflect.Type) error {
	var err error
	nm.trans, err = conn.NewTCPTransport(":"+strconv.Itoa(nm.clusterPort[nm.nodeName]), 30*time.Second,
		nil, nm.maxPool, reflectedTypesMap)
	if err != nil {
		return err
	}
	return nil
}

// EstablishP2PConns establishes P2P connections with other nodes
func (nm *NetworkManager) EstablishP2PConns() error {
	if nm.trans == nil {
		return errors.New("networkTransport has not been created")
	}
	for addrWithPort := range nm.clusterAddrWithPorts {
		connect, err := nm.trans.GetConn(addrWithPort)
		if err != nil {
			return err
		}
		err = nm.trans.ReturnConn(connect)
		if err != nil {
			return err
		}
		nm.logger.Debug("connection has been established", "sender", nm.nodeName, "receiver", addrWithPort)
	}
	return nil
}

// GetTransport returns the network transport
func (nm *NetworkManager) GetTransport() *conn.NetworkTransport {
	return nm.trans
}
