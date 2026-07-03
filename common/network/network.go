package network

import (
	"crypto/ed25519"
	"errors"
	"reflect"
	"strconv"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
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
			nm.logger.Debug("connection could not be established", "sender", nm.nodeName, "receiver", addrWithPort, "error", err)
			continue
		}
		err = nm.trans.ReturnConn(connect)
		if err != nil {
			nm.logger.Debug("connection could not be returned to pool", "sender", nm.nodeName, "receiver", addrWithPort, "error", err)
			continue
		}
		nm.logger.Debug("connection has been established", "sender", nm.nodeName, "receiver", addrWithPort)
	}
	return nil
}

// GetTransport returns the network transport
func (nm *NetworkManager) GetTransport() *conn.NetworkTransport {
	return nm.trans
}

// ============================================================================
// Common Message Broadcasting Functions
// ============================================================================

// BroadcastMessage broadcasts a message to all nodes in the cluster
// This is a generic broadcast function that can be used by any protocol
func BroadcastMessage(
	msg interface{},
	msgTag uint8,
	privateKey ed25519.PrivateKey,
	clusterAddr map[string]string,
	clusterPort map[string]int,
	trans *conn.NetworkTransport,
) error {
	payload, err := utils.Encode(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(privateKey, payload)

	for name, addr := range clusterAddr {
		port := clusterPort[name]
		target := addr + ":" + strconv.Itoa(port)
		netConn, err := trans.GetConn(target)
		if err != nil {
			continue
		}
		if err := conn.SendMsg(netConn, msgTag, msg, sig); err != nil {
			_ = trans.ReturnConn(netConn)
			continue
		}
		_ = trans.ReturnConn(netConn)
	}
	return nil
}

// SendMessage sends a message to a specific node in the cluster
func SendMessage(
	msg interface{},
	msgTag uint8,
	target string,
	privateKey ed25519.PrivateKey,
	clusterAddr map[string]string,
	clusterPort map[string]int,
	trans *conn.NetworkTransport,
) error {
	payload, err := utils.Encode(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(privateKey, payload)

	addr := clusterAddr[target]
	port := clusterPort[target]
	targetAddr := addr + ":" + strconv.Itoa(port)

	netConn, err := trans.GetConn(targetAddr)
	if err != nil {
		return err
	}
	if err := conn.SendMsg(netConn, msgTag, msg, sig); err != nil {
		_ = trans.ReturnConn(netConn)
		return err
	}
	_ = trans.ReturnConn(netConn)
	return nil
}
