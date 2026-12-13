package network

import (
	"crypto/ed25519"
	"strconv"

	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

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
