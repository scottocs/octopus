/*
Package conn implements the connection between a pair of nodes.
The connection will only be used in an unidirectional manner.
For example, if a node (node1) connects to another node (node2, with a port open for listening),
the connection will only be used to send data from node1 to node2.
Also, to make the connection more usable, the connection is encapsulated with the writer and encoder.
*/
package conn

import (
	"bufio"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/go-msgpack/codec"
)

// NetConn represents a connection established from one node to another.
type NetConn struct {
	target       string
	conn         net.Conn
	w            *bufio.Writer
	enc          *codec.Encoder
	writeTimeout time.Duration

	stateMu sync.Mutex
	closed  bool
	lease   chan struct{}
	leased  bool
}

// Release closes the connection in a NetConn variable.
func (n *NetConn) Release() error {
	n.stateMu.Lock()
	alreadyClosed := n.closed
	n.closed = true
	lease := n.takeLeaseLocked()
	n.stateMu.Unlock()

	if lease != nil {
		<-lease
	}
	if alreadyClosed {
		return nil
	}
	return n.conn.Close()
}

func (n *NetConn) assignLease(lease chan struct{}) bool {
	if lease == nil {
		return true
	}
	n.stateMu.Lock()
	defer n.stateMu.Unlock()
	if n.closed || n.leased {
		return false
	}
	n.lease = lease
	n.leased = true
	return true
}

func (n *NetConn) returnLease() {
	n.stateMu.Lock()
	lease := n.takeLeaseLocked()
	n.stateMu.Unlock()
	if lease != nil {
		<-lease
	}
}

func (n *NetConn) takeLeaseLocked() chan struct{} {
	if !n.leased {
		return nil
	}
	lease := n.lease
	n.lease = nil
	n.leased = false
	return lease
}

func (n *NetConn) isClosed() bool {
	n.stateMu.Lock()
	defer n.stateMu.Unlock()
	return n.closed
}
