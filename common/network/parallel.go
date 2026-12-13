package network

import (
	"crypto/ed25519"
	"strconv"
	"sync"

	"github.com/scottocs/octopus/common/utils"
	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
)

// BroadcastMessageParallel shares the same authenticated wire format and single
// signature as BroadcastMessage. Destinations write concurrently, as in Octopus
// payload fan-out. Protocol state never waits for a particular destination's ACK.
func BroadcastMessageParallel(msg interface{}, tag uint8, key ed25519.PrivateKey, addrs map[string]string, ports map[string]int, trans *conn.NetworkTransport) error {
	data, err := utils.Encode(msg)
	if err != nil {
		return err
	}
	sig := sign.SignEd25519(key, data)
	var wg sync.WaitGroup
	for name, addr := range addrs {
		target := addr + ":" + strconv.Itoa(ports[name])
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := trans.GetConn(target)
			if err != nil {
				return
			}
			_ = conn.SendMsg(c, tag, msg, sig)
			_ = trans.ReturnConn(c)
		}()
	}
	wg.Wait()
	return nil
}
