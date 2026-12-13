package testutil

import (
	"crypto/ed25519"
	"github.com/scottocs/octopus/common/quorum"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/sign"
	"net"
	"strconv"
	"testing"
)

// ReplicaConfigs allocates independent ephemeral TCP ports and real q-of-n keys.
func ReplicaConfigs(t *testing.T, n, rounds, batch int, faults []int) []*config.Config {
	t.Helper()
	indices := map[string]int{}
	addrs := map[string]string{}
	ports := map[string]int{}
	targets := map[string]uint8{}
	public := map[string]ed25519.PublicKey{}
	private := map[string]ed25519.PrivateKey{}
	for i := 0; i < n; i++ {
		name := "node" + strconv.Itoa(i)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		l.Close()
		indices[name] = i
		addrs[name] = "127.0.0.1"
		ports[name] = p
		targets[net.JoinHostPort("127.0.0.1", strconv.Itoa(p))] = uint8(i)
		private[name], public[name] = sign.GenED25519Keys()
	}
	shares, pub := sign.GenTSKeys(quorum.Size(n), n)
	out := make([]*config.Config, n)
	for i := range out {
		name := "node" + strconv.Itoa(i)
		c := config.New(name, 4, indices, addrs, ports, nil, targets, nil, public, private[name], pub, shares[i], 5, false, batch, rounds, true, 64)
		c.FaultyNodes = append([]int(nil), faults...)
		c.FaultyNumber = len(faults)
		for _, f := range faults {
			if f == i {
				c.IsFaulty = true
			}
		}
		out[i] = c
	}
	return out
}
