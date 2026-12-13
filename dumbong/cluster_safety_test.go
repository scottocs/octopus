package dumbong

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/scottocs/octopus/common/testutil"
)

func TestSafetyClusterOrderedLogs(t *testing.T) {
	for _, tc := range []struct{ n, f int }{{4, 0}, {4, 1}, {8, 2}, {12, 3}, {16, 5}} {
		t.Run(fmt.Sprintf("n%d-f%d", tc.n, tc.f), func(t *testing.T) {
			faults := []int{}
			for i := 0; i < tc.f; i++ {
				faults = append(faults, i)
			}
			cs := testutil.ReplicaConfigs(t, tc.n, 3, 4, faults)
			nodes := []*Node{}
			for _, c := range cs {
				if c.IsFaulty {
					continue
				}
				n := NewNode(c)
				if err := n.StartP2PListen(); err != nil {
					t.Fatal(err)
				}
				nodes = append(nodes, n)
				t.Cleanup(n.Stop)
			}
			for _, n := range nodes {
				go n.Start()
			}
			deadline := time.After(40 * time.Second)
			for _, n := range nodes {
				select {
				case <-n.StatisticsFinish():
				case <-deadline:
					t.Fatalf("%s timed out", n.Name)
				}
			}
			var first []byte
			for _, n := range nodes {
				select {
				case <-n.CompletionBarrier():
				case <-deadline:
					t.Fatal("completion barrier timed out")
				}
				n.broadcastLock.RLock()
				data, _ := json.Marshal(n.safety.order)
				n.broadcastLock.RUnlock()
				if first == nil {
					first = data
				} else if !bytes.Equal(first, data) {
					t.Fatalf("ordered payloads disagree on %s", n.Name)
				}
				if n.Stats().CommittedBlockCount() != 3*(tc.n-tc.f) {
					t.Fatal("missing measured payloads")
				}
				if err := n.ExportDetails(t.TempDir()); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
