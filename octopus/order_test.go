package octopus

import (
	"encoding/json"
	"github.com/scottocs/octopus/broadcast_primitive/aba"
	"os"
	"path/filepath"
	"testing"
)

func TestExportedOrderFollowsDeliveredPrefixAndIncludesDummy(t *testing.T) {
	n := newRowConsensusTestNode(4, 1)
	for epoch := uint64(0); epoch < 2; epoch++ {
		for pid := uint64(0); pid < 4; pid++ {
			addTestRQC(n, epoch, pid)
		}
	}
	n.onABADecided(aba.Decision{Start: 4, End: 7, Value: true})
	if len(n.orderedResolutions) != 0 {
		t.Fatal("future batch leaked into exported log")
	}
	n.onABADecided(aba.Decision{Start: 0, End: 3, Value: true})
	if len(n.orderedResolutions) != 8 {
		t.Fatal("delivered payload prefix not recorded")
	}
	n.markBlockAsDQC(8)
	if len(n.orderedResolutions) != 9 || n.orderedResolutions[8].Kind != "dummy" {
		t.Fatal("dummy missing from full resolution log")
	}
	for i, e := range n.orderedResolutions {
		if e.ID != uint64(i) {
			t.Fatal("exported order is not a prefix")
		}
	}
	n.Name = "node0"
	dir := t.TempDir()
	if err := n.ExportDetails(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "node0_protocol.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Order    []resolutionEntry
		Resolved int    `json:"resolved_positions"`
		Hash     string `json:"ordered_log_hash"`
	}
	if json.Unmarshal(data, &d) != nil || len(d.Order) != 8 || d.Resolved != 9 || len(d.Hash) != 64 {
		t.Fatal("incomplete export")
	}
}
