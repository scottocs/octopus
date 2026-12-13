package octopus

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

type resolutionEntry struct {
	ID   uint64 `json:"id"`
	Hash string `json:"hash"`
	Kind string `json:"kind"`
}

func (n *Node) recordResolutionLocked(id uint64, status uint8, b *Block) {
	e := resolutionEntry{ID: id, Hash: "dummy", Kind: "dummy"}
	if status == ResolvedRQC {
		data, err := canonicalProposalData(b)
		if err != nil {
			panic(err)
		}
		h := sha256.Sum256(data)
		e.Hash = hex.EncodeToString(h[:])
		e.Kind = "normal"
	}
	n.orderedResolutions = append(n.orderedResolutions, e)
}

// The complete log hash includes dummy resolutions; order lists actual payloads
// only, matching the standard TPS sample set. Both are captured before pruning.
func (n *Node) ExportDetails(dir string) error {
	n.Lock.RLock()
	all := append([]resolutionEntry(nil), n.orderedResolutions...)
	n.Lock.RUnlock()
	data, _ := json.Marshal(all)
	sum := sha256.Sum256(data)
	payload := []resolutionEntry{}
	for _, e := range all {
		if e.Kind == "normal" {
			payload = append(payload, e)
		}
	}
	counters := ""
	if n.abaTransport != nil {
		counters = n.abaTransport.Snapshot()
	}
	out := map[string]interface{}{"protocol": "octopus", "quorum": n.QuorumNum, "threshold_crypto": n.useThresholdCrypto, "aba_input_zero_delay_ms": float64(n.abaInputZeroDelay) / float64(time.Millisecond), "order": payload, "ordered_log_hash": hex.EncodeToString(sum[:]), "resolved_positions": len(all), "control_transport": counters}
	encoded, _ := json.Marshal(out)
	return os.WriteFile(filepath.Join(dir, n.Name+"_protocol.json"), encoded, 0644)
}
