package aleabft

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

type delivery struct {
	ID   uint64 `json:"id"`
	Hash string `json:"hash"`
}

func (n *Node) recordDelivery(id uint64, value []byte) {
	sum := sha256.Sum256(value)
	n.delivered = append(n.delivered, delivery{ID: id, Hash: hex.EncodeToString(sum[:])})
}

// ExportDetails is called after the serial agreement loop has finished.
func (n *Node) ExportDetails(dir string) error {
	data, err := json.Marshal(n.delivered)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	out, err := json.Marshal(map[string]any{
		"simulated_placeholders": n.simulatedPlaceholders,
		"protocol":               "aleabft", "quorum": n.QuorumNum, "threshold_crypto": n.useThresholdCrypto,
		"order": n.delivered, "ordered_log_hash": hex.EncodeToString(sum[:]),
		"control_transport": n.abaTransport.Snapshot(), "queue_size": n.queueSize,
	})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, n.Name+"_protocol.json"), out, 0644)
}
