package octopus

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"octopus/common/base"
)

type resolutionEntry struct {
	ID   uint64 `json:"id"`
	Hash string `json:"hash"`
	Kind string `json:"kind"`
}

func (n *Node) recordResolutionLocked(id uint64, status uint8, b *Block) {
	e := resolutionEntry{ID: id, Hash: "dummy", Kind: "dummy"}
	if status == ResolvedRQC {
		digest := n.payloads[id].orderDigest
		if len(digest) == 0 {
			// A directly supplied block has no certified byte image.
			data, err := canonicalProposalData(b)
			if err != nil {
				panic(err)
			}
			h := sha256.Sum256(data)
			digest = h[:]
		}
		e.Hash = hex.EncodeToString(digest)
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
	n.abaLock.RLock()
	timings := append([]base.AgreementTiming(nil), n.abaTimings...)
	n.abaLock.RUnlock()
	if err := base.ExportAgreements(dir, n.Name, timings); err != nil {
		return err
	}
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
	d := &n.diagnostics
	out := map[string]any{
		"agreement_instances": len(timings),
		"protocol":            "octopus", "quorum": n.QuorumNum, "threshold_crypto": n.useThresholdCrypto,
		"aba_input_zero_delay_ms": float64(n.abaInputZeroDelay) / float64(time.Millisecond),
		"ell":                     n.abaRowThreshold, "producer_space": n.producerSpace, "lookahead": n.lookaheadColumns(),
		"root_only_best_case": n.rootOnlyBestCase,
		"order":               payload, "ordered_log_hash": hex.EncodeToString(sum[:]),
		"resolved_positions": len(all), "control_transport": counters,
		"events": map[string]uint64{
			"root_true": d.rootDecisionTrue.Load(), "root_false": d.rootDecisionFalse.Load(),
			"row_aba": d.rowABAStarts.Load(), "refinement_aba": d.refinementABAStarts.Load(),
			"dummy": d.dqcBlocks.Load(), "missing_after_true": d.missingAfterTrue.Load(),
			"pull_attempts": d.pullAttempts.Load(), "payload_recoveries": d.payloadRecoveries.Load(),
			"certificate_recoveries": d.certificateRecoveries.Load(),
		},
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, n.Name+"_protocol.json"), encoded, 0644)
}
