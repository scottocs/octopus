package tockowl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

type Certificate struct {
	Round             uint64
	Owner, Phase      int
	Digest, ValueHash string
	Signature         []byte
}

type Proposal struct {
	Instance uint64
	Owner    int
	Round    uint64
	Value    []byte
	Parent   *Certificate
	Auth     []byte
}

type Best struct {
	V     string
	Owner int
	Q     [3]*Certificate
}

type Message struct {
	Kind         string
	Round        uint64
	Owner, Phase int
	Proposal     *Proposal
	Certificate  *Certificate
	Share        []byte
	Best         *Best
	Digest       string
}

func encoded(v any) []byte { b, _ := json.Marshal(v); return b }

func digest(v any) string { h := sha256.Sum256(encoded(v)); return hex.EncodeToString(h[:]) }

func proposalDigest(p *Proposal) string {
	if p == nil {
		return ""
	}
	return digest(struct {
		Instance uint64
		Owner    int
		Round    uint64
		Value    []byte
		Parent   *Certificate
	}{p.Instance, p.Owner, p.Round, p.Value, p.Parent})
}

func valueHash(v []byte) string { h := sha256.Sum256(v); return hex.EncodeToString(h[:]) }

func (e *Engine) statement(c *Certificate) []byte {
	return encoded(struct {
		Domain            string
		Instance, Round   uint64
		Owner, Phase      int
		Digest, ValueHash string
	}{"TockOwl/CBC/v1", e.Instance, c.Round, c.Owner, c.Phase, c.Digest, c.ValueHash})
}

func (e *Engine) coinStatement(r uint64) []byte {
	return encoded(struct {
		Domain          string
		Instance, Round uint64
	}{"TockOwl/coin/v1", e.Instance, r})
}
