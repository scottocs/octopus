package utils

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"sync"

	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/share"
)

// ABA common coin using TBLS (sign_tools.go): nodes sign a shared coin message;
// once >= t partials are collected, reconstruct an intact signature and derive
// a shared seed/bit.

// CommonCoin keeps the seed state for an ABA instance round.
type CommonCoin struct {
	mu      sync.Mutex
	hasSeed bool
	seed    int64
	coin    []byte
	rng     *rand.Rand
}

// HasSeed indicates whether the coin has been set already.
func (c *CommonCoin) HasSeed() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.hasSeed }

// SetSeed sets the seed once; subsequent calls are no-ops.
func (c *CommonCoin) SetSeed(v int64) {
	c.mu.Lock()
	if !c.hasSeed {
		c.hasSeed = true
		c.seed = v
		c.rng = rand.New(rand.NewSource(v))
		if c.coin == nil {
			c.coin = make([]byte, 0)
		}
	}
	c.mu.Unlock()
}

// Seed returns the seed and whether it has been set.
func (c *CommonCoin) Seed() (int64, bool) { c.mu.Lock(); defer c.mu.Unlock(); return c.seed, c.hasSeed }

// NewCommonCoin creates a coin with an optional initial seed.
func NewCommonCoin(seed int64) *CommonCoin {
	cc := &CommonCoin{coin: make([]byte, 0)}
	if seed != 0 {
		cc.hasSeed = true
		cc.seed = seed
		cc.rng = rand.New(rand.NewSource(seed))
	}
	return cc
}

// GenerateCoin returns the next PRNG bit (0/1); requires a seed set.
func (c *CommonCoin) GenerateCoin() byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasSeed || c.rng == nil {
		return 0
	}
	return byte(c.rng.Intn(2))
}

// GetCoinAt returns the coin bit at the given index, extending the coin stream as needed.
func (c *CommonCoin) GetCoinAt(index int) byte {
	c.mu.Lock()
	// lazy init coin slice
	if c.coin == nil {
		c.coin = make([]byte, 0)
	}
	// ensure length
	for len(c.coin) <= index {
		if !c.hasSeed || c.rng == nil {
			// no seed yet; deterministically return 0 until seeded
			c.coin = append(c.coin, 0)
		} else {
			c.coin = append(c.coin, byte(c.rng.Intn(2)))
		}
	}
	b := c.coin[index]
	c.mu.Unlock()
	return b
}

// CommonCoinContainer collects partial signatures and reconstructs the intact signature.
type CommonCoinContainer struct {
	mu       sync.Mutex
	t, n     int
	pub      *share.PubPoly
	partials map[string][]byte // sender -> partial signature bytes
}

// NewCommonCoinContainer creates a new container with threshold params and public key.
func NewCommonCoinContainer(t, n int, pub *share.PubPoly) *CommonCoinContainer {
	return &CommonCoinContainer{
		t:        t,
		n:        n,
		pub:      pub,
		partials: make(map[string][]byte),
	}
}

// AddSignature records a partial signature from a sender (string identifier).
func (cc *CommonCoinContainer) AddSignature(sender string, partial []byte) {
	cc.mu.Lock()
	if _, ok := cc.partials[sender]; !ok {
		cc.partials[sender] = partial
	}
	cc.mu.Unlock()
}

// HasQuorum returns true if at least t partials were collected.
func (cc *CommonCoinContainer) HasQuorum() bool {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return len(cc.partials) >= cc.t
}

// ReconstructSignatureAndVerify rebuilds and verifies the intact TBLS signature over msg.
func (cc *CommonCoinContainer) ReconstructSignatureAndVerify(msg []byte) ([]byte, error) {
	cc.mu.Lock()
	if len(cc.partials) < cc.t {
		cc.mu.Unlock()
		return nil, errors.New("not enough partial signatures to reconstruct")
	}
	parts := make([][]byte, 0, len(cc.partials))
	for _, p := range cc.partials {
		parts = append(parts, p)
	}
	cc.mu.Unlock()

	var (
		intact   []byte
		panicErr error
	)
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicErr = fmt.Errorf("failed to assemble threshold signature: %v", r)
			}
		}()
		intact = sign.AssembleIntactTSPartial(parts, cc.pub, msg, cc.t, cc.n)
	}()
	if panicErr != nil {
		return nil, panicErr
	}
	ok, err := sign.VerifyTS(cc.pub, msg, intact)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("reconstructed signature failed verification")
	}
	return intact, nil
}

// ComputeCommonCoinMessage builds the domain-separated coin message.
func ComputeCommonCoinMessage(instanceID string, round uint64) []byte {
	return []byte(fmt.Sprintf("ABACommonCoin|%s|%d", instanceID, round))
}

// SignCommonCoinShare creates a partial threshold signature for the coin message using a private share.
func SignCommonCoinShare(priv *share.PriShare, coinMsg []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("nil private share")
	}
	sig := sign.SignTSPartial(priv, coinMsg)
	return sig, nil
}

// DeriveSeedFromSignature deterministically derives a seed from the intact signature.
func DeriveSeedFromSignature(intactSig []byte) int64 {
	h := sha256.Sum256(intactSig)
	return int64(binary.BigEndian.Uint64(h[0:8]))
}
