package utils

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"sync"

	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/pairing/bn256"
	"go.dedis.ch/kyber/v3/share"
	"go.dedis.ch/kyber/v3/sign/tbls"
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
	mu                 sync.Mutex
	t, n               int
	pub                *share.PubPoly
	partials           map[string][]byte // sender -> partial signature bytes
	useThresholdCrypto bool              // whether to use threshold crypto (if false, use simulation)
	version            uint64            // changes only when a new sender's share is retained
	reconstructMu      sync.Mutex        // one recovery at a time; AddSignature remains independent
	cachedMessage      string
	cachedSignature    []byte
	failedMessage      string
	failedVersion      uint64
	failedErr          error
}

// NewCommonCoinContainer creates a new container with threshold params and public key.
func NewCommonCoinContainer(t, n int, pub *share.PubPoly, useThresholdCrypto bool) *CommonCoinContainer {
	return &CommonCoinContainer{
		t:                  t,
		n:                  n,
		pub:                pub,
		partials:           make(map[string][]byte),
		useThresholdCrypto: useThresholdCrypto,
	}
}

// AddSignature records a partial signature from a sender (string identifier).
func (cc *CommonCoinContainer) AddSignature(sender string, partial []byte) {
	cc.mu.Lock()
	if _, ok := cc.partials[sender]; !ok {
		cc.partials[sender] = append([]byte(nil), partial...)
		cc.version++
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
	return cc.reconstruct(msg, cc.recoverAndVerify)
}

// Keep a successful result bound to the exact message. Failed snapshots are
// reused only until new shares arrive, including shares added during recovery.
func (cc *CommonCoinContainer) reconstruct(msg []byte, recoverAndVerify func([][]byte, []byte) ([]byte, error)) ([]byte, error) {
	cc.reconstructMu.Lock()
	defer cc.reconstructMu.Unlock()
	message := string(msg)
	if cc.cachedSignature != nil && cc.cachedMessage == message {
		return append([]byte(nil), cc.cachedSignature...), nil
	}
	cc.mu.Lock()
	if len(cc.partials) < cc.t {
		cc.mu.Unlock()
		return nil, errors.New("not enough partial signatures to reconstruct")
	}
	version := cc.version
	if cc.failedErr != nil && cc.failedMessage == message && cc.failedVersion == version {
		cc.mu.Unlock()
		return nil, cc.failedErr
	}
	parts := make([][]byte, 0, len(cc.partials))
	for _, p := range cc.partials {
		parts = append(parts, p)
	}
	cc.mu.Unlock()
	intact, err := recoverAndVerify(parts, []byte(message))
	if err != nil {
		cc.failedMessage, cc.failedVersion, cc.failedErr = message, version, err
		return nil, err
	}
	cc.cachedMessage, cc.cachedSignature = message, append([]byte(nil), intact...)
	cc.failedErr = nil
	return append([]byte(nil), intact...), nil
}

func (cc *CommonCoinContainer) recoverAndVerify(parts [][]byte, msg []byte) (intact []byte, err error) {
	// Simulation mode: generate random value based on message
	if !cc.useThresholdCrypto {
		// Generate deterministic random value from message for common coin
		h := sha256.Sum256(msg)
		return h[:], nil
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			intact = nil
			err = fmt.Errorf("failed to assemble threshold signature: %v", recovered)
		}
	}()
	if cc.pub == nil {
		return nil, errors.New("missing threshold public key")
	}
	intact, err = sign.AssembleIntactTSPartialSafe(parts, cc.pub, msg, cc.t, cc.n)
	if err != nil {
		// Kyber Recover stops at the first invalid share. On failure only, filter
		// invalid/duplicate indices so later honest shares can complete recovery.
		valid := make([][]byte, 0, cc.t)
		seen := make(map[int]bool)
		suite := bn256.NewSuite()
		for _, part := range parts {
			index, indexErr := tbls.SigShare(part).Index()
			if indexErr != nil || index < 0 || index >= cc.n || seen[index] {
				continue
			}
			if tbls.Verify(suite, cc.pub, msg, part) == nil {
				seen[index] = true
				valid = append(valid, part)
			}
			if len(valid) == cc.t {
				break
			}
		}
		if len(valid) < cc.t {
			return nil, fmt.Errorf("only %d valid distinct shares, need %d: %w", len(valid), cc.t, err)
		}
		intact, err = sign.AssembleIntactTSPartialSafe(valid, cc.pub, msg, cc.t, cc.n)
		if err != nil {
			return nil, err
		}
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
func SignCommonCoinShare(priv *share.PriShare, coinMsg []byte, useThresholdCrypto bool) ([]byte, error) {
	// Simulation mode: return dummy signature
	if !useThresholdCrypto {
		return []byte("dummy_coin_share"), nil
	}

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
