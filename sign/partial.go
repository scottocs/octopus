package sign

import (
	"fmt"
	"go.dedis.ch/kyber/v3/pairing/bn256"
	"go.dedis.ch/kyber/v3/share"
	"go.dedis.ch/kyber/v3/sign/tbls"
	"sync/atomic"
)

var partialVerifications = newVerificationCache(32768)

// Count actual pairing checks, excluding successful cache hits and coalesced
// concurrent requests. Used by regression tests to guard against revalidation.
var partialPairingChecks atomic.Uint64

// VerifyTSPartial binds the embedded index to the authenticated sender. The
// cache key uses the evaluated public share, not just the master commitment:
// different sharing polynomials can share a master key but have different shares.
func VerifyTSPartial(pub *share.PubPoly, expected int, message, signature []byte) (bool, error) {
	if pub == nil || expected < 0 {
		return false, fmt.Errorf("invalid partial key")
	}
	idx, err := tbls.SigShare(signature).Index()
	if err != nil || idx != expected {
		return false, fmt.Errorf("partial signer index mismatch")
	}
	encoded, err := pub.Eval(expected).V.MarshalBinary()
	if err != nil {
		return false, err
	}
	return partialVerifications.verify(verificationKey(encoded, message, signature), func() (bool, error) {
		partialPairingChecks.Add(1)
		if err := tbls.Verify(bn256.NewSuite(), pub, message, signature); err != nil {
			return false, err
		}
		return true, nil
	})
}
