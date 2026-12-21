package sign

import (
	"fmt"
	"sync/atomic"

	"go.dedis.ch/kyber/v4/share"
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
	idx, err := thresholdScheme.IndexOf(signature)
	if err != nil || idx != expected {
		return false, fmt.Errorf("partial signer index mismatch")
	}
	encoded, err := pub.Eval(uint32(expected)).V.MarshalBinary()
	if err != nil {
		return false, err
	}
	return partialVerifications.verify(verificationKey(encoded, message, signature), func() (bool, error) {
		partialPairingChecks.Add(1)
		if err := thresholdScheme.VerifyPartial(pub, message, signature); err != nil {
			return false, err
		}
		return true, nil
	})
}
