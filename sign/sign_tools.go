/*
Package sign implements the signature-related tools.
There are mainly two types of signatures in this project.
1. ED25519 signature: each msg must be attached with a ED25519 signature:
2. Threshold signature (t-n): data is signed combinely by t peers.
*/
package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/pairing/bls12381/gnark"
	"go.dedis.ch/kyber/v4/share"
	"go.dedis.ch/kyber/v4/sign/bls"
	"go.dedis.ch/kyber/v4/sign/tbls"
)

// -----------------------------
// Digital Signature Ed25519
// -----------------------------

// GenED25519Keys generates private and public keys for ED25519 signature.
func GenED25519Keys() (ed25519.PrivateKey, ed25519.PublicKey) {
	pubKey, privKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}

	return privKey, pubKey
}

func genMsgHashSum(data []byte) []byte {
	msgHash := sha256.New()
	_, err := msgHash.Write(data)
	if err != nil {
		panic(err)
	}
	return msgHash.Sum(nil)
}

// SignEd25519 generates the Ed25519 signature.
func SignEd25519(priKey ed25519.PrivateKey, data []byte) []byte {
	// Before signing, we need to hash our message
	// The hash is what we actually sign
	msgHashSum := genMsgHashSum(data)

	return ed25519.Sign(priKey, msgHashSum)
}

// VerifySignEd25519 verifies the Ed25519 signature.
func VerifySignEd25519(publicKey ed25519.PublicKey, data []byte, sig []byte) (bool, error) {
	msgHashSum := genMsgHashSum(data)

	return ed25519.Verify(publicKey, msgHashSum, sig), nil
}

// -----------------------------
// Aggregate Signature BLS
// -----------------------------

// Curve identifies the suite used for keys, certificates and common coins.
const Curve = "BLS12-381"

var (
	blsSuite        = gnark.NewSuite()
	blsScheme       = bls.NewSchemeOnG1(blsSuite)
	thresholdScheme = tbls.NewThresholdSchemeOnG1(blsSuite)
)

// ThresholdSignatureSize returns the encoded size of a recovered signature.
func ThresholdSignatureSize() int { return blsSuite.G1().PointLen() }

// GenBLSKeys generates a scalar and a G2 public key.
func GenBLSKeys() (kyber.Scalar, kyber.Point) {
	return blsScheme.NewKeyPair(blsSuite.RandomStream())
}

// SignBLS returns a compressed G1 signature.
func SignBLS(x kyber.Scalar, data []byte) ([]byte, error) {
	return blsScheme.Sign(x, data)
}

// VerifyBLS verifies a single BLS signature using a G2 key.
func VerifyBLS(X kyber.Point, data []byte, sig []byte) (bool, error) {
	if X == nil || X.Equal(blsSuite.G2().Point().Null()) || len(sig) != ThresholdSignatureSize() {
		return false, fmt.Errorf("invalid BLS public key or signature length")
	}
	if err := blsScheme.Verify(X, data, sig); err != nil {
		return false, err
	}
	return true, nil
}

// AggregateBLSSignatures sums G1 signatures for the same message.
// Callers must use trusted keys or separately establish proof of possession.
func AggregateBLSSignatures(sigs ...[]byte) ([]byte, error) {
	if len(sigs) == 0 {
		return nil, fmt.Errorf("no signatures to aggregate")
	}
	sum := blsSuite.G1().Point().Null()
	for _, sig := range sigs {
		if len(sig) != ThresholdSignatureSize() {
			return nil, fmt.Errorf("invalid BLS signature length")
		}
		p := blsSuite.G1().Point()
		if err := p.UnmarshalBinary(sig); err != nil {
			return nil, err
		}
		sum.Add(sum, p)
	}
	return sum.MarshalBinary()
}

// AggregateBLSPublicKeys adds the registered G2 public keys.
func AggregateBLSPublicKeys(keys ...kyber.Point) kyber.Point {
	sum := blsSuite.G2().Point().Null()
	for _, key := range keys {
		sum.Add(sum, key)
	}
	return sum
}

// VerifyBLSAggregate verifies a same-message signature for the aggregate key.
func VerifyBLSAggregate(aggPub kyber.Point, data []byte, aggSig []byte) (bool, error) {
	return VerifyBLS(aggPub, data, aggSig)
}

// EncodeBLSPublicKey encodes a G2 public key to bytes.
func EncodeBLSPublicKey(X kyber.Point) ([]byte, error) {
	return X.MarshalBinary()
}

// DecodeBLSPublicKey decodes bytes into a G2 public key point.
func DecodeBLSPublicKey(data []byte) (kyber.Point, error) {
	if len(data) != blsSuite.G2().PointLen() {
		return nil, fmt.Errorf("invalid BLS public key length")
	}
	X := blsSuite.G2().Point()
	if err := X.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	if X.Equal(blsSuite.G2().Point().Null()) {
		return nil, fmt.Errorf("invalid identity public key")
	}
	return X, nil
}

// -----------------------------
// Threshold Signature BLS (t-n)
// -----------------------------

// GenTSKeys generates n private shares and a public polynomial with threshold t.
// The threshold signature format encodes each zero-based signer index in two bytes.
func GenTSKeys(t, n int) ([]*share.PriShare, *share.PubPoly) {
	if t < 1 || t > n || n > 1<<16 {
		panic("invalid threshold key parameters")
	}
	secret := blsSuite.G2().Scalar().Pick(blsSuite.RandomStream())
	priPoly := share.NewPriPoly(blsSuite.G2(), uint32(t), secret, blsSuite.RandomStream())
	pubPoly := priPoly.Commit(blsSuite.G2().Point().Base())
	shares := priPoly.Shares(uint32(n))
	return shares, pubPoly
}

// SignTSPartial generates the partial threshold signature.
func SignTSPartial(priKey *share.PriShare, data []byte) []byte {
	if priKey == nil || priKey.I >= 1<<16 {
		panic("invalid threshold share index")
	}
	partialSig, err := thresholdScheme.Sign(priKey, data)
	if err != nil {
		panic(err)
	}

	return partialSig
}

// AssembleIntactTSPartial assembles the intact threshold signature.
func AssembleIntactTSPartial(partialSigs [][]byte, pubPoly *share.PubPoly, data []byte, t, n int) []byte {
	intactSig, err := AssembleIntactTSPartialSafe(partialSigs, pubPoly, data, t, n)
	if err != nil {
		panic(err)
	}
	return intactSig
}

// AssembleIntactTSPartialSafe verifies distinct shares through the SAME cached
// verification path used at admission, then interpolates their G1 points.
// Kyber tbls.Recover performs its own BLS verification and must not be used here:
// it would repeat pairings for shares already verified by the protocol.
// No caller-controlled "already verified" flag can bypass verification.
func AssembleIntactTSPartialSafe(partialSigs [][]byte, pubPoly *share.PubPoly, data []byte, t, n int) ([]byte, error) {
	if pubPoly == nil || t <= 0 || n < t || n > 1<<16 || pubPoly.Threshold() != int64(t) {
		return nil, fmt.Errorf("invalid threshold recovery parameters")
	}
	points := make([]*share.PubShare, 0, t)
	seen := make(map[int]bool, t)
	for _, raw := range partialSigs {
		// Keep the bytes used for interpolation identical to the verified bytes.
		signature := bytes.Clone(raw)
		part := tbls.SigShare(signature)
		index, err := part.Index()
		if err != nil || index < 0 || index >= n {
			return nil, fmt.Errorf("invalid threshold share index")
		}
		if seen[index] {
			continue
		}
		ok, err := VerifyTSPartial(pubPoly, index, data, signature)
		if err != nil {
			return nil, fmt.Errorf("invalid threshold share: %w", err)
		}
		if !ok {
			return nil, fmt.Errorf("invalid threshold share")
		}
		point := blsSuite.G1().Point()
		if err := point.UnmarshalBinary(part.Value()); err != nil {
			return nil, fmt.Errorf("invalid threshold share point: %w", err)
		}
		seen[index] = true
		points = append(points, &share.PubShare{I: uint32(index), V: point})
		if len(points) == t {
			break
		}
	}
	if len(points) < t {
		return nil, fmt.Errorf("only %d distinct shares, need %d", len(points), t)
	}
	point, err := share.RecoverCommit(blsSuite.G1(), points, uint32(t), uint32(n))
	if err != nil {
		return nil, fmt.Errorf("threshold interpolation failed: %w", err)
	}
	intact, err := point.MarshalBinary()
	if err != nil {
		return nil, err
	}
	// Aggregate verification is a distinct security check, not another check of
	// each partial. Repeated consumers reuse the existing intact-signature cache.
	ok, err := VerifyTS(pubPoly, data, intact)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("invalid reconstructed threshold signature")
	}
	return intact, nil
}

// VerifyTS verifies the threshold signature.
func VerifyTS(pubPoly *share.PubPoly, data []byte, intactSig []byte) (bool, error) {
	if pubPoly == nil || pubPoly.Threshold() < 1 || len(intactSig) != ThresholdSignatureSize() {
		return false, fmt.Errorf("invalid threshold public key or signature length")
	}
	publicKey := pubPoly.Commit()
	encodedKey, err := publicKey.MarshalBinary()
	if err != nil {
		return false, err
	}
	key := verificationKey(encodedKey, data, intactSig)
	return thresholdVerifications.verify(key, func() (bool, error) {
		return VerifyBLS(publicKey, data, intactSig)
	})
}

// encode encodes the data into bytes.
// Data can be of any type.
// Examples can be seen form the tests.
func encode(data interface{}) ([]byte, error) {
	buf := bytes.Buffer{}
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decode decodes bytes into the data.
// Data should be passed in the format of a pointer to a type.
// Examples can be seen form the tests.
func decode(s []byte, data interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(s))
	if err := dec.Decode(data); err != nil {
		return err
	}
	return nil
}

// TSPartialMarshalled defines an intermediate type to marshall the partial key,
// since private share of a threshold signature cannot be encoded as bytes directly.
type TSPartialMarshalled struct {
	Curve  string
	I      uint32
	Binary []byte
}

// MarshallTSPartialKey marshalls the V field in the private share as bytes,
// and create the intermediate type: TSPartialMarshalled.
func MarshallTSPartialKey(priShare *share.PriShare) (*TSPartialMarshalled, error) {
	shareAsBytes, err := priShare.V.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &TSPartialMarshalled{
		Curve:  Curve,
		I:      priShare.I,
		Binary: shareAsBytes,
	}, nil
}

// UnMarshallTSPartialKey unmarshalls the V field in the private share from TSPartialMarshalled.Binary.
func UnMarshallTSPartialKey(par *TSPartialMarshalled) (*share.PriShare, error) {
	if par == nil || par.Curve != Curve || par.I >= 1<<16 || len(par.Binary) != blsSuite.G2().ScalarLen() {
		return nil, fmt.Errorf("invalid %s share, regenerate node configs", Curve)
	}
	shareDecoded := &share.PriShare{
		I: par.I,
		V: blsSuite.G2().Scalar(),
	}
	err := shareDecoded.V.UnmarshalBinary(par.Binary)
	if err != nil {
		return nil, err
	}
	canonical, err := shareDecoded.V.MarshalBinary()
	if err != nil || !bytes.Equal(canonical, par.Binary) {
		return nil, fmt.Errorf("invalid private share encoding")
	}
	return shareDecoded, nil
}

// EncodeTSPartialKey encodes the private share of a threshold signature.
func EncodeTSPartialKey(priShare *share.PriShare) ([]byte, error) {
	mtspk, err := MarshallTSPartialKey(priShare)
	if err != nil {
		return nil, err
	}
	return encode(mtspk)
}

// DecodeTSPartialKey decodes the private share of a threshold signature.
func DecodeTSPartialKey(data []byte) (*share.PriShare, error) {
	var par TSPartialMarshalled
	if err := decode(data, &par); err != nil {
		return nil, err
	}
	return UnMarshallTSPartialKey(&par)
}

// EqualTSPartialKey compares if two private shares equal.
func EqualTSPartialKey(p1, p2 *share.PriShare) bool {
	return p1.I == p2.I && bytes.Equal(p1.Hash(blsSuite), p2.Hash(blsSuite))
}

// TSPublicMarshalled defines an intermediate type to marshall the public key,
// since public key of a threshold signature cannot be encoded as bytes directly.
type TSPublicMarshalled struct {
	Curve       string
	BaseBytes   []byte
	CommitBytes [][]byte
}

// MarshallTSPublicKey marshalls the V field in the private share as bytes,
// and create the intermediate type: TSPartialMarshalled.
func MarshallTSPublicKey(pubKey *share.PubPoly) (*TSPublicMarshalled, error) {
	base, commits := pubKey.Info()

	baseAsBytes, err := base.MarshalBinary()
	if err != nil {
		return nil, err
	}

	commitCount := len(commits)
	commitBytes := make([][]byte, commitCount)
	for i, commit := range commits {
		commitBytes[i], err = commit.MarshalBinary()
		if err != nil {
			return nil, err
		}
	}

	return &TSPublicMarshalled{
		Curve:       Curve,
		BaseBytes:   baseAsBytes,
		CommitBytes: commitBytes,
	}, nil
}

// UnMarshallTSPublicKey unmarshalls the public key from TSPublicMarshalled.
func UnMarshallTSPublicKey(tspm *TSPublicMarshalled) (*share.PubPoly, error) {
	if tspm == nil || tspm.Curve != Curve || len(tspm.CommitBytes) == 0 {
		return nil, fmt.Errorf("expected %s threshold key, regenerate node configs", Curve)
	}
	baseDecoded, err := DecodeBLSPublicKey(tspm.BaseBytes)
	if err != nil {
		return nil, err
	}
	commitsDecoded := make([]kyber.Point, len(tspm.CommitBytes))
	for i, cb := range tspm.CommitBytes {
		tmp, err := DecodeBLSPublicKey(cb)
		if err != nil {
			return nil, err
		}
		commitsDecoded[i] = tmp
	}

	return share.NewPubPoly(blsSuite.G2(), baseDecoded, commitsDecoded), nil
}

// EncodeTSPublicKey encodes the public key of a threshold signature.
func EncodeTSPublicKey(pubkey *share.PubPoly) ([]byte, error) {
	tspm, err := MarshallTSPublicKey(pubkey)
	if err != nil {
		return nil, err
	}

	return encode(tspm)
}

// DecodeTSPublicKey decodes the public key of a threshold signature.
func DecodeTSPublicKey(data []byte) (*share.PubPoly, error) {
	var tspm TSPublicMarshalled
	if err := decode(data, &tspm); err != nil {
		return nil, err
	}
	return UnMarshallTSPublicKey(&tspm)
}
