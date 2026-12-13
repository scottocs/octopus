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

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/pairing/bn256"
	"go.dedis.ch/kyber/v3/share"
	"go.dedis.ch/kyber/v3/sign/bls"
	"go.dedis.ch/kyber/v3/sign/tbls"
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

// GenBLSKeys generates a BLS key pair (private scalar on G2 and public point on G2).
// The private key is a kyber.Scalar and the public key is a kyber.Point on G2.
func GenBLSKeys() (kyber.Scalar, kyber.Point) {
	suite := bn256.NewSuite()
	x := suite.G2().Scalar().Pick(suite.RandomStream())
	X := suite.G2().Point().Mul(x, nil)
	return x, X
}

// SignBLS creates a BLS signature on the given message using the private key x.
// The signature is a point on G1 serialized to bytes.
func SignBLS(x kyber.Scalar, data []byte) ([]byte, error) {
	suite := bn256.NewSuite()
	return bls.Sign(suite, x, data)
}

// VerifyBLS verifies a single BLS signature with the given public key on the message.
func VerifyBLS(X kyber.Point, data []byte, sig []byte) (bool, error) {
	suite := bn256.NewSuite()
	if err := bls.Verify(suite, X, data, sig); err != nil {
		return false, err
	}
	return true, nil
}

// AggregateBLSSignatures aggregates multiple BLS signatures (all on the same message)
// into a single signature by summing the points on G1.
func AggregateBLSSignatures(sigs ...[]byte) ([]byte, error) {
	suite := bn256.NewSuite()
	return bls.AggregateSignatures(suite, sigs...)
}

// AggregateBLSPublicKeys aggregates multiple public keys (G2 points) into a single public key
// for verifying a multisignature on a single message.
func AggregateBLSPublicKeys(keys ...kyber.Point) kyber.Point {
	suite := bn256.NewSuite()
	return bls.AggregatePublicKeys(suite, keys...)
}

// VerifyBLSAggregate verifies an aggregated signature against an aggregated public key
// for the case where all signers signed the same message.
func VerifyBLSAggregate(aggPub kyber.Point, data []byte, aggSig []byte) (bool, error) {
	suite := bn256.NewSuite()
	if err := bls.Verify(suite, aggPub, data, aggSig); err != nil {
		return false, err
	}
	return true, nil
}

// EncodeBLSPublicKey encodes a G2 public key to bytes.
func EncodeBLSPublicKey(X kyber.Point) ([]byte, error) {
	return X.MarshalBinary()
}

// DecodeBLSPublicKey decodes bytes into a G2 public key point.
func DecodeBLSPublicKey(data []byte) (kyber.Point, error) {
	suite := bn256.NewSuite()
	X := suite.G2().Point()
	if err := X.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	return X, nil
}

// -----------------------------
// Threshold Signature BLS (t-n)
// -----------------------------

// GenTSKeys generate private and public keys for threshold signature.
// @t: the number of threshold (e.g., 2f+1 in BFT).
// @return: []*share.PriShare includes t private keys, each of which is assigned to a peer.
// @return: *share.PubPoly is the public key, the same public key is assigned to each peer.
func GenTSKeys(t, n int) ([]*share.PriShare, *share.PubPoly) {
	suite := bn256.NewSuite()
	secret := suite.G1().Scalar().Pick(suite.RandomStream())
	priPoly := share.NewPriPoly(suite.G2(), t, secret, suite.RandomStream())
	pubPoly := priPoly.Commit(suite.G2().Point().Base())
	shares := priPoly.Shares(n)
	return shares, pubPoly
}

// SignTSPartial generates the partial threshold signature.
func SignTSPartial(priKey *share.PriShare, data []byte) []byte {
	suite := bn256.NewSuite()
	partialSig, err := tbls.Sign(suite, priKey, data)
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
	if pubPoly == nil || t <= 0 || n < t || pubPoly.Threshold() != t {
		return nil, fmt.Errorf("invalid threshold recovery parameters")
	}
	suite := bn256.NewSuite()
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
		point := suite.G1().Point()
		if err := point.UnmarshalBinary(part.Value()); err != nil {
			return nil, fmt.Errorf("invalid threshold share point: %w", err)
		}
		seen[index] = true
		points = append(points, &share.PubShare{I: index, V: point})
		if len(points) == t {
			break
		}
	}
	if len(points) < t {
		return nil, fmt.Errorf("only %d distinct shares, need %d", len(points), t)
	}
	point, err := share.RecoverCommit(suite.G1(), points, t, n)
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
	if pubPoly == nil {
		return false, fmt.Errorf("nil threshold public key")
	}
	publicKey := pubPoly.Commit()
	encodedKey, err := publicKey.MarshalBinary()
	if err != nil {
		return false, err
	}
	key := verificationKey(encodedKey, data, intactSig)
	return thresholdVerifications.verify(key, func() (bool, error) {
		if err := bls.Verify(bn256.NewSuite(), publicKey, data, intactSig); err != nil {
			return false, err
		}
		return true, nil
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
	I      int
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
		I:      priShare.I,
		Binary: shareAsBytes,
	}, nil
}

// UnMarshallTSPartialKey unmarshalls the V field in the private share from TSPartialMarshalled.Binary.
func UnMarshallTSPartialKey(par *TSPartialMarshalled) (*share.PriShare, error) {
	suite := bn256.NewSuite()
	shareDecoded := &share.PriShare{
		I: par.I,
		V: suite.G2().Scalar(),
	}
	err := shareDecoded.V.UnmarshalBinary(par.Binary)
	if err != nil {
		return nil, err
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
	suite := bn256.NewSuite()
	return p1.I == p2.I && bytes.Equal(p1.Hash(suite), p2.Hash(suite))
}

// TSPublicMarshalled defines an intermediate type to marshall the public key,
// since public key of a threshold signature cannot be encoded as bytes directly.
type TSPublicMarshalled struct {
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
		BaseBytes:   baseAsBytes,
		CommitBytes: commitBytes,
	}, nil
}

// UnMarshallTSPublicKey unmarshalls the public key from TSPublicMarshalled.
func UnMarshallTSPublicKey(tspm *TSPublicMarshalled) (*share.PubPoly, error) {
	baseDecoded := bn256.NewSuite().G2().Point()
	err := baseDecoded.UnmarshalBinary(tspm.BaseBytes)
	if err != nil {
		return nil, err
	}
	commitsDecoded := make([]kyber.Point, len(tspm.CommitBytes))
	for i, cb := range tspm.CommitBytes {
		tmp := bn256.NewSuite().G2().Point()
		err = tmp.UnmarshalBinary(cb)
		if err != nil {
			return nil, err
		}
		commitsDecoded[i] = tmp
	}

	return share.NewPubPoly(bn256.NewSuite().G2(), baseDecoded, commitsDecoded), nil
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
