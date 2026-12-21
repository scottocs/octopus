package sign

import (
	"bytes"
	"testing"
)

func TestBLS12381ThresholdEncoding(t *testing.T) {
	shares, pub := GenTSKeys(3, 4)
	message := []byte("threshold round trip")
	encoded, err := MarshallTSPublicKey(pub)
	if err != nil || encoded.Curve != "BLS12-381" || len(encoded.BaseBytes) != 96 || len(encoded.CommitBytes) != 3 {
		t.Fatalf("unexpected threshold key encoding: %v", err)
	}
	for _, point := range encoded.CommitBytes {
		if len(point) != 96 {
			t.Fatalf("G2 commitment size %d", len(point))
		}
	}
	parts := make([][]byte, len(shares))
	for i, share := range shares {
		parts[i] = SignTSPartial(share, message)
		if len(parts[i]) != 50 {
			t.Fatalf("share size %d", len(parts[i]))
		}
		if ok, _ := VerifyTSPartial(pub, i, message, append(bytes.Clone(parts[i]), 0)); ok {
			t.Fatal("accepted an extended share")
		}
	}
	first, err := AssembleIntactTSPartialSafe(parts[:3], pub, message, 3, 4)
	if err != nil || len(first) != 48 {
		t.Fatalf("G1 signature size %d, err %v", len(first), err)
	}
	second, err := AssembleIntactTSPartialSafe(parts[1:], pub, message, 3, 4)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("different signer quorums must produce the same signature: %v", err)
	}
	if ok, _ := VerifyTS(pub, message, append(bytes.Clone(first), 0)); ok {
		t.Fatal("accepted an extended signature")
	}
	encoded.Curve = ""
	if _, err = UnMarshallTSPublicKey(encoded); err == nil {
		t.Fatal("accepted an untagged public key")
	}
	private, err := MarshallTSPartialKey(shares[0])
	if err != nil || private.Curve != Curve {
		t.Fatalf("missing private share curve: %v", err)
	}
	private.Curve = ""
	if _, err = UnMarshallTSPartialKey(private); err == nil {
		t.Fatal("accepted an untagged private share")
	}
}
