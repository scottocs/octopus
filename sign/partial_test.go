package sign

import "testing"

func TestPartialVerificationBindsIndexKeyAndMessage(t *testing.T) {
	shares, pub := GenTSKeys(3, 4)
	data := []byte("statement")
	sig := SignTSPartial(shares[1], data)
	for i := 0; i < 3; i++ {
		ok, err := VerifyTSPartial(pub, 1, data, sig)
		if err != nil || !ok {
			t.Fatal("valid share failed")
		}
	}
	if ok, _ := VerifyTSPartial(pub, 0, data, sig); ok {
		t.Fatal("wrong sender index accepted")
	}
	if ok, _ := VerifyTSPartial(pub, 1, []byte("other"), sig); ok {
		t.Fatal("wrong statement accepted")
	}
	_, other := GenTSKeys(3, 4)
	if ok, _ := VerifyTSPartial(other, 1, data, sig); ok {
		t.Fatal("wrong key accepted")
	}
	if ok, _ := VerifyTSPartial(pub, 1, data, []byte{0}); ok {
		t.Fatal("malformed share accepted")
	}
}
