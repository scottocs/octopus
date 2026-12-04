package cbc

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/sign"
)

func TestCachedCBCFinalStillDeliversLatePayloadAndRejectsAlteredProof(t *testing.T) {
	shares, pub := sign.GenTSKeys(3, 4)
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := NewCBCer("node0", "cache-cbc-node0", "", nil, nil, nil, nil, nil, 1, 4, 3, 0, pub, shares[0], true)
	const sn = uint64(12)
	payload := []byte("payload after certificate")
	hash := utils.GenMsgHashSum(payload)
	digest, err := c.echoDigestFromHash("node0", sn, hash)
	if err != nil {
		t.Fatal(err)
	}
	parts := make([][]byte, 3)
	for i := range parts {
		parts[i] = sign.SignTSPartial(shares[i], digest)
	}
	sig := sign.AssembleIntactTSPartial(parts, pub, digest, 3, 4)
	final := &FINALMsg{Cbcname: c.cbcName, Sender: "node0", Proposer: "node0", DataSN: sn, DataHash: hash, FinalSig: sig}
	for i := 0; i < 8; i++ {
		if err := c.HandleCBCFinalMsg(private, final); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.certificateCh) != 1 || len(c.dataCh) != 0 {
		t.Fatal("wrong certificate/payload output count")
	}
	if err := c.VerifyCertificate("node1", sn, hash, sig); err == nil {
		t.Fatal("cache accepted different proposer")
	}
	if err := c.VerifyCertificate("node0", sn+1, hash, sig); err == nil {
		t.Fatal("cache accepted different slot")
	}
	if err := c.VerifyCertificate("node0", sn, []byte("other hash"), sig); err == nil {
		t.Fatal("cache accepted different digest")
	}
	bad := bytes.Clone(sig)
	bad[len(bad)-1] ^= 1
	if err := c.VerifyCertificate("node0", sn, hash, bad); err == nil {
		t.Fatal("cache accepted different signature")
	}
	c.lock.Lock()
	c.valCache[sn]["node0"] = bytes.Clone(payload)
	c.lock.Unlock()
	if err := c.HandleCBCFinalMsg(private, final); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-c.dataCh:
		if !bytes.Equal(out.Data, payload) {
			t.Fatal("wrong recovered payload")
		}
	default:
		t.Fatal("cached proof suppressed late payload delivery")
	}
	c.Release(sn)
	if err := c.HandleCBCFinalMsg(private, final); err != nil {
		t.Fatal(err)
	}
	if err := c.VerifyCertificate("node0", sn, hash, bad); err == nil {
		t.Fatal("release made arbitrary PULL proof valid")
	}
}
