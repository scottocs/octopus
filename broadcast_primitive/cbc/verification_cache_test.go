package cbc

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"octopus/broadcast_primitive/utils"
	"octopus/sign"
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
	c.valCache[sn]["node0"] = newCachedVAL(payload)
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

func TestCachedVALIsImmutableAndDigestBound(t *testing.T) {
	c := NewCBCer("node1", "immutable-node1", "", nil, nil, nil, nil, nil, 1, 4, 3, 0, nil, nil, false)
	raw := []byte("first")
	digest := utils.GenMsgHashSum(raw)
	c.ensureMaps(1, "node1")
	c.valCache[1]["node1"] = newCachedVAL(raw)
	raw[0] ^= 1
	first := c.CachedPayload("node1", 1, digest)
	if string(first) != "first" {
		t.Fatal("cache aliases caller bytes")
	}
	first[0] ^= 1
	if string(c.CachedPayload("node1", 1, digest)) != "first" {
		t.Fatal("returned payload aliases cache")
	}
	if c.CachedPayload("node1", 1, utils.GenMsgHashSum(raw)) != nil || c.CachedPayload("node1", 2, digest) != nil || c.CachedPayload("node0", 1, digest) != nil {
		t.Fatal("cache did not bind payload to digest, proposer and slot")
	}
	c.Release(1)
	if c.CachedPayload("node1", 1, digest) != nil {
		t.Fatal("released cache survived")
	}
}
