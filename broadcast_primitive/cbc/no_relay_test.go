package cbc

import (
	"bytes"
	"github.com/scottocs/octopus/broadcast_primitive/utils"
	"github.com/scottocs/octopus/sign"
	"testing"
)

// A receiver has nonempty outbound peers but no transport. Any unsolicited
// relay would try to use that transport and fail this test. Keys and QCs are real.
func noRelayReceiver(t *testing.T) (*ConsistentBroadcaster, *FINALMsg, []byte) {
	t.Helper()
	shares, pub := sign.GenTSKeys(3, 4)
	c := NewCBCer("node1", "no-relay-node1", "", map[string]string{"node2": "127.0.0.1"}, map[string]int{"node2": 1}, nil, map[string]uint8{"FINAL": 2}, nil, 1, 4, 3, 0, pub, shares[1], true)
	data := []byte("certified proposal")
	hash := utils.GenMsgHashSum(data)
	statement, err := c.echoDigestFromHash("node0", 0, hash)
	if err != nil {
		t.Fatal(err)
	}
	parts := [][]byte{}
	for _, i := range []int{0, 1, 2} {
		parts = append(parts, sign.SignTSPartial(shares[i], statement))
	}
	qc, err := sign.AssembleIntactTSPartialSafe(parts, pub, statement, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	return c, &FINALMsg{Cbcname: "no-relay-node0", Sender: "node0", Proposer: "node0", DataSN: 0, DataHash: hash, FinalSig: qc}, data
}

func TestCBCReceiverDoesNotRelayFINAL(t *testing.T) {
	for _, withPayload := range []bool{false, true} {
		name := "certificate-only"
		if withPayload {
			name = "with-payload"
		}
		t.Run(name, func(t *testing.T) {
			c, msg, data := noRelayReceiver(t)
			privateKey, _ := sign.GenED25519Keys()
			if withPayload {
				c.ensureMaps(0, "node0")
				c.valCache[0]["node0"] = bytes.Clone(data)
			}
			if err := c.HandleCBCFinalMsg(privateKey, msg); err != nil {
				t.Fatal(err)
			}
			select {
			case cert := <-c.ReturnCertificateChan():
				if !bytes.Equal(cert.FinalSig, msg.FinalSig) || !bytes.Equal(cert.DataHash, msg.DataHash) {
					t.Fatal("wrong certificate")
				}
			default:
				t.Fatal("missing local certificate")
			}
			if withPayload {
				select {
				case d := <-c.ReturnDataChan():
					if !bytes.Equal(d.Data, data) {
						t.Fatal("wrong payload")
					}
				default:
					t.Fatal("missing local payload")
				}
			} else {
				select {
				case <-c.ReturnDataChan():
					t.Fatal("delivered absent payload")
				default:
				}
			}
			if err := c.HandleCBCFinalMsg(privateKey, msg); err != nil {
				t.Fatal(err)
			}
			select {
			case <-c.ReturnCertificateChan():
				t.Fatal("duplicate certificate")
			default:
			}
			select {
			case <-c.ReturnDataChan():
				t.Fatal("duplicate payload")
			default:
			}
			if c.finalSent[0]["node0"] {
				t.Fatal("receiver entered proposer send path")
			}
		})
	}
}

func TestCBCNoRelayStillRejectsInvalidFINAL(t *testing.T) {
	c, msg, _ := noRelayReceiver(t)
	privateKey, _ := sign.GenED25519Keys()
	msg.FinalSig = []byte("invalid")
	if err := c.HandleCBCFinalMsg(privateKey, msg); err == nil {
		t.Fatal("accepted invalid RQC")
	}
	select {
	case <-c.ReturnCertificateChan():
		t.Fatal("emitted invalid certificate")
	default:
	}
	select {
	case <-c.ReturnDataChan():
		t.Fatal("emitted uncertified data")
	default:
	}
}

func TestCBCNoRelayAllowsPayloadAfterCertificate(t *testing.T) {
	c, msg, data := noRelayReceiver(t)
	privateKey, _ := sign.GenED25519Keys()
	if err := c.HandleCBCFinalMsg(privateKey, msg); err != nil {
		t.Fatal(err)
	}
	<-c.ReturnCertificateChan()
	// Model the matching proposal reaching the cache after the certificate.
	c.lock.Lock()
	c.valCache[0]["node0"] = bytes.Clone(data)
	c.lock.Unlock()
	if err := c.HandleCBCFinalMsg(privateKey, msg); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-c.ReturnDataChan():
		if !bytes.Equal(d.Data, data) {
			t.Fatal("wrong recovered payload")
		}
	default:
		t.Fatal("missing delayed payload")
	}
	select {
	case <-c.ReturnCertificateChan():
		t.Fatal("duplicate certificate")
	default:
	}
}
