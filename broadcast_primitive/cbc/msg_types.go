package cbc

// Echo Broadcast[Rei94]
// 	upon c-broadcast(m): 												// only Ps
// 		send message (SEND, m) to all
// 	upon receiving a message (SEND, m) from Ps:
// 		σ ← sign_i(ECHO‖s‖m)
// 		send message (ECHO, m, σ) to Ps
// 	upon receiving (n+f+1)/2 messages (ECHO, m, σ_j) with valid σ_j:	// only Ps
//		let Σ be the list of all received signatures σ_j
// 		send message (FINAL, m, Σ) to all
// 	upon receiving a message (FINAL, m, Σ) from Ps with d ((n+f+1)/2) valid signatures in Σ:
// 		c-deliver(m)

// (Send, m)
type VALMsg struct {
	Cbcname  string
	Proposer string
	DataSN   uint64
	Data     []byte
}

// (ECHO‖s‖m)
// for partial signatures
type EchoDigest struct {
	Context  string // canonical CBC session, independent of the local receiver
	Tag      string // "ECHO"
	Proposer string
	DataSN   uint64
	DataHash []byte
}

// (ECHO, m, σ)
type ECHOMsg struct {
	Cbcname    string
	Sender     string
	Proposer   string
	DataSN     uint64
	PartialSig []byte // TS partial signature over EchoDigest
}

// (FINAL, m, Σ)
type FINALMsg struct {
	Cbcname  string
	Sender   string
	Proposer string
	DataSN   uint64
	DataHash []byte // hash covered by FinalSig; permits certificate verification before VAL
	FinalSig []byte // aggregated TS signature over EchoDigest
}
