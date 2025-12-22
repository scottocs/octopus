package le

// LeaderElection[sDumbo]:
// 	upon the protocol is activate on identifier ID do
// 		σ_i ← SignShare(2f+1)(sk_i, ID)
// 		multicast (SHARE, ID, σ_i)
// 		wait until |Σ| = 2f + 1
// 			return H(Combine(2f+1)(ID, Σ)) % n + 1, where H is a random oracle
// 	upon receiving (SHARE, ID, σ_j ) from j for the first time do
// 		if ShareVerify(2f+1)(ID, (j, σ_j )) = 1 then
// 			Σ ← Σ ∪ {(j, σ_j )}

// SHAREMsg carries a TBLS partial signature over the election identifier.
type SHAREMsg struct {
	Lename     string
	Sender     string
	InstanceID uint64
	PartialSig []byte
}
