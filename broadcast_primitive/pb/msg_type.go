package pb

// Provable broadcast[sDumbo]
//  upon receiving input value (v_s, π)  		// only P_s:
// 		multicast (Value, ID, v_s, π)
// 	upon receiving (Value, ID, v_s, π) from P_s for the first time:
// 		if ValueValidation(ID, v_s, π) = true then
//  		output value := <v_s, π>
//  		let h_s := H(v_s)
//  		ρ_i ← SignShare(sk_i‖<ID, h_s>)
//  		send (Echo, ID, ρ_i) to P_s
// 	upon receiving (Echo, ID, ρ_j) from P_j for the first time: 	// only P_s
// 		if VerifyShare(<ID, h_s>, (j, ρ_j)) = true then	
//  		S_s ← S_s ∪ {j, ρ_j}
// 		if |S_s| = 2f + 1 then
//  		σ_s ← Combine(<>ID, h_s>, S_s)
//  		output lock := <h_s, σ_s>

// (Value, ID, v_s, π)
type VALMsg struct {
	Pbname   string
	Proposer string
	DataSN   uint64
	Data     []byte
	Proof    []byte // proof π for value validation
}

// (Echo, ID, ρ_i)
type ECHOMsg struct {
	Pbname   string
	Sender   string
	Proposer string
	DataSN   uint64
	ShareSig []byte // BLS threshold signature share ρ_i
}

