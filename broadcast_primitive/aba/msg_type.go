package aba

// Cobalt ABA (From PACE 2022):
// 	upon event propose(v_i )
// 		if r = 0, est_0 ← v_i
// 	round r
// 		bin_values_r ← ∅
// 		broadcast bval_r(est_r)
// 		upon receiving bval_r(v) from f + 1 replicas
// 			if bval_r(v) has not been sent, broadcast bval_r(v)
// 		upon receiving bval_r(v) from n − f replicas
// 			bin_values_r ← bin_values_r ∪ {v}
// 		wait until bin_values_r ≠ ∅
// 			broadcast aux_r(v) where v ∈ bin_values_r
// 		upon receiving n − f aux_r() such that the set of values carried by these messages, vals, is a subset of bin_values_r
// 			broadcast conf_r(vals)
// 		upon receiving n − f conf_r() such that the set of values carried by these messages, vals, is a subset of bin_values_r
// 			s ← coin_r
// 			if vals = {b}
// 				est_r+1 ← b
// 				if b = s, decide(b)
// 			else est_r+1 ← s
// 		r ← r + 1

type BVALMsg struct {
	Abaname string
	Sender  string
	Start   uint64
	End     uint64
	Round   uint64
	Value   bool
}

type AUXMsg struct {
	Abaname string
	Sender  string
	Start   uint64
	End     uint64
	Round   uint64
	Value   bool
}

type CONFMsg struct {
	Abaname string
	Sender  string
	Start   uint64
	End     uint64
	Round   uint64
	Values  []bool
}

type DECIDEMsg struct {
	Abaname string
	Sender  string
	Start   uint64
	End     uint64
	Round   uint64
	Value   bool
}

// COINSHARE carries a TBLS partial signature for the common coin of a given round.
type COINSHAREMsg struct {
	Abaname    string
	Sender     string
	Start      uint64
	End        uint64
	Round      uint64
	PartialSig []byte
}

// INIT carries the initial input value of a replica (sent once at the start of the protocol).
type INITMsg struct {
	Abaname string
	Sender  string
	Start   uint64
	End     uint64
	Value   bool
}

// FINISH announces that a replica has observed input unanimity and delivered early.
type FINISHMsg struct {
	Abaname string
	Sender  string
	Start   uint64
	End     uint64
	Value   bool
}
