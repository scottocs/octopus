package quorum

import "testing"

func TestSizeUsesNMinusMaximumFaults(t *testing.T) {
	tests := []struct {
		n, f, q int
	}{
		{8, 2, 6},
		{16, 5, 11},
		{32, 10, 22},
		{64, 21, 43},
		{96, 31, 65},
	}
	for _, test := range tests {
		if got := MaxFaults(test.n); got != test.f {
			t.Errorf("MaxFaults(%d) = %d, want %d", test.n, got, test.f)
		}
		if got := Size(test.n); got != test.q {
			t.Errorf("Size(%d) = %d, want %d", test.n, got, test.q)
		}
	}
}
