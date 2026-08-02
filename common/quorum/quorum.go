// Package quorum defines the committee fault bound and quorum used by every
// active protocol and by threshold-key generation.
package quorum

// MaxFaults returns the largest integer f satisfying n >= 3f+1.
func MaxFaults(nodeCount int) int {
	if nodeCount <= 0 {
		return 0
	}
	return (nodeCount - 1) / 3
}

// Size returns the single protocol quorum q=n-f. For committees larger than
// exactly 3f+1 this is deliberately more conservative than 2f+1.
func Size(nodeCount int) int {
	if nodeCount <= 0 {
		return 0
	}
	return nodeCount - MaxFaults(nodeCount)
}
