package testutil

import (
	"math/rand"
	"sort"
	"time"
)

func RandomFaultySet(nodeNum, faultyNum int) map[int]bool {
	faulty := make(map[int]bool, faultyNum)
	if nodeNum <= 0 || faultyNum <= 0 {
		return faulty
	}
	if faultyNum > nodeNum {
		faultyNum = nodeNum
	}

	perm := rand.New(rand.NewSource(time.Now().UnixNano())).Perm(nodeNum)
	for _, idx := range perm[:faultyNum] {
		faulty[idx] = true
	}
	return faulty
}

func FaultyIndices(faulty map[int]bool) []int {
	indices := make([]int, 0, len(faulty))
	for idx := range faulty {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	return indices
}
