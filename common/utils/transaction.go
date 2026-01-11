package utils

import (
	"math/rand"
	"time"
)

// GenerateTX generates a random transaction of the specified size
func GenerateTX(size int) []byte {
	rand.Seed(time.Now().UnixNano())
	tx := make([]byte, size)
	for i := 0; i < size; i++ {
		tx[i] = byte(rand.Intn(256))
	}
	return tx
}
