package octopus

import (
	"encoding/hex"
)

// GetHashAsString returns the hash of the block as a hex string
func (b *Block) GetHashAsString() (string, error) {
	hash, err := b.GetHash()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hash), nil
}

// Deprecated: use Block.GetHashAsString() instead
func (b *Block) getHashAsString() (string, error) {
	return b.GetHashAsString()
}
