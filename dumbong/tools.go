package dumbong

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"math/rand"
	"time"
)

// genMsgHashSum generates a SHA256 hash of the data
func genMsgHashSum(data []byte) ([]byte, error) {
	msgHash := sha256.New()
	_, err := msgHash.Write(data)
	if err != nil {
		return nil, err
	}
	return msgHash.Sum(nil), nil
}

// encode encodes the data into bytes using JSON
func encode(data interface{}) ([]byte, error) {
	buf := bytes.Buffer{}
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decode decodes bytes into the data using JSON
func decode(s []byte, data interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(s))
	if err := dec.Decode(data); err != nil {
		return err
	}
	return nil
}

// getHash returns the SHA256 hash of a block
func (b *Block) getHash() ([]byte, error) {
	encodedBlock, err := encode(b)
	if err != nil {
		return nil, err
	}
	return genMsgHashSum(encodedBlock)
}

// generateTX generates a random transaction of the specified size
func generateTX(size int) []byte {
	rand.Seed(time.Now().UnixNano())
	tx := make([]byte, size)
	for i := 0; i < size; i++ {
		tx[i] = byte(rand.Intn(256))
	}
	return tx
}

// hashBytes generates SHA256 hash of bytes
func hashBytes(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}
