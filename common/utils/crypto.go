package utils

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
)

// GenMsgHashSum generates a SHA256 hash of the data
func GenMsgHashSum(data []byte) ([]byte, error) {
	msgHash := sha256.New()
	_, err := msgHash.Write(data)
	if err != nil {
		return nil, err
	}
	return msgHash.Sum(nil), nil
}

// Encode encodes the data into bytes using JSON
func Encode(data interface{}) ([]byte, error) {
	buf := bytes.Buffer{}
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Decode decodes bytes into the data using JSON
func Decode(s []byte, data interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(s))
	if err := dec.Decode(data); err != nil {
		return err
	}
	return nil
}

// HashBytes generates SHA256 hash of bytes
func HashBytes(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}
