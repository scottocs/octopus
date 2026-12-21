package base

import (
	"bytes"
	"errors"

	"github.com/hashicorp/go-msgpack/codec"
)

// ProposalCodec prefixes fixed-order MessagePack blocks with a three-byte
// protocol tag and a version. CBC certificates bind these exact bytes.
type ProposalCodec [4]byte

func newProposalCodecHandle() *codec.MsgpackHandle {
	handle := &codec.MsgpackHandle{}
	// A fixed-order array is both smaller and deterministic. Determinism matters
	// because CBC certificates bind the encoded bytes, not the decoded Block.
	handle.StructToArray = true
	return handle
}

// Encode returns the byte string used for broadcast, recovery and hashing.
func (prefix ProposalCodec) Encode(block *Block) ([]byte, error) {
	if block == nil {
		return nil, errors.New("nil block")
	}

	var payload bytes.Buffer
	// Include the payload bytes, not just the per-transaction headers.
	size := len(prefix) + 128 + len(block.Proposer) + len(block.Transactions)*5
	for _, tx := range block.Transactions {
		size += len(tx)
	}
	payload.Grow(size)
	payload.Write(prefix[:])
	enc := codec.NewEncoder(&payload, newProposalCodecHandle())
	if err := enc.Encode(block); err != nil {
		return nil, err
	}
	return payload.Bytes(), nil
}

// Decode accepts only proposals with the expected protocol and version.
func (prefix ProposalCodec) Decode(data []byte, block *Block) error {
	if block == nil {
		return errors.New("nil block destination")
	}
	if len(data) < len(prefix) || !bytes.Equal(data[:len(prefix)], prefix[:]) {
		return errors.New("unsupported proposal encoding")
	}
	dec := codec.NewDecoder(bytes.NewReader(data[len(prefix):]), newProposalCodecHandle())
	if err := dec.Decode(block); err != nil {
		return err
	}
	// Check before voting as well as on recovery. A valid empty block
	// encodes an empty array, while nil is reserved for missing data.
	if block.Transactions == nil {
		return errors.New("missing proposal transaction array")
	}
	return nil
}
