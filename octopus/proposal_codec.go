package octopus

import (
	"bytes"
	"errors"

	"github.com/hashicorp/go-msgpack/codec"
)

var proposalCodecMagic = [...]byte{'O', 'C', 'P', 1}

func newProposalCodecHandle() *codec.MsgpackHandle {
	handle := &codec.MsgpackHandle{}
	// A fixed-order array is both smaller and deterministic. Determinism matters
	// because CBC certificates bind the encoded bytes, not the decoded Block.
	handle.StructToArray = true
	return handle
}

// encodeProposal uses a compact, versioned binary representation for Octopus
// payloads. CBC treats the result as opaque bytes, so this changes neither the
// CBC primitive nor the wire representation used by other protocols.
func encodeProposal(block *Block) ([]byte, error) {
	if block == nil {
		return nil, errors.New("nil block")
	}

	var payload bytes.Buffer
	payload.Grow(len(proposalCodecMagic) + len(block.Transactions)*3)
	payload.Write(proposalCodecMagic[:])
	enc := codec.NewEncoder(&payload, newProposalCodecHandle())
	if err := enc.Encode(block); err != nil {
		return nil, err
	}
	return payload.Bytes(), nil
}

func decodeProposal(data []byte, block *Block) error {
	if block == nil {
		return errors.New("nil block destination")
	}
	if len(data) < len(proposalCodecMagic) || !bytes.Equal(data[:len(proposalCodecMagic)], proposalCodecMagic[:]) {
		return errors.New("unsupported Octopus proposal encoding")
	}
	dec := codec.NewDecoder(bytes.NewReader(data[len(proposalCodecMagic):]), newProposalCodecHandle())
	if err := dec.Decode(block); err != nil {
		return err
	}
	// Check before voting as well as on recovery. A valid empty block
	// encodes an empty array, while nil is reserved for missing data.
	if block.Transactions == nil {
		return errors.New("missing Octopus transaction array")
	}
	return nil
}
