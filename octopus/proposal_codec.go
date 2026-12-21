package octopus

import (
	"bytes"
	"encoding/binary"

	"octopus/common/base"
)

var proposalCodec = base.ProposalCodec{'O', 'C', 'P', 1}

func encodeProposal(block *Block) ([]byte, error) {
	return proposalCodec.Encode(block)
}

func decodeProposal(data []byte, block *Block) error {
	return proposalCodec.Decode(data, block)
}

// proposalView borrows the transaction bytes of an immutable OCP v1 VAL.
// Only the canonical MessagePack array and raw string forms used by the
// encoder qualify. All other encodings go through the general decoder.
// The ordinary codec verifies every non-transaction field on a small copy
// with an empty transaction array, including the normalized proof fields.
func proposalView(raw []byte) (Block, bool) {
	const prefixLen = len(proposalCodec)
	if len(raw) < prefixLen+3 || !bytes.Equal(raw[:prefixLen], proposalCodec[:]) ||
		raw[prefixLen] != 0x9a || raw[prefixLen+1]&0xe0 != 0xa0 { // array(10), fixstr proposer
		return Block{}, false
	}
	start := prefixLen + 2 + int(raw[prefixLen+1]&31)
	if start >= len(raw) {
		return Block{}, false
	}
	pos := start + 1
	var count int
	list := raw[start]
	switch {
	case list&0xf0 == 0x90: // fixarray
		count = int(list & 15)
	case list == 0xdc && len(raw)-pos >= 2: // array16
		count = int(binary.BigEndian.Uint16(raw[pos:]))
		if count < 16 {
			return Block{}, false
		}
		pos += 2
	default:
		return Block{}, false
	}
	if count > (len(raw)-pos)/2 {
		return Block{}, false
	}
	txs := make([][]byte, count)
	for i := range txs {
		if pos >= len(raw) {
			return Block{}, false
		}
		tag := raw[pos]
		pos++
		var size int
		switch {
		case tag&0xe0 == 0xa0: // fixstr
			size = int(tag & 31)
			// Let the general codec handle empty vs nil.
			if size == 0 {
				return Block{}, false
			}
		case tag == 0xda && len(raw)-pos >= 2: // str16 (WriteExt is disabled)
			size = int(binary.BigEndian.Uint16(raw[pos:]))
			if size < 32 {
				return Block{}, false
			}
			pos += 2
		default:
			return Block{}, false
		}
		if size > len(raw)-pos {
			return Block{}, false
		}
		end := pos + size
		txs[i] = raw[pos:end:end]
		pos = end
	}
	// Three integers, status and four nil proof fields fit in 32 bytes.
	if len(raw)-pos > 32 {
		return Block{}, false
	}
	stub := make([]byte, 0, start+1+len(raw)-pos)
	stub = append(stub, raw[:start]...)
	stub = append(stub, 0x90)
	stub = append(stub, raw[pos:]...)
	var block Block
	if decodeProposal(stub, &block) != nil {
		return Block{}, false
	}
	canonical, err := canonicalProposalData(&block)
	if err != nil || !bytes.Equal(canonical, stub) {
		return Block{}, false
	}
	block.Transactions = txs
	return block, true
}
