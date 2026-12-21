package dumbong

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/hashicorp/go-msgpack/codec"
)

var (
	canonicalProposalMagic = [4]byte{'D', 'N', 'P', 1}
	archiveEnvelopeMagic   = [4]byte{'D', 'N', 'A', 1}
)

const (
	authorStatementPrefix     = "DumboNG/proposal/v2\x00"
	archiveEnvelopeHeaderSize = 4 + 4 + 4 // magic + sigLen + dataLen
	maxArchivedSignatureBytes = 1024
)

type canonicalProposal struct {
	Proposer         string
	ProposerID       uint64
	Epoch            uint64
	Timestamp        int64
	PrevDigest       []byte
	PrevThresholdSig []byte
	Transactions     [][]byte
}

type encodedProposal struct {
	// AuthorMsg holds authorStatementPrefix || Data in a single backing buffer
	// so Ed25519 signing/verification avoids copying the full payload.
	AuthorMsg []byte
	Data      []byte
	Digest    [sha256.Size]byte
}

func newProposalCodecHandle() *codec.MsgpackHandle {
	handle := &codec.MsgpackHandle{}
	// Fixed-order array encoding is compact and deterministic so digests,
	// author signatures, and QCs bind identical bytes across replicas.
	handle.StructToArray = true
	return handle
}

func normalizeBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

func normalizeTxs(txs [][]byte) [][]byte {
	if len(txs) == 0 {
		return nil
	}
	for i, tx := range txs {
		if len(tx) == 0 && tx != nil {
			out := make([][]byte, len(txs))
			copy(out, txs)
			for j := i; j < len(out); j++ {
				if len(out[j]) == 0 {
					out[j] = nil
				}
			}
			return out
		}
	}
	return txs
}

func encodeProposal(b *Block) (encodedProposal, error) {
	if b == nil {
		return encodedProposal{}, errors.New("nil block")
	}
	cp := canonicalProposal{
		Proposer:         b.Proposer,
		ProposerID:       b.ProposerID,
		Epoch:            b.Epoch,
		Timestamp:        b.Timestamp,
		PrevDigest:       normalizeBytes(b.PrevDigest),
		PrevThresholdSig: normalizeBytes(b.PrevThresholdSig),
		Transactions:     normalizeTxs(b.Transactions),
	}

	est := len(authorStatementPrefix) + len(canonicalProposalMagic) + 128 + len(cp.Proposer) + len(cp.PrevDigest) + len(cp.PrevThresholdSig)
	for _, tx := range cp.Transactions {
		est += len(tx) + 5
	}

	var buf bytes.Buffer
	buf.Grow(est)
	buf.WriteString(authorStatementPrefix)
	buf.Write(canonicalProposalMagic[:])
	enc := codec.NewEncoder(&buf, newProposalCodecHandle())
	if err := enc.Encode(cp); err != nil {
		return encodedProposal{}, err
	}
	raw := buf.Bytes()
	data := raw[len(authorStatementPrefix):]
	return encodedProposal{
		AuthorMsg: raw,
		Data:      data,
		Digest:    sha256.Sum256(data),
	}, nil
}

func decodeCanonicalProposal(data []byte) (*Block, error) {
	if len(data) <= len(canonicalProposalMagic) || !bytes.Equal(data[:len(canonicalProposalMagic)], canonicalProposalMagic[:]) {
		return nil, errors.New("unsupported Dumbo-NG proposal encoding")
	}
	r := bytes.NewReader(data[len(canonicalProposalMagic):])
	dec := codec.NewDecoder(r, newProposalCodecHandle())
	var cp canonicalProposal
	if err := dec.Decode(&cp); err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing bytes in Dumbo-NG proposal encoding")
	}
	return &Block{
		Proposer:         cp.Proposer,
		ProposerID:       cp.ProposerID,
		Epoch:            cp.Epoch,
		Timestamp:        cp.Timestamp,
		PrevDigest:       normalizeBytes(cp.PrevDigest),
		PrevThresholdSig: normalizeBytes(cp.PrevThresholdSig),
		Transactions:     normalizeTxs(cp.Transactions),
	}, nil
}

// writeArchiveEnvelope streams the header, signature, and canonical proposal
// bytes directly to w without copying the full payload into a second buffer.
func writeArchiveEnvelope(w io.Writer, canonicalBytes, sig []byte) error {
	if len(canonicalBytes) == 0 {
		return errors.New("empty canonical proposal")
	}
	if len(sig) > maxArchivedSignatureBytes {
		return errors.New("archived signature too large")
	}
	var hdr [archiveEnvelopeHeaderSize + maxArchivedSignatureBytes]byte
	copy(hdr[:4], archiveEnvelopeMagic[:])
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(sig)))
	copy(hdr[8:8+len(sig)], sig)
	dataOffset := 8 + len(sig)
	binary.BigEndian.PutUint32(hdr[dataOffset:dataOffset+4], uint32(len(canonicalBytes)))
	if _, err := w.Write(hdr[:dataOffset+4]); err != nil {
		return err
	}
	_, err := w.Write(canonicalBytes)
	return err
}

func decodeArchiveEnvelope(raw []byte) (canonicalBytes, sig []byte, err error) {
	if len(raw) < archiveEnvelopeHeaderSize || !bytes.Equal(raw[:4], archiveEnvelopeMagic[:]) {
		return nil, nil, errors.New("invalid Dumbo-NG archive header")
	}
	sigLen := int(binary.BigEndian.Uint32(raw[4:8]))
	if sigLen < 0 || sigLen > maxArchivedSignatureBytes || 8+sigLen+4 > len(raw) {
		return nil, nil, errors.New("invalid Dumbo-NG archive signature length")
	}
	sig = raw[8 : 8+sigLen]
	dataOffset := 8 + sigLen
	dataLen := int(binary.BigEndian.Uint32(raw[dataOffset : dataOffset+4]))
	if dataLen <= 0 || dataOffset+4+dataLen != len(raw) {
		return nil, nil, errors.New("invalid Dumbo-NG archive payload length")
	}
	canonicalBytes = raw[dataOffset+4:]
	return canonicalBytes, sig, nil
}
