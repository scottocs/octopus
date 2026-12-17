package octopus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

type archiveCandidate struct {
	height     uint64
	proposerID uint64
	digest     []byte
	snapshot   Block
}

// schedulePayloadArchiveLocked collects committed RQC blocks older than the
// in-memory retention window and schedules them for background spillover into
// TMPDIR. The caller must hold n.Lock; n.archiveMu is never held during I/O.
func (n *Node) schedulePayloadArchiveLocked() {
	if n.payloadRetention == 0 || n.ledger == nil || n.ledger.H <= n.payloadRetention {
		return
	}
	cutoff := n.ledger.H - n.payloadRetention
	if cutoff <= n.payloadArchiveFloor {
		return
	}
	nodeNum := uint64(n.NodeNum)
	var candidates []archiveCandidate
	for height := n.payloadArchiveFloor; height < cutoff; height++ {
		for proposerID, b := range n.ledger.Blocks[height] {
			if !hasRQCPayload(b) || len(b.Transactions) == 0 {
				continue
			}
			sn := height*nodeNum + proposerID
			digest := n.rqcDigests[sn]
			if len(digest) != sha256.Size {
				continue
			}
			candidates = append(candidates, archiveCandidate{
				height:     height,
				proposerID: proposerID,
				digest:     bytes.Clone(digest),
				snapshot:   *b,
			})
		}
	}
	n.payloadArchiveFloor = cutoff
	if len(candidates) == 0 {
		return
	}

	n.archiveMu.Lock()
	if n.archiveClosed {
		n.archiveMu.Unlock()
		return
	}
	n.archiveWG.Add(1)
	n.archiveMu.Unlock()

	go n.archiveCommittedPayloads(candidates)
}

func (n *Node) archiveCommittedPayloads(candidates []archiveCandidate) {
	defer n.archiveWG.Done()
	for _, c := range candidates {
		data, err := canonicalProposalData(&c.snapshot)
		if err != nil {
			if n.Logger != nil {
				n.Logger.Error("cannot encode committed payload for archive", "height", c.height, "proposerID", c.proposerID, "error", err)
			}
			continue
		}
		if err := n.storeArchivedPayload(c.digest, data); err != nil {
			if !errors.Is(err, os.ErrClosed) && n.Logger != nil {
				n.Logger.Error("cannot archive committed payload", "height", c.height, "proposerID", c.proposerID, "error", err)
			}
			continue
		}
		n.Lock.Lock()
		if cur := n.ledger.Blocks[c.height][c.proposerID]; cur != nil && cur.BlockStatus == ResolvedRQC {
			cur.Transactions = nil
		}
		n.Lock.Unlock()
	}
}

func (n *Node) ensureArchiveDir() (string, error) {
	n.archiveMu.Lock()
	defer n.archiveMu.Unlock()
	if n.archiveClosed {
		return "", os.ErrClosed
	}
	if n.payloadArchiveDir == "" {
		dir, err := os.MkdirTemp("", "octopus-recovery-")
		if err != nil {
			return "", err
		}
		n.payloadArchiveDir = dir
	}
	return n.payloadArchiveDir, nil
}

func (n *Node) storeArchivedPayload(digest, data []byte) error {
	n.archiveIOMu.Lock()
	defer n.archiveIOMu.Unlock()

	dir, err := n.ensureArchiveDir()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, hex.EncodeToString(digest))
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	f, err := os.CreateTemp(dir, "writing-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	// Benchmark recovery archives are retained for peer PULL recovery, not for
	// crash-restart durability. Match Dumbo-NG's no-fsync policy.
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(name, path); err != nil {
		if _, statErr := os.Stat(path); statErr == nil {
			return nil
		}
		return err
	}
	return nil
}

func (n *Node) loadArchivedPayload(digest []byte) []byte {
	if len(digest) != sha256.Size {
		return nil
	}
	n.archiveMu.Lock()
	dir := n.payloadArchiveDir
	closed := n.archiveClosed
	n.archiveMu.Unlock()
	if dir == "" || closed {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(dir, hex.EncodeToString(digest)))
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(data)
	if !bytes.Equal(sum[:], digest) {
		return nil
	}
	return data
}

// FlushArchive waits for any scheduled background payload spillovers to finish.
func (n *Node) FlushArchive() {
	n.archiveWG.Wait()
}

// CloseArchive stops future spillovers, waits for active ones, and removes the
// temporary archive directory if one was created.
func (n *Node) CloseArchive() {
	n.archiveMu.Lock()
	n.archiveClosed = true
	n.archiveMu.Unlock()
	n.archiveWG.Wait()
	n.archiveMu.Lock()
	dir := n.payloadArchiveDir
	n.payloadArchiveDir = ""
	n.archiveMu.Unlock()
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
}
