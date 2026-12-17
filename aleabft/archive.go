package aleabft

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
)

func recoveryArchiveName(proposerID, slot uint64) string {
	return strconv.FormatUint(proposerID, 10) + "-" + strconv.FormatUint(slot, 10)
}

func (n *Node) ensureRecoveryArchiveDir() (string, error) {
	if n.recoveryArchiveDir == "" {
		dir, err := os.MkdirTemp("", "aleabft-recovery-")
		if err != nil {
			return "", err
		}
		n.recoveryArchiveDir = dir
	}
	return n.recoveryArchiveDir, nil
}

func (n *Node) storeArchivedRecovery(filler FillerMsg) error {
	if len(filler.Value) == 0 {
		return nil
	}
	n.recoveryArchiveMu.Lock()
	defer n.recoveryArchiveMu.Unlock()

	dir, err := n.ensureRecoveryArchiveDir()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, recoveryArchiveName(filler.ProposerID, filler.Slot))
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(filler.FinalSig)))

	f, err := os.CreateTemp(dir, "writing-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	// Benchmark recovery archives are retained for peer FILL-GAP recovery, not
	// crash-restart durability. Match Dumbo-NG's no-fsync policy.
	if _, err = f.Write(hdr[:]); err == nil && len(filler.FinalSig) > 0 {
		_, err = f.Write(filler.FinalSig)
	}
	if err == nil {
		_, err = f.Write(filler.Value)
	}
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

func (n *Node) loadArchivedRecovery(proposerID, slot uint64) (FillerMsg, bool) {
	n.recoveryArchiveMu.Lock()
	dir := n.recoveryArchiveDir
	n.recoveryArchiveMu.Unlock()
	if dir == "" {
		return FillerMsg{}, false
	}
	data, err := os.ReadFile(filepath.Join(dir, recoveryArchiveName(proposerID, slot)))
	if err != nil || len(data) < 4 {
		return FillerMsg{}, false
	}
	sigLen := int(binary.BigEndian.Uint32(data[:4]))
	if sigLen < 0 || 4+sigLen >= len(data) {
		return FillerMsg{}, false
	}
	var sig []byte
	if sigLen > 0 {
		sig = cloneBytes(data[4 : 4+sigLen])
	}
	return FillerMsg{
		Sender:     n.Name,
		ProposerID: proposerID,
		Slot:       slot,
		Value:      data[4+sigLen:],
		FinalSig:   sig,
	}, true
}

// CloseArchive removes the temporary recovery archive directory if created.
func (n *Node) CloseArchive() {
	n.recoveryArchiveMu.Lock()
	dir := n.recoveryArchiveDir
	n.recoveryArchiveDir = ""
	n.recoveryArchiveMu.Unlock()
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
}
