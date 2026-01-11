package smvba

import (
	"fmt"
)

// ExtractEpochViewFromName extracts epoch and view from instance name
// Supports formats like:
// - "protocol-r{epoch}-v{view}-smvba-{type}-{nodeName}"
// - "DumboNG-r{epoch}-v{view}-smvba-{type}-{nodeName}"
// - "sDumbo-r{epoch}-v{view}-smvba-{type}-{nodeName}"
func ExtractEpochViewFromName(name string, protocolPrefix string) (epoch uint64, view uint64, err error) {
	// Find the prefix position
	idx := 0
	for idx <= len(name)-len(protocolPrefix) {
		if name[idx:idx+len(protocolPrefix)] == protocolPrefix {
			break
		}
		idx++
	}

	if idx > len(name)-len(protocolPrefix) {
		return 0, 0, fmt.Errorf("invalid name format (prefix not found): %s", name)
	}

	// Parse "r{epoch}-v{view}" pattern
	if _, err := fmt.Sscanf(name[idx+len(protocolPrefix):], "%d-v%d", &epoch, &view); err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch and view from name %s: %v", name, err)
	}

	return epoch, view, nil
}

// ExtractEpochViewFromPBName extracts epoch and view from PB instance name
// Expected format: "protocol-r{epoch}-v{view}-smvba-pb{1|2}-{nodeName}"
func ExtractEpochViewFromPBName(pbname string, protocolPrefix string) (uint64, uint64, error) {
	return ExtractEpochViewFromName(pbname, protocolPrefix)
}

// ExtractEpochViewFromLEName extracts epoch and view from LE instance name
// Expected format: "protocol-r{epoch}-v{view}-smvba-le-{nodeName}"
func ExtractEpochViewFromLEName(lename string, protocolPrefix string) (uint64, uint64, error) {
	return ExtractEpochViewFromName(lename, protocolPrefix)
}
