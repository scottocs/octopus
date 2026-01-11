package smvba

import (
	"fmt"
	"strconv"
	"strings"
)

// ExtractEpochViewFromPBName extracts epoch and view from PB instance name
// Expected format: "protocol-r{epoch}-v{view}-smvba-pb{1|2}-{nodeName}"
func ExtractEpochViewFromPBName(pbname string) (uint64, uint64, error) {
	// Example: "sDumbo-r0-v0-smvba-pb1-node0" or "Dumbo-NG-r0-v0-smvba-pb1-node0"
	parts := strings.Split(pbname, "-")

	var epochStr, viewStr string
	for _, part := range parts {
		if strings.HasPrefix(part, "r") && len(part) > 1 {
			epochStr = part[1:]
		}
		if strings.HasPrefix(part, "v") && len(part) > 1 {
			viewStr = part[1:]
		}
	}

	if epochStr == "" || viewStr == "" {
		return 0, 0, fmt.Errorf("invalid PB name format: %s", pbname)
	}

	epoch, err := strconv.ParseUint(epochStr, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch from PB name: %w", err)
	}

	view, err := strconv.ParseUint(viewStr, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to parse view from PB name: %w", err)
	}

	return epoch, view, nil
}

// ExtractEpochViewFromLEName extracts epoch and view from LE instance name
// Expected format: "protocol-r{epoch}-v{view}-smvba-le-{nodeName}"
func ExtractEpochViewFromLEName(lename string) (uint64, uint64, error) {
	// Example: "sDumbo-r0-v0-smvba-le-node0" or "Dumbo-NG-r0-v0-smvba-le-node0"
	parts := strings.Split(lename, "-")

	var epochStr, viewStr string
	for _, part := range parts {
		if strings.HasPrefix(part, "r") && len(part) > 1 {
			epochStr = part[1:]
		}
		if strings.HasPrefix(part, "v") && len(part) > 1 {
			viewStr = part[1:]
		}
	}

	if epochStr == "" || viewStr == "" {
		return 0, 0, fmt.Errorf("invalid LE name format: %s", lename)
	}

	epoch, err := strconv.ParseUint(epochStr, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch from LE name: %w", err)
	}

	view, err := strconv.ParseUint(viewStr, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to parse view from LE name: %w", err)
	}

	return epoch, view, nil
}
