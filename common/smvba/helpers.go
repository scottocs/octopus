package smvba

import (
	"fmt"
	"strconv"
	"strings"
)

// extractEpochViewFromName is the common implementation for extracting epoch and view
// Expected format: "protocol-r{epoch}-v{view}-smvba-{type}-{nodeName}"
func extractEpochViewFromName(name string) (uint64, uint64, error) {
	parts := strings.Split(name, "-")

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
		return 0, 0, fmt.Errorf("invalid name format: %s", name)
	}

	epoch, err := strconv.ParseUint(epochStr, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to parse epoch: %w", err)
	}

	view, err := strconv.ParseUint(viewStr, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to parse view: %w", err)
	}

	return epoch, view, nil
}

// ExtractEpochViewFromPBName extracts epoch and view from PB instance name
// Expected format: "protocol-r{epoch}-v{view}-smvba-pb{1|2}-{nodeName}"
func ExtractEpochViewFromPBName(pbname string) (uint64, uint64, error) {
	return extractEpochViewFromName(pbname)
}

// ExtractEpochViewFromLEName extracts epoch and view from LE instance name
// Expected format: "protocol-r{epoch}-v{view}-smvba-le-{nodeName}"
func ExtractEpochViewFromLEName(lename string) (uint64, uint64, error) {
	return extractEpochViewFromName(lename)
}
