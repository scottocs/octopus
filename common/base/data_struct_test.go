package base

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
)

func TestCalculateMetricsUsesOnlyCompletePositiveSamples(t *testing.T) {
	stats := NewStatistics()

	stats.SetBroadcastStartTime(0, 1_000_000_000)
	stats.SetBroadcastEndTime(0, 2_000_000_000)
	stats.SetAgreementStartTime(0, 3_000_000_000)
	stats.SetFinalCommitTime(0, 4_000_000_000)

	// A partial sample must remain visible in BlockNum but must not inflate
	// latency, throughput, ValidBlockNum, or the timing CSV.
	stats.SetBroadcastStartTime(1, 1_000_000_000)
	stats.SetFinalCommitTime(1, 5_000_000_000)

	// A complete sample with a non-positive end-to-end interval is invalid.
	stats.SetBroadcastStartTime(2, 10_000_000_000)
	stats.SetBroadcastEndTime(2, 11_000_000_000)
	stats.SetAgreementStartTime(2, 12_000_000_000)
	stats.SetFinalCommitTime(2, 9_000_000_000)

	metrics := stats.CalculateMetrics(300)
	if metrics.BlockNum != 3 {
		t.Fatalf("BlockNum = %d, want 3", metrics.BlockNum)
	}
	if metrics.ValidBlockNum != 1 {
		t.Fatalf("ValidBlockNum = %d, want 1", metrics.ValidBlockNum)
	}
	if metrics.Latency != 3 {
		t.Fatalf("Latency = %f, want 3 seconds", metrics.Latency)
	}
	if metrics.Throughput != 100 {
		t.Fatalf("Throughput = %f, want 100 tx/s", metrics.Throughput)
	}

	filename := filepath.Join(t.TempDir(), "timing.csv")
	if err := stats.ExportTimingDataToCSV(filename); err != nil {
		t.Fatalf("ExportTimingDataToCSV: %v", err)
	}
	file, err := os.Open(filename)
	if err != nil {
		t.Fatalf("open timing CSV: %v", err)
	}
	defer file.Close()
	records, err := csv.NewReader(file).ReadAll()
	if err != nil {
		t.Fatalf("read timing CSV: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("CSV records = %d, want header plus one valid row", len(records))
	}
	if records[1][0] != "0" {
		t.Fatalf("exported DataSN = %s, want 0", records[1][0])
	}
}

func TestPartitionTimingRemovesBroadcastAgreementOverlap(t *testing.T) {
	broadcast, wait, agreement := partitionTiming(0, 8, 5, 10)
	if broadcast != 8 || wait != 0 || agreement != 2 {
		t.Fatalf("overlap partition = %d/%d/%d, want 8/0/2", broadcast, wait, agreement)
	}
	if broadcast+wait+agreement != 10 {
		t.Fatalf("partition sum = %d, want end-to-end latency 10", broadcast+wait+agreement)
	}
}
