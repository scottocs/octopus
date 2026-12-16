package base

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// AgreementTiming describes a local decision, independent of the block latency
// partition. Proposed is zero if a replica decided without submitting an input.
type AgreementTiming struct {
	Kind                       string
	Start, End                 uint64 // ABA range, or the same MVBA epoch in both fields
	Bit                        bool   // ABA only
	View, Payloads             uint64 // MVBA only
	Entered, Proposed, Decided time.Time
}

// Keep the monotonic component until subtraction. Offsets are comparable only
// within one process, including across concurrent ABA ranges on the same node.
var agreementOrigin = time.Now()

func ExportAgreements(dir, name string, samples []AgreementTiming) error {
	f, err := os.Create(filepath.Join(dir, name+"_agreement.csv"))
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	write := func(record []string) error {
		if err := w.Write(record); err != nil {
			f.Close()
			return err
		}
		return nil
	}
	if err := write([]string{"kind", "start", "end", "bit", "view", "payloads", "enter_ns", "propose_ns", "decide_ns", "propose_to_decide_ms"}); err != nil {
		return err
	}
	number := func(x uint64) string { return strconv.FormatUint(x, 10) }
	offset := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return strconv.FormatInt(t.Sub(agreementOrigin).Nanoseconds(), 10)
	}
	for _, a := range samples {
		var bit, view, payloads, duration string
		if a.Kind == "mvba" {
			view, payloads = number(a.View), number(a.Payloads)
		} else if a.Bit {
			bit = "1"
		} else {
			bit = "0"
		}
		if !a.Proposed.IsZero() && !a.Decided.IsZero() {
			duration = strconv.FormatFloat(float64(a.Decided.Sub(a.Proposed))/1e6, 'f', 6, 64)
		}
		if err := write([]string{a.Kind, number(a.Start), number(a.End), bit, view, payloads, offset(a.Entered), offset(a.Proposed), offset(a.Decided), duration}); err != nil {
			return err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
