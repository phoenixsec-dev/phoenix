package main

import (
	"testing"
	"time"
)

// The CLI shows server times in this machine's zone.
func TestTimesAreLocal(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	old := time.Local
	time.Local = ny
	t.Cleanup(func() { time.Local = old })
	if got := auditTime("2026-11-29T19:14:05.123Z"); got != "2026-11-29 14:14:05 EST" {
		t.Errorf("auditTime = %q", got)
	}
	if got := auditTime("not\x1b[31m a time"); got == "not\x1b[31m a time" {
		t.Errorf("auditTime passed %q through uncleaned", got)
	}
	if got := localStamp(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)); got != "2026-06-01 08:00 EDT" {
		t.Errorf("localStamp = %q", got)
	}
}
