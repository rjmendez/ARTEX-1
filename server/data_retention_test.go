package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestParseRetentionDays(t *testing.T) {
	const def = 7
	boom := errors.New("boom")
	cases := []struct {
		name  string
		value string
		ok    bool
		err   error
		want  int
	}{
		{"unset uses default (default-on)", "", false, nil, def},
		{"explicit value honoured", "30", true, nil, 30},
		{"explicit zero disables", "0", true, nil, 0},
		{"surrounding whitespace trimmed", "  14  ", true, nil, 14},
		{"at max is honoured", "36500", true, nil, 36500},
		{"non-numeric disables", "abc", true, nil, 0},
		{"negative disables", "-1", true, nil, 0},
		{"over max disables", "36501", true, nil, 0},
		// Real db.GetSetting shape on error is ("", false, err): a read failure
		// must disable (return 0), never fall through to the default window.
		{"db read error disables (real GetSetting shape)", "", false, boom, 0},
		// Twin: even if a value were somehow present alongside an error, the
		// error still wins and disables.
		{"db read error disables (value present twin)", "30", true, boom, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseRetentionDays(c.value, c.ok, c.err, def)
			if got != c.want {
				t.Fatalf("parseRetentionDays(%q, ok=%v, err=%v, def=%d) = %d, want %d",
					c.value, c.ok, c.err, def, got, c.want)
			}
		})
	}
}

func TestRetentionCutoff(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		days int
		want time.Time
	}{
		{7, time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)},
		{30, time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)},
		{0, now},
	}
	for _, c := range cases {
		got := retentionCutoff(now, c.days)
		if !got.Equal(c.want) {
			t.Fatalf("retentionCutoff(%v, %d) = %v, want %v", now, c.days, got, c.want)
		}
	}
}

// TestDataRetentionSettingsAndSweep covers the settings surface added for the
// two windows and the end-to-end sweep: GET echoes the effective defaults,
// PUT validates and round-trips, an explicit 0 disables the sweep (row kept),
// and a real window deletes the old row (positive twin). It mirrors the
// traffic-retention server test harness.
func TestDataRetentionSettingsAndSweep(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()

	// A unique far-past row: older than a 30-day cutoff, newer than a
	// 36500-day one, and distinct from any other test's rows.
	oldTS := time.Date(2006, 7, 8, 0, 0, 0, 0, time.UTC)
	if _, err := pg.Exec(`INSERT INTO llm_context(ts) VALUES($1)`, oldTS); err != nil {
		t.Fatalf("seed llm_context: %v", err)
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM llm_context WHERE ts=$1`, oldTS)
		pg.Exec(`DELETE FROM settings WHERE key IN ('side_question_retention_days','telemetry_retention_days')`)
	})
	rowPresent := func() bool {
		t.Helper()
		var n int
		if err := pg.QueryRow(`SELECT count(*) FROM llm_context WHERE ts=$1`, oldTS).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n > 0
	}

	type body struct {
		SideQuestion int `json:"side_question_retention_days"`
		Telemetry    int `json:"telemetry_retention_days"`
	}
	readWindows := func() body {
		t.Helper()
		w := request("GET", "/api/settings", "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/settings: HTTP %d %s", w.Code, w.Body.String())
		}
		var b body
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
			t.Fatal(err)
		}
		return b
	}

	// Effective defaults are echoed even with nothing stored (default-on).
	if b := readWindows(); b.SideQuestion != 7 || b.Telemetry != 30 {
		t.Fatalf("default windows = %+v, want {7, 30}", b)
	}

	// Out-of-range values are rejected for both keys.
	for _, kv := range []string{
		`{"side_question_retention_days":-1}`, `{"side_question_retention_days":36501}`,
		`{"telemetry_retention_days":-1}`, `{"telemetry_retention_days":36501}`,
	} {
		if w := request("PUT", "/api/settings", kv); w.Code != 400 {
			t.Fatalf("PUT %s: HTTP %d %s, want 400", kv, w.Code, w.Body.String())
		}
	}

	// Disable both windows; the sweep must then delete nothing.
	if w := request("PUT", "/api/settings", `{"side_question_retention_days":0,"telemetry_retention_days":0}`); w.Code != 200 {
		t.Fatalf("PUT windows=0: HTTP %d %s", w.Code, w.Body.String())
	}
	if b := readWindows(); b.SideQuestion != 0 || b.Telemetry != 0 {
		t.Fatalf("stored windows = %+v, want {0, 0}", b)
	}
	if w := request("POST", "/api/data/retention/run", ""); w.Code != 200 {
		t.Fatalf("POST retention/run (disabled): HTTP %d %s", w.Code, w.Body.String())
	}
	if !rowPresent() {
		t.Fatalf("old llm_context row was deleted while telemetry retention was disabled (0)")
	}

	// Positive twin: a real telemetry window deletes the old row.
	if w := request("PUT", "/api/settings", fmt.Sprintf(`{"telemetry_retention_days":%d}`, 30)); w.Code != 200 {
		t.Fatalf("PUT telemetry=30: HTTP %d %s", w.Code, w.Body.String())
	}
	if b := readWindows(); b.Telemetry != 30 {
		t.Fatalf("stored telemetry window = %d, want 30", b.Telemetry)
	}
	if w := request("POST", "/api/data/retention/run", ""); w.Code != 200 {
		t.Fatalf("POST retention/run (enabled): HTTP %d %s", w.Code, w.Body.String())
	}
	if rowPresent() {
		t.Fatalf("old llm_context row survived a 30-day telemetry sweep, want it pruned")
	}
}
