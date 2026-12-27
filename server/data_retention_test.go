package server

import (
	"errors"
	"testing"
	"time"
)

func TestParseRetentionDays(t *testing.T) {
	const def = 7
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
		{"db read error disables", "30", true, errors.New("boom"), 0},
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
