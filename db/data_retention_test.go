package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// countSide returns how many side_question_sessions rows carry session_key.
func countSide(t *testing.T, d *DB, key string) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM side_question_sessions WHERE session_key=$1`, key).Scan(&n); err != nil {
		t.Fatalf("count side %s: %v", key, err)
	}
	return n
}

func TestPruneSideQuestionSessionsTerminalAndAge(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	now := time.Now().UTC()
	old := now.Add(-10 * 24 * time.Hour)
	recent := now.Add(-1 * 24 * time.Hour)

	var expIDs []int64
	t.Cleanup(func() {
		for _, e := range expIDs {
			_, _ = d.Exec(`DELETE FROM side_question_sessions WHERE exploration_id=$1`, e)
			_, _ = d.Exec(`DELETE FROM tasks WHERE exploration_id=$1`, e)
			_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, e)
		}
	})

	// mkSession creates its own exploration (tasks.exploration_id is unique),
	// a task in the given state, and one side_question_session on it. It
	// returns the session_key. completedAt nil models an active task that
	// never reached a terminal timestamp.
	mkSession := func(label, status string, completedAt *time.Time, updatedAt time.Time) string {
		t.Helper()
		expID, err := d.CreateExploration("retention-sq-"+label, "groom")
		if err != nil {
			t.Fatal(err)
		}
		expIDs = append(expIDs, expID)
		var taskID int64
		if err := d.QueryRow(
			`INSERT INTO tasks(name,description,goal,exploration_id,status,completed_at,updated_at)
			 VALUES($1,$1,$1,$2,$3,$4,$5) RETURNING id`,
			"retention-sq-"+label, expID, status, completedAt, updatedAt,
		).Scan(&taskID); err != nil {
			t.Fatalf("insert task(%s): %v", status, err)
		}
		key := fmt.Sprintf("sq-%s-%d", label, taskID)
		if _, err := d.Exec(
			`INSERT INTO side_question_sessions(session_key,task_id,exploration_id,run_id,version,snapshot)
			 VALUES($1,$2,$3,1,1,'{}'::jsonb)`, key, taskID, expID); err != nil {
			t.Fatalf("insert session %s: %v", key, err)
		}
		return key
	}

	keyOld := mkSession("old", "done", &old, old)        // terminal + old -> prune
	keyActive := mkSession("active", "running", nil, old) // active + old  -> keep (status)
	keyRecent := mkSession("recent", "done", &recent, now) // terminal + new -> keep (age)

	cutoff := now.Add(-7 * 24 * time.Hour)
	n, err := d.PruneSideQuestionSessions(context.Background(), cutoff, 0)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n < 1 {
		t.Fatalf("prune deleted %d rows, want at least 1 (this test's old terminal session)", n)
	}
	if got := countSide(t, d, keyOld); got != 0 {
		t.Fatalf("old terminal session: count=%d, want 0 (should be pruned)", got)
	}
	if got := countSide(t, d, keyActive); got != 1 {
		t.Fatalf("active task session: count=%d, want 1 (status not terminal -> keep)", got)
	}
	if got := countSide(t, d, keyRecent); got != 1 {
		t.Fatalf("recent terminal session: count=%d, want 1 (newer than cutoff -> keep)", got)
	}
}

func TestPruneActivityByAge(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	expID, err := d.CreateExploration("retention-activity", "groom")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-40 * 24 * time.Hour)
	recent := now.Add(-1 * 24 * time.Hour)

	for _, ts := range []time.Time{old, recent} {
		if _, err := d.Exec(`INSERT INTO activity(exploration_id,created_at) VALUES($1,$2)`, expID, ts); err != nil {
			t.Fatalf("insert activity: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM activity WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})

	countAt := func(ts time.Time) int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND created_at=$2`, expID, ts).Scan(&n); err != nil {
			t.Fatalf("count activity: %v", err)
		}
		return n
	}

	cutoff := now.Add(-30 * 24 * time.Hour)
	n, err := d.PruneActivity(context.Background(), cutoff, 0)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n < 1 {
		t.Fatalf("prune deleted %d rows, want at least 1 (this test's 40-day-old row)", n)
	}
	if got := countAt(old); got != 0 {
		t.Fatalf("40-day-old activity: count=%d, want 0 (should be pruned)", got)
	}
	if got := countAt(recent); got != 1 {
		t.Fatalf("1-day-old activity: count=%d, want 1 (newer than 30-day cutoff -> keep)", got)
	}
}
