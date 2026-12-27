package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Fixed, unique far-past anchors so each test's global DELETE (prune is not
// scoped to the test's rows) only ever matches rows this test inserted, which
// lets the deleted count be asserted exactly.
var (
	tsSideOld = time.Date(2001, 2, 3, 0, 0, 0, 0, time.UTC)
	tsActOld  = time.Date(2002, 3, 4, 0, 0, 0, 0, time.UTC)
	tsConvOld = time.Date(2003, 4, 5, 0, 0, 0, 0, time.UTC)
	tsCtxOld  = time.Date(2004, 5, 6, 0, 0, 0, 0, time.UTC)
	tsToolOld = time.Date(2005, 6, 7, 0, 0, 0, 0, time.UTC)
	tsBatch   = time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)
	tsCancel  = time.Date(1991, 1, 1, 0, 0, 0, 0, time.UTC)
)

func cutoffAfter(ts time.Time) time.Time { return ts.Add(24 * time.Hour) }

func countRow(t *testing.T, d *DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

// mkTaskExp creates its own exploration (tasks.exploration_id is UNIQUE) and a
// task on it, returning both ids. completedAt nil models a task that never
// reached a terminal timestamp (e.g. an active task, or a legacy terminal row).
func mkTaskExp(t *testing.T, d *DB, label, status string, completedAt *time.Time, updatedAt time.Time) (taskID, expID int64) {
	t.Helper()
	var err error
	expID, err = d.CreateExploration("ret-"+label, "groom")
	if err != nil {
		t.Fatalf("CreateExploration(%s): %v", label, err)
	}
	if err = d.QueryRow(
		`INSERT INTO tasks(name,description,goal,exploration_id,status,completed_at,updated_at)
		 VALUES($1,$1,$1,$2,$3,$4,$5) RETURNING id`,
		"ret-"+label, expID, status, completedAt, updatedAt,
	).Scan(&taskID); err != nil {
		t.Fatalf("insert task(%s,%s): %v", label, status, err)
	}
	return taskID, expID
}

func TestPruneSideQuestionSessionsTerminalAndAge(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	old := tsSideOld
	now := time.Now().UTC()
	tp := func(x time.Time) *time.Time { return &x }

	var expIDs []int64
	t.Cleanup(func() {
		for _, e := range expIDs {
			_, _ = d.Exec(`DELETE FROM side_question_sessions WHERE exploration_id=$1`, e)
			_, _ = d.Exec(`DELETE FROM tasks WHERE exploration_id=$1`, e)
			_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, e)
		}
	})

	// mkSession makes a task (own exploration), a session on it, returns key.
	mkSession := func(label, status string, completedAt *time.Time, updatedAt time.Time) string {
		t.Helper()
		taskID, expID := mkTaskExp(t, d, label, status, completedAt, updatedAt)
		expIDs = append(expIDs, expID)
		key := "sq-" + label
		if _, err := d.Exec(
			`INSERT INTO side_question_sessions(session_key,task_id,exploration_id,run_id,version,snapshot)
			 VALUES($1,$2,$3,1,1,'{}'::jsonb)`, key, taskID, expID); err != nil {
			t.Fatalf("insert session %s: %v", key, err)
		}
		return key
	}

	// Prunable (terminal + old by the right anchor):
	kDone := mkSession("done", "done", tp(old), old)          // completed_at old
	kFailed := mkSession("failed", "failed", tp(old), old)    // 'failed' literal
	kTimeout := mkSession("timeout", "timeout", tp(old), old) // 'timeout' literal
	kFallback := mkSession("fallback", "done", nil, old)      // completed_at NULL -> COALESCE(updated_at) old
	// Kept:
	kPrecedence := mkSession("precedence", "done", tp(now), old) // completed_at recent beats old updated_at
	kActive := mkSession("active", "running", nil, old)          // non-terminal
	kCreated := mkSession("created", "created", nil, old)        // non-terminal negative
	kRecent := mkSession("recent", "done", tp(now), now)         // terminal but new

	cutoff := cutoffAfter(old)
	n, err := d.PruneSideQuestionSessions(context.Background(), cutoff, 0)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 4 {
		t.Fatalf("deleted %d sessions, want exactly 4 (done/failed/timeout/fallback)", n)
	}
	for _, k := range []string{kDone, kFailed, kTimeout, kFallback} {
		if c := countRow(t, d, `SELECT count(*) FROM side_question_sessions WHERE session_key=$1`, k); c != 0 {
			t.Fatalf("%s: count=%d, want 0 (terminal+old -> pruned)", k, c)
		}
	}
	for _, k := range []string{kPrecedence, kActive, kCreated, kRecent} {
		if c := countRow(t, d, `SELECT count(*) FROM side_question_sessions WHERE session_key=$1`, k); c != 1 {
			t.Fatalf("%s: count=%d, want 1 (should survive)", k, c)
		}
	}
}

func TestPruneActivityTerminalAndMeteringKept(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	old := tsActOld
	now := time.Now().UTC()
	tp := func(x time.Time) *time.Time { return &x }

	termTaskID, expT := mkTaskExp(t, d, "act-term", "done", tp(old), old)
	activeTaskID, expA := mkTaskExp(t, d, "act-active", "running", nil, old)
	_ = termTaskID
	_ = activeTaskID
	t.Cleanup(func() {
		for _, e := range []int64{expT, expA} {
			_, _ = d.Exec(`DELETE FROM activity WHERE exploration_id=$1`, e)
			_, _ = d.Exec(`DELETE FROM tasks WHERE exploration_id=$1`, e)
			_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, e)
		}
	})

	ins := func(expID int64, kind, worker string, created time.Time) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,worker,created_at) VALUES($1,$2,$3,$4)`,
			expID, kind, worker, created); err != nil {
			t.Fatalf("insert activity: %v", err)
		}
	}
	// Terminal task's exploration.
	ins(expT, "tool_result", "worker1", old) // prune (terminal, non-result, old)
	ins(expT, "user", "user", old)           // prune (terminal, non-result, old) — ok, task is done
	ins(expT, "result", "worker1", old)      // KEEP (metering ledger), old though it is
	ins(expT, "tool_result", "worker1", now) // KEEP (newer than cutoff)
	// Active task's exploration — every row must survive (provenance safety).
	ins(expA, "tool_result", "worker1", old) // KEEP (non-terminal task)
	ins(expA, "result", "worker1", old)      // KEEP

	cutoff := cutoffAfter(old)
	n, err := d.PruneActivity(context.Background(), cutoff, 0)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 2 {
		t.Fatalf("deleted %d activity rows, want exactly 2 (terminal non-result old)", n)
	}
	if c := countRow(t, d, `SELECT count(*) FROM activity WHERE exploration_id=$1`, expT); c != 2 {
		t.Fatalf("terminal exploration survivors=%d, want 2 (result + recent)", c)
	}
	if c := countRow(t, d, `SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='result'`, expT); c != 1 {
		t.Fatalf("terminal kind='result' survivors=%d, want 1 (metering must survive)", c)
	}
	if c := countRow(t, d, `SELECT count(*) FROM activity WHERE exploration_id=$1 AND created_at=$2`, expT, now); c != 1 {
		t.Fatalf("terminal recent row survivors=%d, want 1", c)
	}
	if c := countRow(t, d, `SELECT count(*) FROM activity WHERE exploration_id=$1`, expA); c != 2 {
		t.Fatalf("active exploration survivors=%d, want 2 (non-terminal provenance preserved)", c)
	}
}

func TestPruneConversationActivitiesKeepsResult(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	old := tsConvOld
	now := time.Now().UTC()

	var convID int64
	if err := d.QueryRow(`INSERT INTO conversations(agent_key) VALUES('ret-test') RETURNING id`).Scan(&convID); err != nil {
		t.Fatalf("insert conversation: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversation_activities WHERE conversation_id=$1`, convID)
		_, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, convID)
	})
	ins := func(kind string, created time.Time) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO conversation_activities(conversation_id,kind,created_at) VALUES($1,$2,$3)`,
			convID, kind, created); err != nil {
			t.Fatalf("insert conversation_activity: %v", err)
		}
	}
	ins("tool_use", old) // prune (non-result, old)
	ins("result", old)   // KEEP (metering), old though it is
	ins("tool_use", now) // KEEP (newer)

	cutoff := cutoffAfter(old)
	n, err := d.PruneConversationActivities(context.Background(), cutoff, 0)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("deleted %d conversation_activities, want exactly 1", n)
	}
	if c := countRow(t, d, `SELECT count(*) FROM conversation_activities WHERE conversation_id=$1 AND kind='result'`, convID); c != 1 {
		t.Fatalf("kind='result' survivors=%d, want 1 (metering must survive)", c)
	}
	if c := countRow(t, d, `SELECT count(*) FROM conversation_activities WHERE conversation_id=$1 AND created_at=$2`, convID, now); c != 1 {
		t.Fatalf("recent row survivors=%d, want 1", c)
	}
}

func TestPruneLLMContextByAge(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	old := tsCtxOld
	now := time.Now().UTC()
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_context WHERE ts IN ($1,$2)`, old, now)
	})
	for _, ts := range []time.Time{old, now} {
		if _, err := d.Exec(`INSERT INTO llm_context(ts) VALUES($1)`, ts); err != nil {
			t.Fatalf("insert llm_context: %v", err)
		}
	}
	cutoff := cutoffAfter(old)
	n, err := d.PruneLLMContext(context.Background(), cutoff, 0)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("deleted %d llm_context, want exactly 1", n)
	}
	if c := countRow(t, d, `SELECT count(*) FROM llm_context WHERE ts=$1`, old); c != 0 {
		t.Fatalf("old llm_context survivors=%d, want 0", c)
	}
	if c := countRow(t, d, `SELECT count(*) FROM llm_context WHERE ts=$1`, now); c != 1 {
		t.Fatalf("recent llm_context survivors=%d, want 1", c)
	}
}

func TestPruneToolUsageByAge(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	old := tsToolOld
	now := time.Now().UTC()
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE ts IN ($1,$2)`, old, now)
	})
	for _, ts := range []time.Time{old, now} {
		if _, err := d.Exec(`INSERT INTO tool_usage(ts,tool_key) VALUES($1,'ret-test')`, ts); err != nil {
			t.Fatalf("insert tool_usage: %v", err)
		}
	}
	cutoff := cutoffAfter(old)
	n, err := d.PruneToolUsage(context.Background(), cutoff, 0)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("deleted %d tool_usage, want exactly 1", n)
	}
	if c := countRow(t, d, `SELECT count(*) FROM tool_usage WHERE ts=$1`, old); c != 0 {
		t.Fatalf("old tool_usage survivors=%d, want 0", c)
	}
	if c := countRow(t, d, `SELECT count(*) FROM tool_usage WHERE ts=$1`, now); c != 1 {
		t.Fatalf("recent tool_usage survivors=%d, want 1", c)
	}
}

// TestPruneBatchedDrainsInPasses proves pruneBatched loops until drained: with
// batch=1 and 3 eligible rows it must delete all three (3 deleting passes plus
// one short pass) and return an exact total of 3.
func TestPruneBatchedDrainsInPasses(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	old := tsBatch
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_context WHERE ts=$1`, old) })
	for i := 0; i < 3; i++ {
		if _, err := d.Exec(`INSERT INTO llm_context(ts) VALUES($1)`, old); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	cutoff := cutoffAfter(old)
	n, err := d.PruneLLMContext(context.Background(), cutoff, 1) // batch size 1
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 3 {
		t.Fatalf("batched prune returned %d, want exactly 3 (looped over all rows)", n)
	}
	if c := countRow(t, d, `SELECT count(*) FROM llm_context WHERE ts=$1`, old); c != 0 {
		t.Fatalf("survivors=%d, want 0 (all drained)", c)
	}
}

// TestPruneBatchedHonoursCancellation proves a cancelled context stops the loop
// before any delete and surfaces the cancellation. Positive twin:
// TestPruneBatchedDrainsInPasses runs the same path with a live context.
func TestPruneBatchedHonoursCancellation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	old := tsCancel
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_context WHERE ts=$1`, old) })
	if _, err := d.Exec(`INSERT INTO llm_context(ts) VALUES($1)`, old); err != nil {
		t.Fatalf("insert: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled
	cutoff := cutoffAfter(old)
	n, err := d.PruneLLMContext(ctx, cutoff, 1)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want context.Canceled", err)
	}
	if n != 0 {
		t.Fatalf("deleted %d under a cancelled context, want 0", n)
	}
	if c := countRow(t, d, `SELECT count(*) FROM llm_context WHERE ts=$1`, old); c != 1 {
		t.Fatalf("row survivors=%d, want 1 (cancelled before delete)", c)
	}
}
