package db

import (
	"context"
	"time"
)

// Data-retention prunes. Each deletes rows older than cutoff in bounded
// batches so a large backlog never holds a long lock on a live table.
//
// Deliberately NEVER pruned by anything here:
//   - the cost/accounting ledger (llm_usage);
//   - kind='result' rows in activity and conversation_activities — these carry
//     the per-task / per-conversation token totals (including the back-dated
//     worker='token-ledger' rollups) that TaskOutcome and the token views read,
//     and are treated as an irreversible metering ledger;
//   - every row of a non-terminal (active/paused) task's exploration — so
//     prove_goal's provenance anchors (tool_result rows and worker='user'
//     operator turns) survive while the task may still run;
//   - bound finding evidence (it lives in the evidence store, not these tables).

// defaultRetentionBatch bounds how many rows a single DELETE removes, so each
// statement takes only a brief lock even when millions of rows are eligible.
const defaultRetentionBatch = 5000

// pruneBatched runs query repeatedly until a pass deletes fewer than batch
// rows, returning the running total. query must take $1=cutoff (timestamptz)
// and $2=batch and delete at most $2 rows per call. Context cancellation (for
// example the per-sweep timeout) stops the loop and returns what was deleted
// so far with the context error.
func (d *DB) pruneBatched(ctx context.Context, query string, cutoff time.Time, batch int) (int64, error) {
	if batch <= 0 {
		batch = defaultRetentionBatch
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := d.ExecContext(ctx, query, cutoff, batch)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < int64(batch) {
			return total, nil
		}
	}
}

// PruneSideQuestionSessions deletes side_question_sessions whose parent task
// is in a terminal state (done/timeout/failed) and reached it before cutoff.
// Sessions of still-active tasks, and conversation-scoped sessions (task_id
// NULL), are never touched.
func (d *DB) PruneSideQuestionSessions(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	const q = `DELETE FROM side_question_sessions
WHERE ctid IN (
	SELECT s.ctid FROM side_question_sessions s
	JOIN tasks t ON t.id = s.task_id
	WHERE t.status IN ('done','timeout','failed')
	  AND COALESCE(t.completed_at, t.updated_at) < $1
	LIMIT $2)`
	return d.pruneBatched(ctx, q, cutoff, batch)
}

// PruneLLMContext deletes diagnostic per-call context-size telemetry older
// than cutoff. This is the prunable twin of llm_usage; llm_usage (the cost
// ledger) is deliberately NOT pruned here.
func (d *DB) PruneLLMContext(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	const q = `DELETE FROM llm_context WHERE ctid IN (SELECT ctid FROM llm_context WHERE ts < $1 LIMIT $2)`
	return d.pruneBatched(ctx, q, cutoff, batch)
}

// PruneToolUsage deletes tool-call observability rows older than cutoff. These
// carry no message content (tool key, agent key, task/exploration ids, ts).
func (d *DB) PruneToolUsage(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	const q = `DELETE FROM tool_usage WHERE ctid IN (SELECT ctid FROM tool_usage WHERE ts < $1 LIMIT $2)`
	return d.pruneBatched(ctx, q, cutoff, batch)
}

// PruneConversationActivities deletes agent conversation activity-log rows
// older than cutoff, EXCEPT kind='result' rows. The result rows carry the
// per-conversation token totals that ConversationTokenSummaries reads, so they
// are kept as metering state.
func (d *DB) PruneConversationActivities(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	const q = `DELETE FROM conversation_activities WHERE ctid IN (SELECT ctid FROM conversation_activities WHERE created_at < $1 AND kind IS DISTINCT FROM 'result' LIMIT $2)`
	return d.pruneBatched(ctx, q, cutoff, batch)
}

// PruneActivity deletes exploration activity-log rows of tasks in a terminal
// state (done/timeout/failed) older than cutoff, EXCEPT kind='result' rows.
// Two classes of rows are deliberately preserved:
//   - kind='result' rows (for any task) carry the per-task token totals and the
//     back-dated token-ledger rollups — an irreversible metering ledger;
//   - every row of a non-terminal task's exploration, so prove_goal provenance
//     anchors (tool_result rows and worker='user' operator turns) survive while
//     the task may still run.
//
// An activity row whose exploration has no task (e.g. a chat exploration) does
// not match the JOIN and is left in place.
func (d *DB) PruneActivity(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	const q = `DELETE FROM activity
WHERE ctid IN (
	SELECT a.ctid FROM activity a
	JOIN tasks t ON t.exploration_id = a.exploration_id
	WHERE t.status IN ('done','timeout','failed')
	  AND a.kind IS DISTINCT FROM 'result'
	  AND a.created_at < $1
	LIMIT $2)`
	return d.pruneBatched(ctx, q, cutoff, batch)
}
