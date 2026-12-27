package server

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Data retention prunes high-volume working-state and telemetry tables on a
// rolling window so the database does not grow without bound. It never touches
// the cost/accounting ledger (llm_usage), the kind='result' token-metering
// rows inside activity/conversation_activities, the activity of a non-terminal
// task, or bound finding evidence (see db/data_retention.go for the guarantees).
//
// Windows are stored settings, adjustable at runtime through /api/settings like
// traffic retention. An unset setting uses the built-in default (retention is
// on by default); an explicit 0 disables that sweep; a present-but-invalid or
// out-of-range value disables it — the safe failure mode for a destructive job,
// so a typo never deletes at a rate the operator did not choose.
const (
	settingSideQuestionRetentionDays = "side_question_retention_days"
	settingTelemetryRetentionDays    = "telemetry_retention_days"

	defaultSideQuestionRetentionDays = 7  // working state of finished tasks
	defaultTelemetryRetentionDays    = 30 // diagnostic logs / telemetry

	maxRetentionDays      = 36500 // 100 years; keeps day arithmetic sane
	dataRetentionInterval = time.Hour
	// dataRetentionSweepLimit bounds one sweep so a huge backlog cannot run
	// the batched deletes unbounded; the next tick resumes where it left off.
	dataRetentionSweepLimit = 10 * time.Minute
)

// retentionDays resolves a stored window to a day count.
func retentionDays(pg *db.DB, key string, def int) int {
	v, ok, err := pg.GetSetting(key)
	return parseRetentionDays(v, ok, err, def)
}

// parseRetentionDays is the pure window-resolution rule, split out so it is
// testable without a database. getErr (DB unreadable) -> 0 (skip this cycle);
// !ok (unset) -> def (default-on); a present value is honoured including 0
// (disabled); a present but unparseable/out-of-range value -> 0 (disabled).
func parseRetentionDays(value string, ok bool, getErr error, def int) int {
	if getErr != nil {
		return 0
	}
	if !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < 0 || n > maxRetentionDays {
		return 0
	}
	return n
}

// retentionCutoff is the newest timestamp a row may carry and still be pruned:
// rows strictly older than now-days are eligible.
func retentionCutoff(now time.Time, days int) time.Time {
	return now.Add(-time.Duration(days) * 24 * time.Hour)
}

// sweepDataRetention applies the configured windows once, returning rows
// deleted per table. Each table is skipped when its window is 0. A table whose
// prune fails (or is cut short by the per-sweep deadline) still records the
// rows it did delete and logs the error; the other tables still run.
func (s *Server) sweepDataRetention(ctx context.Context, now time.Time) map[string]int64 {
	out := map[string]int64{}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	pg := s.m.pg

	if days := retentionDays(pg, settingSideQuestionRetentionDays, defaultSideQuestionRetentionDays); days > 0 {
		cutoff := retentionCutoff(now, days)
		n, err := pg.PruneSideQuestionSessions(ctx, cutoff, 0)
		out["side_question_sessions"] = n
		if err != nil {
			slog.Error("[retention] sweep partial/failed", "table", "side_question_sessions", "days", days, "deleted", n, "err", err)
		}
	}

	if days := retentionDays(pg, settingTelemetryRetentionDays, defaultTelemetryRetentionDays); days > 0 {
		cutoff := retentionCutoff(now, days)
		type pruneFn func(context.Context, time.Time, int) (int64, error)
		for _, t := range []struct {
			name string
			fn   pruneFn
		}{
			{"llm_context", pg.PruneLLMContext},
			{"tool_usage", pg.PruneToolUsage},
			{"conversation_activities", pg.PruneConversationActivities},
			{"activity", pg.PruneActivity},
		} {
			n, err := t.fn(ctx, cutoff, 0)
			out[t.name] = n
			if err != nil {
				slog.Error("[retention] sweep partial/failed", "table", t.name, "days", days, "deleted", n, "err", err)
			}
		}
	}

	var total int64
	for _, n := range out {
		total += n
	}
	if total > 0 {
		slog.Info("[retention] sweep deleted rows", "total", total, "detail", out)
	}
	return out
}

// sweepDataRetentionBounded applies one sweep under the per-sweep time limit.
func (s *Server) sweepDataRetentionBounded(ctx context.Context, now time.Time) map[string]int64 {
	sweepCtx, cancel := context.WithTimeout(ctx, dataRetentionSweepLimit)
	defer cancel()
	return s.sweepDataRetention(sweepCtx, now)
}

// runDataRetention applies retention at startup and then hourly, so a restart
// enforces a newly shortened window without waiting for the ticker.
func (s *Server) runDataRetention(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if s.m != nil && s.m.pg != nil {
		// Surface the effective windows once, before the first sweep deletes
		// anything, so default-on behaviour is visible in the log.
		slog.Info("[retention] data retention active",
			"side_question_days", retentionDays(s.m.pg, settingSideQuestionRetentionDays, defaultSideQuestionRetentionDays),
			"telemetry_days", retentionDays(s.m.pg, settingTelemetryRetentionDays, defaultTelemetryRetentionDays))
	}
	s.sweepDataRetentionBounded(ctx, time.Now())
	ticker := time.NewTicker(dataRetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.sweepDataRetentionBounded(ctx, now)
		}
	}
}

// pruneDataRetention runs the configured sweep now (the manual-run endpoint
// POST /api/data/retention/run) and reports rows removed per table.
func (s *Server) pruneDataRetention(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 404, "database unavailable")
		return
	}
	out := s.sweepDataRetentionBounded(r.Context(), time.Now())
	writeJSON(w, 200, map[string]any{"deleted": out})
}
