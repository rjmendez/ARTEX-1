package agent

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// prove_goal's node-kind gate names what the caller actually passed, so a model
// that hands it an intent/goal/digest id (the bad-node-ref refusal bucket, ~15%
// of all prove_goal refusals on the live fleet) can self-correct instead of
// retrying the same wrong id. These assertions pin the exact guidance text.
func TestProveGoalNodeRefErrorsNameTheKind(t *testing.T) {
	s := guardTaskStore(t)
	goal := addGuardNode(t, s, db.KindGoal, map[string]any{"text": "read the admin panel"}, "open")
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "enumerate endpoints"}, "running")
	fact := addGuardNode(t, s, db.KindFact, map[string]any{"text": "decompiled auth check"}, "confirmed")
	tsx := NewToolSet(s, "planner")

	call := func(goalID, evID int64) string {
		res := callGuardTool(t, tsx.proveGoal(),
			`{"goal_id":`+strconv.FormatInt(goalID, 10)+`,"evidence_id":`+strconv.FormatInt(evID, 10)+`,"reason":"x"}`)
		if !res.IsError {
			t.Fatalf("goal=%d ev=%d: want refusal, got success", goalID, evID)
		}
		return res.Flatten()
	}

	// evidence_id is an intent node (the dominant bad-evidence case): message
	// names the kind and points at a fact/finding.
	if msg := call(goal, intent); !strings.Contains(msg,
		`evidence_id `+strconv.FormatInt(intent, 10)+` is a "intent" node, not a fact or finding`) {
		t.Fatalf("wrong-kind evidence_id: want the kind named, got %q", msg)
	}

	// goal_id is an intent node: message names the kind and flags a possible
	// argument swap.
	if msg := call(intent, fact); !strings.Contains(msg,
		`goal_id `+strconv.FormatInt(intent, 10)+` is a "intent" node, not a goal`) {
		t.Fatalf("wrong-kind goal_id: want the kind named, got %q", msg)
	}

	// A nonexistent / cross-task id resolves to no node of this task.
	const absent = int64(999999)
	if msg := call(goal, absent); !strings.Contains(msg,
		`evidence_id 999999 is not a node of this task`) {
		t.Fatalf("absent evidence_id: want not-a-node message, got %q", msg)
	}
	if msg := call(absent, fact); !strings.Contains(msg,
		`goal_id 999999 is not a node of this task`) {
		t.Fatalf("absent goal_id: want not-a-node message, got %q", msg)
	}

	// Positive twin: a real goal + a real fact are the right kinds, so the
	// node-kind gate passes them through. The call is still refused — but for a
	// downstream provenance reason, NOT a node-ref message. This proves the gate
	// does not reject kind-valid nodes.
	passed := call(goal, fact)
	if strings.Contains(passed, "is not a node of this task") ||
		strings.Contains(passed, "not a fact or finding") ||
		strings.Contains(passed, "not a goal") {
		t.Fatalf("kind-valid goal+fact hit a node-ref message instead of provenance validation: %q", passed)
	}
}
