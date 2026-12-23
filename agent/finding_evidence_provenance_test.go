package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A finding's evidence_provenance tier mirrors a fact's tool_output provenance
// check (#124 row 1): oracle_verified only when the evidence verbatim-quotes a
// recorded tool_result of the finding's intent; model_asserted otherwise. This
// is informational and does not change prove_goal's existing finding gate,
// which still relies solely on VerifyFindingProofForNode's bound-traffic check.
func TestReportFindingEvidenceProvenanceOracleVerified(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("finding evidence provenance", "exercise the oracle_verified tier", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	s := d.Exploration(task.ExplorationID)

	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"text": "probe the login endpoint"}, "running")
	const recorded = "curl -si https://target.lab.local/api/login?user=admin'--\nHTTP/1.1 200 OK\nSET-COOKIE: session=admin-bypassed"
	if _, err := s.AppendActivity(db.Activity{NodeID: &intent, Kind: "tool_result", Tool: "Bash", Detail: recorded}); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(s, "worker-9")
	ts.SetTaskID(task.ID)

	body := `{"vulnclass":"SQLi","severity":"high","summary":"boolean SQLi on login bypasses auth","evidence":"SET-COOKIE: session=admin-bypassed","intent_id":` + strconv.FormatInt(intent, 10) + `}`
	res := callGuardTool(t, ts.addFinding(), body)
	if res.IsError {
		t.Fatalf("report_finding: %s", res.Flatten())
	}
	out := res.Flatten()
	var parsed struct {
		EvidenceProvenance string `json:"evidence_provenance"`
	}
	if _, after, ok := strings.Cut(out, "\n"); ok {
		if err := json.Unmarshal([]byte(after), &parsed); err != nil {
			t.Fatalf("decoding report_finding response: %v\n%s", err, out)
		}
	} else {
		t.Fatalf("report_finding response had no JSON line: %q", out)
	}
	if parsed.EvidenceProvenance != findingEvidenceOracleVerified {
		t.Fatalf("evidence_provenance in response = %q, want %q", parsed.EvidenceProvenance, findingEvidenceOracleVerified)
	}

	nodes := findingNodes(t, ts)
	if len(nodes) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(nodes))
	}
	var payload map[string]any
	if err := json.Unmarshal(nodes[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["evidence_provenance"] != findingEvidenceOracleVerified {
		t.Fatalf("stored evidence_provenance = %v, want %q", payload["evidence_provenance"], findingEvidenceOracleVerified)
	}
}

// A finding whose evidence is free-text prose — not a verbatim quote of any
// recorded tool_result of its intent — is tagged model_asserted, not silently
// treated the same as tool-backed evidence.
func TestReportFindingEvidenceProvenanceModelAsserted(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("finding evidence provenance", "exercise the model_asserted tier", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	s := d.Exploration(task.ExplorationID)
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"text": "probe the login endpoint"}, "running")
	// Deliberately no recorded tool_result activity for this intent: the
	// evidence text below is the model's own paraphrase, not a quote of
	// anything the server recorded.
	ts := NewToolSet(s, "worker-9")
	ts.SetTaskID(task.ID)

	body := `{"vulnclass":"SQLi","severity":"high","summary":"the login form looked injectable","evidence":"I tried a quote character and the page behaved oddly","intent_id":` + strconv.FormatInt(intent, 10) + `}`
	res := callGuardTool(t, ts.addFinding(), body)
	if res.IsError {
		t.Fatalf("report_finding: %s", res.Flatten())
	}
	out := res.Flatten()
	var parsed struct {
		EvidenceProvenance string `json:"evidence_provenance"`
	}
	if _, after, ok := strings.Cut(out, "\n"); ok {
		if err := json.Unmarshal([]byte(after), &parsed); err != nil {
			t.Fatalf("decoding report_finding response: %v\n%s", err, out)
		}
	} else {
		t.Fatalf("report_finding response had no JSON line: %q", out)
	}
	if parsed.EvidenceProvenance != findingEvidenceModelAsserted {
		t.Fatalf("evidence_provenance in response = %q, want %q", parsed.EvidenceProvenance, findingEvidenceModelAsserted)
	}

	nodes := findingNodes(t, ts)
	if len(nodes) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(nodes))
	}
	var payload map[string]any
	if err := json.Unmarshal(nodes[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["evidence_provenance"] != findingEvidenceModelAsserted {
		t.Fatalf("stored evidence_provenance = %v, want %q", payload["evidence_provenance"], findingEvidenceModelAsserted)
	}
}

// Without an intent_id at all, the tier must still be model_asserted (no
// crash, no accidental oracle_verified default).
func TestFindingEvidenceProvenanceNoIntentIsModelAsserted(t *testing.T) {
	s := guardTaskStore(t)
	ts := NewToolSet(s, "worker-1")
	if got := ts.findingEvidenceProvenance("anything at all", 0); got != findingEvidenceModelAsserted {
		t.Fatalf("findingEvidenceProvenance with no intent = %q, want %q", got, findingEvidenceModelAsserted)
	}
}
