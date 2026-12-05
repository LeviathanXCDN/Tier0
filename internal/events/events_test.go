package events

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LeviathanXCDN/tier0-drift/internal/ldif"
)

func TestComputerScopeNeedsRecordInsideWindow(t *testing.T) {
	file := filepath.Join(t.TempDir(), "events.jsonl")
	data := `{"Event":{"System":{"EventID":4624,"EventRecordID":10,"Channel":"Security","Computer":"HOST-A","Provider_attributes":{"Name":"Microsoft-Windows-Security-Auditing"},"TimeCreated_attributes":{"SystemTime":"2026-12-05T08:00:00Z"}}}}` + "\n"
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	since, _ := time.Parse(time.RFC3339, "2026-12-05T09:00:00Z")
	until, _ := time.Parse(time.RFC3339, "2026-12-05T09:14:00Z")
	_, err := ReadGroupAuditEvidence(file, "chainsaw-jsonl", "S-1-5-32-544", "host-a", since, until)
	if err == nil || !strings.Contains(err.Error(), "no Security records") {
		t.Fatalf("expected out-of-window scope rejection, got %v", err)
	}
}

func TestMultiComputerEvidenceDoesNotClaimEndpointOrder(t *testing.T) {
	sid := "S-1-5-21-42-1100"
	e := &GroupAuditEvidence{Events: []MembershipEvent{
		{Reference: Reference{Computer: "host-a", RecordID: 10}, MemberSID: sid, Operation: "remove"},
		{Reference: Reference{Computer: "host-b", RecordID: 20}, MemberSID: sid, Operation: "add"},
	}}
	e.Correlate(nil, nil, map[string]ldif.Principal{}, map[string]ldif.Principal{})
	if !e.MultipleComputers || len(e.EndpointConflicts) != 0 {
		t.Fatalf("cross-host order was treated as certain: %+v", e)
	}
}

func TestConflictingCopiesRejected(t *testing.T) {
	source, err := os.ReadFile("../../testdata/security-events.xml")
	if err != nil {
		t.Fatal(err)
	}
	altered := strings.Replace(string(source), "09:03:00", "09:04:00", 1)
	file := filepath.Join(t.TempDir(), "conflict.xml")
	if err := os.WriteFile(file, []byte(altered), 0600); err != nil {
		t.Fatal(err)
	}
	since, _ := time.Parse(time.RFC3339, "2026-12-05T09:00:00Z")
	until, _ := time.Parse(time.RFC3339, "2026-12-05T09:14:00Z")
	_, err = ReadGroupAuditEvidence(file, "xml", "S-1-5-21-4242-700-1-2200", "", since, until)
	if err == nil || !strings.Contains(err.Error(), "conflicting copies of record 9100") {
		t.Fatalf("expected conflict error, got %v", err)
	}
}
