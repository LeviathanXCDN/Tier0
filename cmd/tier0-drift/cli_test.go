package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/LeviathanXCDN/tier0-drift/internal/ldif"
)

func TestMembershipAuditCLI(t *testing.T) {
	const baseline = "../../testdata/baseline.ldif"
	const drifted = "../../testdata/drifted.ldif"
	const group = "S-1-5-21-4242-700-1-2200"
	for _, tc := range []struct {
		name, current, sid, format string
		status                     int
		added, removed             []ldif.Principal
		err                        string
	}{
		{
			name: "drift", current: drifted, sid: group, format: "json", status: 1,
			added:   []ldif.Principal{{SID: "S-1-5-21-4242-700-1-1102", Name: "incoming-reviewer"}},
			removed: []ldif.Principal{{SID: "S-1-5-21-4242-700-1-1101", Name: "departing-reviewer"}},
		},
		{
			name: "clean", current: baseline, sid: group, format: "json", status: 0,
			added: []ldif.Principal{}, removed: []ldif.Principal{},
		},
		{
			name: "missing current", current: "missing.ldif", sid: group,
			format: "json", status: 2, err: "current error",
		},
		{
			name: "unknown group", current: drifted, sid: "S-1-5-21-4242-700-1-9999",
			format: "json", status: 2, err: "baseline error: missing group SID",
		},
		{
			name: "invalid format", current: drifted, sid: group,
			format: "xml", status: 3, err: "unsupported output format",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run([]string{
				"audit-membership",
				"--baseline", baseline, "--current", tc.current,
				"--group-sid", tc.sid, "--format", tc.format,
			}, &stdout, &stderr)
			if got != tc.status {
				t.Fatalf("status = %d, want %d, stderr = %q", got, tc.status, &stderr)
			}
			if tc.err != "" {
				if stdout.Len() > 0 || !strings.Contains(stderr.String(), tc.err) {
					t.Fatalf("unexpected output: stdout = %q, stderr = %q", &stdout, &stderr)
				}
				return
			}
			var report membershipReport
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("decode JSON report: %v", err)
			}
			expectedGroup := ldif.Principal{SID: group, Name: "Directory Review"}
			if report.Group != expectedGroup || !reflect.DeepEqual(report.Added, tc.added) ||
				!reflect.DeepEqual(report.Removed, tc.removed) {
				t.Fatalf("unexpected report: %+v", report)
			}
		})
	}
}

func TestMembershipAuditWithSecurityEvents(t *testing.T) {
	for _, current := range []string{"baseline", "drifted"} {
		t.Run(current, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			status := run([]string{
				"audit-membership",
				"--baseline", "../../testdata/baseline.ldif", "--current", "../../testdata/" + current + ".ldif",
				"--group-sid", "S-1-5-21-4242-700-1-2200", "--format", "json",
				"--events", "../../testdata/security-events.xml",
				"--since", "2026-12-05T09:00:00Z", "--until", "2026-12-05T09:14:00Z",
			}, &stdout, &stderr)
			if status != 1 {
				t.Fatalf("status = %d, stderr = %q", status, stderr.String())
			}
			var report membershipReport
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			e := report.Evidence
			if e == nil || len(e.Events) != 3 || len(e.Reversed) != 1 || len(e.AuditMarkers) != 1 {
				t.Fatalf("unexpected evidence: %+v", e)
			}
			if e.Reversed[0].Added.RecordID != 9100 || e.Reversed[0].Removed.RecordID != 9101 ||
				e.Events[0].ActorSID != "S-1-5-21-4242-700-1-1100" || e.AuditMarkers[0].EventID != 1102 {
				t.Fatalf("unexpected evidence records: %+v", e)
			}
		})
	}
}

func TestBuiltInGroupEvidenceRequiresComputer(t *testing.T) {
	group := "S-1-5-32-544"
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "snapshot.ldif")
	export := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(snapshot, []byte("dn: CN=Administrators,DC=demo,DC=example\nobjectClass: group\nobjectSid: "+group+"\nmember:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var records bytes.Buffer
	for i, host := range []string{"HOST-A", "HOST-B"} {
		fmt.Fprintf(&records, `{"Event":{"System":{"EventID":4732,"EventRecordID":%d,"Channel":"Security","Computer":%q,"Provider_attributes":{"Name":"Microsoft-Windows-Security-Auditing"},"TimeCreated_attributes":{"SystemTime":"2026-12-05T09:03:00Z"}},"EventData":{"TargetSid":%q,"MemberSid":"S-1-5-21-4242-700-1-1101","SubjectUserSid":"S-1-5-21-4242-700-1-1100"}}}
`, i+10, host, group)
	}
	if err := os.WriteFile(export, records.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if st := run([]string{"audit-membership", "--baseline", snapshot, "--current", snapshot, "--group-sid", group, "--events", export, "--events-format", "chainsaw-jsonl", "--since", "2026-12-05T09:00:00Z", "--until", "2026-12-05T09:14:00Z"}, &out, &errBuf); st != 3 {
		t.Fatalf("expected status 3 without --computer, got %d", st)
	}
	out.Reset()
	errBuf.Reset()
	if st := run([]string{"audit-membership", "--baseline", snapshot, "--current", snapshot, "--group-sid", group, "--computer", "host-a", "--events", export, "--events-format", "chainsaw-jsonl", "--since", "2026-12-05T09:00:00Z", "--until", "2026-12-05T09:14:00Z"}, &out, &errBuf); st != 1 {
		t.Fatalf("expected status 1 with --computer host-a, got %d: %s", st, errBuf.String())
	}
}

func TestTier0DiffRetestAndTransientDACLEvents(t *testing.T) {
	var stdout, stderr bytes.Buffer
	status := run([]string{
		"diff",
		"--baseline", "../../testdata/tier0-baseline.ldif",
		"--current", "../../testdata/tier0-retest.ldif",
		"--events", "../../testdata/tier0-events.xml",
		"--since", "2026-12-05T10:00:00Z",
		"--until", "2026-12-05T10:30:00Z",
		"--format", "json",
	}, &stdout, &stderr)
	if status != 1 {
		t.Fatalf("expected status 1, got %d, stderr=%q", status, stderr.String())
	}
	var rep diffReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal diffReport: %v", err)
	}
	// Expect:
	// - Remediated: legacy-backup-op -> Domain Admins (WriteDacl)
	// - Introduced:
	//   1) IAM-Operators -> AdminSDHolder (WriteKeyCredentialLink) [1 hop]
	//   2) svc-provisioning -> IAM-Operators -> AdminSDHolder [2 hops]
	//   3) svc-sync -> DC=drift-demo,DC=example (DCSync) [1 hop]
	// - NOT introduced: svc-readonly-monitor (only DS-Replication-Get-Changes without Get-Changes-All)
	if len(rep.RemediatedPaths) != 1 || rep.RemediatedPaths[0].Source.Name != "legacy-backup-op" {
		t.Fatalf("unexpected remediated paths: %+v", rep.RemediatedPaths)
	}
	if len(rep.IntroducedPaths) != 3 {
		t.Fatalf("expected 3 introduced paths, got %d: %+v", len(rep.IntroducedPaths), rep.IntroducedPaths)
	}
	if rep.EventEvidence == nil || len(rep.EventEvidence.ReversedDACLChanges) != 1 || len(rep.EventEvidence.AuditMarkers) != 1 {
		t.Fatalf("expected transient 5136 DACL reversal and 1102 audit marker, got %+v", rep.EventEvidence)
	}

	// Deterministic check: running a second time produces identical byte-for-byte JSON.
	var stdout2 bytes.Buffer
	_ = run([]string{
		"diff",
		"--baseline", "../../testdata/tier0-baseline.ldif",
		"--current", "../../testdata/tier0-retest.ldif",
		"--events", "../../testdata/tier0-events.xml",
		"--since", "2026-12-05T10:00:00Z",
		"--until", "2026-12-05T10:30:00Z",
		"--format", "json",
	}, &stdout2, &stderr)
	if !bytes.Equal(stdout.Bytes(), stdout2.Bytes()) {
		t.Fatal("diff JSON output was not deterministic across runs")
	}
}
