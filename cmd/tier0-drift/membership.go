package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/LeviathanXCDN/tier0-drift/internal/events"
	"github.com/LeviathanXCDN/tier0-drift/internal/ldif"
)

type membershipReport struct {
	Group    ldif.Principal             `json:"group"`
	Added    []ldif.Principal           `json:"added"`
	Removed  []ldif.Principal           `json:"removed"`
	Evidence *events.GroupAuditEvidence `json:"evidence,omitempty"`
}

func runMembershipAudit(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("audit-membership", flag.ContinueOnError)
	flags.SetOutput(stderr)

	baselinePath := flags.String("baseline", "", "Baseline LDIF file")
	currentPath := flags.String("current", "", "Current LDIF file")
	groupSID := flags.String("group-sid", "", "SID of the group to review")
	source := flags.String("source", "member", "Membership evidence (member or memberof)")
	eventsPath := flags.String("events", "", "Windows Security event export")
	eventFormat := flags.String("events-format", "xml", "Event export format (xml or chainsaw-jsonl)")
	computer := flags.String("computer", "", "Security event computer scope (required for built-in group SIDs)")
	sinceArg := flags.String("since", "", "Baseline time (RFC3339)")
	untilArg := flags.String("until", "", "Current snapshot time (RFC3339)")
	format := flags.String("format", "text", "Output format (text or json)")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	if *baselinePath == "" || *currentPath == "" || *groupSID == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "audit-membership requires --baseline, --current and --group-sid")
		return 3
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(stderr, "unsupported output format %q\n", *format)
		return 3
	}
	if *source != "memberof" && *source != "member" {
		fmt.Fprintf(stderr, "unsupported membership source %q\n", *source)
		return 3
	}

	var since, until time.Time
	if *eventsPath != "" || *sinceArg != "" || *untilArg != "" || *computer != "" || *eventFormat != "xml" {
		var sinceErr, untilErr error
		since, sinceErr = time.Parse(time.RFC3339Nano, *sinceArg)
		until, untilErr = time.Parse(time.RFC3339Nano, *untilArg)
		if *eventsPath == "" || sinceErr != nil || untilErr != nil || !since.Before(until) {
			fmt.Fprintln(stderr, "event evidence requires --events and increasing RFC3339 --since and --until timestamps")
			return 3
		}
		if *eventFormat != "xml" && *eventFormat != "chainsaw-jsonl" {
			fmt.Fprintf(stderr, "unsupported event export format %q\n", *eventFormat)
			return 3
		}
		if strings.HasPrefix(*groupSID, "S-1-5-32-") && strings.TrimSpace(*computer) == "" {
			fmt.Fprintln(stderr, "--computer is required for Security events targeting a built-in group SID")
			return 3
		}
	}

	baseEntries, err := ldif.ReadFile(*baselinePath)
	if err != nil {
		fmt.Fprintf(stderr, "baseline error: %v\n", err)
		return 2
	}
	_, beforeMembers, err := ldif.ResolveGroupMembers(baseEntries, *groupSID, *source)
	if err != nil {
		fmt.Fprintf(stderr, "baseline error: %v\n", err)
		return 2
	}

	currEntries, err := ldif.ReadFile(*currentPath)
	if err != nil {
		fmt.Fprintf(stderr, "current error: %v\n", err)
		return 2
	}
	group, afterMembers, err := ldif.ResolveGroupMembers(currEntries, *groupSID, *source)
	if err != nil {
		fmt.Fprintf(stderr, "current error: %v\n", err)
		return 2
	}

	report := membershipReport{
		Group:   group,
		Added:   membershipDifference(afterMembers, beforeMembers),
		Removed: membershipDifference(beforeMembers, afterMembers),
	}
	if *eventsPath != "" {
		evidence, err := events.ReadGroupAuditEvidence(*eventsPath, *eventFormat, *groupSID, *computer, since.UTC(), until.UTC())
		if err != nil {
			fmt.Fprintf(stderr, "event evidence error: %v\n", err)
			return 2
		}
		evidence.Correlate(report.Added, report.Removed, beforeMembers, afterMembers)
		report.Evidence = evidence
	}

	if err := writeMembershipReport(stdout, *format, report); err != nil {
		fmt.Fprintf(stderr, "report output error: %v\n", err)
		return 2
	}
	if len(report.Added)+len(report.Removed) > 0 ||
		(report.Evidence != nil && len(report.Evidence.Events)+len(report.Evidence.AuditMarkers) > 0) {
		return 1
	}
	return 0
}

func membershipDifference(left, right map[string]ldif.Principal) []ldif.Principal {
	result := make([]ldif.Principal, 0)
	for sid, member := range left {
		if _, present := right[sid]; !present {
			result = append(result, member)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].SID < result[j].SID
	})
	return result
}

func writeMembershipReport(w io.Writer, format string, report membershipReport) error {
	if format == "json" {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	if _, err := fmt.Fprintf(w, "Direct membership audit\nGroup  %q (%q)\n\nAdded    %d\nRemoved  %d\n",
		report.Group.Name, report.Group.SID, len(report.Added), len(report.Removed)); err != nil {
		return err
	}
	for _, member := range report.Added {
		if _, err := fmt.Fprintf(w, "+ %q (%q)\n", member.Name, member.SID); err != nil {
			return err
		}
	}
	for _, member := range report.Removed {
		if _, err := fmt.Fprintf(w, "- %q (%q)\n", member.Name, member.SID); err != nil {
			return err
		}
	}
	if report.Evidence != nil {
		return writeGroupAuditEvidence(w, report.Evidence)
	}
	return nil
}

func writeGroupAuditEvidence(w io.Writer, e *events.GroupAuditEvidence) error {
	var report strings.Builder
	fmt.Fprintf(&report, "\nSecurity events (%s, %s]\n", e.Since.Format(time.RFC3339Nano), e.Until.Format(time.RFC3339Nano))
	if e.Computer != "" {
		fmt.Fprintf(&report, "  Computer scope: %q\n", e.Computer)
	}
	if e.MultipleComputers {
		fmt.Fprintln(&report, "  Multiple computers: endpoint ordering cannot be checked across hosts.")
	}
	for _, event := range e.Events {
		fmt.Fprintf(&report, "  %s %s actor %s at %s (%q record %d / event %d)\n",
			event.Operation, event.MemberSID, event.ActorSID, event.Time.Format(time.RFC3339Nano), event.Computer, event.RecordID, event.EventID)
	}
	for _, reversal := range e.Reversed {
		fmt.Fprintf(&report, "  Addition reversed between snapshots: %s (%q records %d, %d)\n",
			reversal.MemberSID, reversal.Added.Computer, reversal.Added.RecordID, reversal.Removed.RecordID)
	}
	for _, marker := range e.AuditMarkers {
		fmt.Fprintf(&report, "  Audit coverage marker: event %d at %s (%q record %d)\n",
			marker.EventID, marker.Time.Format(time.RFC3339Nano), marker.Computer, marker.RecordID)
	}
	for _, event := range e.EndpointConflicts {
		fmt.Fprintf(&report, "  Latest supplied event disagrees with current snapshot: %s %s (%q record %d)\n",
			event.Operation, event.MemberSID, event.Computer, event.RecordID)
	}
	for _, member := range e.UnmatchedAdded {
		fmt.Fprintf(&report, "  Snapshot addition without a matching supplied event: %q\n", member.SID)
	}
	for _, member := range e.UnmatchedRemoved {
		fmt.Fprintf(&report, "  Snapshot removal without a matching supplied event: %q\n", member.SID)
	}
	fmt.Fprintln(&report, "  Coverage: supplied Windows event records only.")
	_, err := io.WriteString(w, report.String())
	return err
}
