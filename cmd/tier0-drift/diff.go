package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/LeviathanXCDN/tier0-drift/internal/acl"
	"github.com/LeviathanXCDN/tier0-drift/internal/events"
	"github.com/LeviathanXCDN/tier0-drift/internal/graph"
	"github.com/LeviathanXCDN/tier0-drift/internal/ldif"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	trimmed := strings.TrimSpace(v)
	if !acl.ValidSID(trimmed) {
		return fmt.Errorf("invalid SID %q", v)
	}
	*m = append(*m, trimmed)
	return nil
}

type diffReport struct {
	SchemaVersion    string                        `json:"schema_version"`
	Tool             string                        `json:"tool"`
	ToolVersion      string                        `json:"tool_version"`
	MaxDepth         int                           `json:"max_depth"`
	BaselineCoverage graph.CoverageStats           `json:"baseline_coverage"`
	CurrentCoverage  graph.CoverageStats           `json:"current_coverage"`
	IntroducedPaths  []graph.PrivilegePath         `json:"introduced_paths"`
	RemediatedPaths  []graph.PrivilegePath         `json:"remediated_paths"`
	UnchangedPaths   int                           `json:"unchanged_path_count"`
	EventEvidence    *events.DirectoryDiffEvidence `json:"event_evidence,omitempty"`
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	baselinePath := fs.String("baseline", "", "Baseline LDIF snapshot")
	currentPath := fs.String("current", "", "Current LDIF snapshot")
	maxDepth := fs.Int("max-depth", 5, "Maximum BFS hop depth (1..12)")
	format := fs.String("format", "text", "Output format (text or json)")
	eventsPath := fs.String("events", "", "Optional Windows Security event export")
	eventsFormat := fs.String("events-format", "xml", "Event export format (xml or chainsaw-jsonl)")
	computer := fs.String("computer", "", "Optional Security event computer scope")
	sinceArg := fs.String("since", "", "Baseline capture timestamp (RFC3339)")
	untilArg := fs.String("until", "", "Current capture timestamp (RFC3339)")
	var customTier0 multiStringFlag
	fs.Var(&customTier0, "tier0-sid", "Additional SID to classify as Tier-0 (repeatable)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	if *baselinePath == "" || *currentPath == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "diff requires --baseline and --current")
		return 3
	}
	if *maxDepth < 1 || *maxDepth > 12 {
		fmt.Fprintln(stderr, "--max-depth must be between 1 and 12")
		return 3
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(stderr, "unsupported output format %q\n", *format)
		return 3
	}

	var since, until time.Time
	if *eventsPath != "" || *sinceArg != "" || *untilArg != "" || *computer != "" || *eventsFormat != "xml" {
		var sErr, uErr error
		since, sErr = time.Parse(time.RFC3339Nano, *sinceArg)
		until, uErr = time.Parse(time.RFC3339Nano, *untilArg)
		if *eventsPath == "" || sErr != nil || uErr != nil || !since.Before(until) {
			fmt.Fprintln(stderr, "event evidence requires --events and increasing RFC3339 --since and --until timestamps")
			return 3
		}
		if *eventsFormat != "xml" && *eventsFormat != "chainsaw-jsonl" {
			fmt.Fprintf(stderr, "unsupported event export format %q\n", *eventsFormat)
			return 3
		}
	}

	baseEntries, err := ldif.ReadFile(*baselinePath)
	if err != nil {
		fmt.Fprintf(stderr, "baseline error: %v\n", err)
		return 2
	}
	currEntries, err := ldif.ReadFile(*currentPath)
	if err != nil {
		fmt.Fprintf(stderr, "current error: %v\n", err)
		return 2
	}

	baseEnv, err := graph.BuildFromEntries(baseEntries, customTier0...)
	if err != nil {
		fmt.Fprintf(stderr, "baseline graph error: %v\n", err)
		return 2
	}
	currEnv, err := graph.BuildFromEntries(currEntries, customTier0...)
	if err != nil {
		fmt.Fprintf(stderr, "current graph error: %v\n", err)
		return 2
	}

	diff := graph.DiffEnvironments(baseEnv, currEnv, *maxDepth)
	report := diffReport{
		SchemaVersion:    "1.0",
		Tool:             "tier0-drift",
		ToolVersion:      Version,
		MaxDepth:         diff.MaxDepth,
		BaselineCoverage: diff.BaselineCoverage,
		CurrentCoverage:  diff.CurrentCoverage,
		IntroducedPaths:  diff.Introduced,
		RemediatedPaths:  diff.Remediated,
		UnchangedPaths:   diff.UnchangedCount,
	}

	if *eventsPath != "" {
		watchedSIDs, watchedDNs := collectWatchedObjects(baseEnv, currEnv)
		evEvidence, err := events.ReadDirectoryDiffEvidence(
			*eventsPath, *eventsFormat, *computer, since.UTC(), until.UTC(), watchedSIDs, watchedDNs,
		)
		if err != nil {
			fmt.Fprintf(stderr, "event evidence error: %v\n", err)
			return 2
		}
		report.EventEvidence = evEvidence
	}

	if err := writeDiffReport(stdout, *format, report, baseEnv, currEnv); err != nil {
		fmt.Fprintf(stderr, "report output error: %v\n", err)
		return 2
	}

	if len(report.IntroducedPaths) > 0 || report.EventEvidence.HasFindings() {
		return 1
	}
	return 0
}

func collectWatchedObjects(baseEnv, currEnv *graph.Environment) (map[string]bool, map[string]bool) {
	sids := make(map[string]bool)
	dns := make(map[string]bool)
	for _, env := range []*graph.Environment{baseEnv, currEnv} {
		for sid, node := range env.Nodes {
			sids[sid] = true
			if node.DN != "" {
				dns[strings.ToLower(node.DN)] = true
			}
		}
	}
	return sids, dns
}

func writeDiffReport(w io.Writer, format string, report diffReport, baseEnv, currEnv *graph.Environment) error {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Tier-0 privilege-path drift audit (max depth %d)\n", report.MaxDepth)
	fmt.Fprintf(&b, "Baseline coverage: %d objects, %d Tier-0 targets, %d DACLs (%d skipped ACEs)\n",
		report.BaselineCoverage.ObjectsLoaded, report.BaselineCoverage.TierZeroObjects,
		report.BaselineCoverage.DescriptorsParsed, report.BaselineCoverage.SkippedACEs)
	fmt.Fprintf(&b, "Current coverage:  %d objects, %d Tier-0 targets, %d DACLs (%d skipped ACEs)\n\n",
		report.CurrentCoverage.ObjectsLoaded, report.CurrentCoverage.TierZeroObjects,
		report.CurrentCoverage.DescriptorsParsed, report.CurrentCoverage.SkippedACEs)
	fmt.Fprintf(&b, "Introduced paths   %d\nRemediated paths   %d\nUnchanged paths    %d\n",
		len(report.IntroducedPaths), len(report.RemediatedPaths), report.UnchangedPaths)

	for _, p := range report.IntroducedPaths {
		fmt.Fprintf(&b, "\n+ INTRODUCED: %q (%s) -> %q (%s) [%d hop(s), target: %s]\n",
			p.Source.Name, p.Source.SID, p.Target.Name, p.Target.SID, len(p.Hops), p.Target.TierReason)
		if p.HasCaveats {
			fmt.Fprintln(&b, "  Note: at least one hop principal also appears in an explicit ACCESS_DENIED ACE on the target DACL; verify ACE ordering in source LDIF.")
		}
		for idx, hop := range p.Hops {
			fromName := currEnv.DisplayName(hop.FromSID)
			toName := currEnv.DisplayName(hop.ToSID)
			meta := hop.ACEType
			if hop.ObjectGUID != "" {
				meta += " guid=" + hop.ObjectGUID
			}
			if hop.Inherited {
				meta += " inherited"
			}
			if meta != "" {
				meta = " [" + meta + "]"
			}
			fmt.Fprintf(&b, "  %d. %q (%s) --[%s]--> %q (%s)%s\n",
				idx+1, fromName, hop.FromSID, hop.Right, toName, hop.ToSID, meta)
		}
	}

	for _, p := range report.RemediatedPaths {
		fmt.Fprintf(&b, "\n- REMEDIATED: %q (%s) -> %q (%s) [%d hop(s)]\n",
			p.Source.Name, p.Source.SID, p.Target.Name, p.Target.SID, len(p.Hops))
		for idx, hop := range p.Hops {
			fromName := baseEnv.DisplayName(hop.FromSID)
			toName := baseEnv.DisplayName(hop.ToSID)
			fmt.Fprintf(&b, "  %d. %q (%s) --[%s]--> %q (%s)\n",
				idx+1, fromName, hop.FromSID, hop.Right, toName, hop.ToSID)
		}
	}

	if ev := report.EventEvidence; ev != nil {
		fmt.Fprintf(&b, "\nSecurity events (%s, %s]\n",
			ev.Since.Format(time.RFC3339Nano), ev.Until.Format(time.RFC3339Nano))
		if ev.Computer != "" {
			fmt.Fprintf(&b, "  Computer scope: %q\n", ev.Computer)
		}
		for _, m := range ev.MembershipEvents {
			fmt.Fprintf(&b, "  group-%s group %s member %s actor %s at %s (%q record %d / event %d)\n",
				m.Operation, m.GroupSID, m.MemberSID, m.ActorSID,
				m.Time.Format(time.RFC3339Nano), m.Computer, m.RecordID, m.EventID)
		}
		for _, d := range ev.DirectoryChanges {
			fmt.Fprintf(&b, "  ds-%s %q attr %s actor %s at %s (%q record %d / event %d)\n",
				d.Operation, d.ObjectDN, d.Attribute, d.ActorSID,
				d.Time.Format(time.RFC3339Nano), d.Computer, d.RecordID, d.EventID)
		}
		for _, rev := range ev.ReversedMemberships {
			fmt.Fprintf(&b, "  Transient membership grant reversed between snapshots: group %s member %s (%q records %d, %d)\n",
				rev.GroupSID, rev.MemberSID, rev.Added.Computer, rev.Added.RecordID, rev.Removed.RecordID)
		}
		for _, rev := range ev.ReversedDACLChanges {
			fmt.Fprintf(&b, "  Transient directory change reversed between snapshots: %q attr %s (%q records %d, %d)\n",
				rev.ObjectDN, rev.Attribute, rev.Added.Computer, rev.Added.RecordID, rev.Removed.RecordID)
		}
		for _, marker := range ev.AuditMarkers {
			fmt.Fprintf(&b, "  Audit coverage marker: event %d at %s (%q record %d)\n",
				marker.EventID, marker.Time.Format(time.RFC3339Nano), marker.Computer, marker.RecordID)
		}
		fmt.Fprintln(&b, "  Coverage: supplied local LDIF snapshots and Windows event records only.")
	}

	_, err := io.WriteString(w, b.String())
	return err
}
