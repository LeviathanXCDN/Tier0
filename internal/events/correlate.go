package events

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/LeviathanXCDN/tier0-drift/internal/ldif"
)

// Reference identifies a specific Windows Event record on a source host.
type Reference struct {
	Computer string    `json:"computer"`
	RecordID uint64    `json:"record_id"`
	EventID  int       `json:"event_id"`
	Time     time.Time `json:"time"`
}

// MembershipEvent represents a group membership add/remove event (4728/4729/4732/4733/4756/4757).
type MembershipEvent struct {
	Reference
	GroupSID  string `json:"group_sid,omitempty"`
	MemberSID string `json:"member_sid"`
	ActorSID  string `json:"actor_sid"`
	Operation string `json:"operation"`
}

// DirectoryChangeEvent represents an Event 5136 directory attribute modification on a security-sensitive attribute.
type DirectoryChangeEvent struct {
	Reference
	ActorSID  string `json:"actor_sid"`
	ObjectDN  string `json:"object_dn"`
	Attribute string `json:"attribute"`
	Operation string `json:"operation"`
}

// ReversedAddition records an intra-window group grant followed by removal on the same host with zero net snapshot delta.
type ReversedAddition struct {
	GroupSID  string    `json:"group_sid,omitempty"`
	MemberSID string    `json:"member_sid"`
	Added     Reference `json:"added"`
	Removed   Reference `json:"removed"`
}

// ReversedDirectoryChange records an intra-window Event 5136 value-add followed by value-delete on the same object/attribute.
type ReversedDirectoryChange struct {
	ObjectDN  string    `json:"object_dn"`
	Attribute string    `json:"attribute"`
	Added     Reference `json:"added"`
	Removed   Reference `json:"removed"`
}

// GroupAuditEvidence holds single-group event correlation output for audit-membership.
type GroupAuditEvidence struct {
	Since             time.Time          `json:"since"`
	Computer          string             `json:"computer_scope,omitempty"`
	Until             time.Time          `json:"until"`
	MultipleComputers bool               `json:"multiple_computers"`
	Events            []MembershipEvent  `json:"events"`
	AuditMarkers      []Reference        `json:"audit_markers"`
	Reversed          []ReversedAddition `json:"reversed_additions"`
	EndpointConflicts []MembershipEvent  `json:"endpoint_conflicts"`
	UnmatchedAdded    []ldif.Principal   `json:"unmatched_added"`
	UnmatchedRemoved  []ldif.Principal   `json:"unmatched_removed"`
}

// DirectoryDiffEvidence holds multi-object event correlation output for tier0-drift diff.
type DirectoryDiffEvidence struct {
	Since               time.Time                 `json:"since"`
	Until               time.Time                 `json:"until"`
	Computer            string                    `json:"computer_scope,omitempty"`
	MembershipEvents    []MembershipEvent         `json:"membership_events"`
	DirectoryChanges    []DirectoryChangeEvent    `json:"directory_changes"`
	ReversedMemberships []ReversedAddition        `json:"reversed_memberships"`
	ReversedDACLChanges []ReversedDirectoryChange `json:"reversed_directory_changes"`
	AuditMarkers        []Reference               `json:"audit_markers"`
}

// HasFindings reports whether any security-relevant event or audit marker was recorded in the diff window.
func (d *DirectoryDiffEvidence) HasFindings() bool {
	if d == nil {
		return false
	}
	return len(d.MembershipEvents)+len(d.DirectoryChanges)+len(d.AuditMarkers) > 0
}

// ReadGroupAuditEvidence loads and filters Windows Security events for a specific target group SID.
func ReadGroupAuditEvidence(path, format, groupSID, computer string, since, until time.Time) (*GroupAuditEvidence, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	evidence := &GroupAuditEvidence{
		Since:             since,
		Until:             until,
		Computer:          computer,
		Events:            []MembershipEvent{},
		AuditMarkers:      []Reference{},
		Reversed:          []ReversedAddition{},
		EndpointConflicts: []MembershipEvent{},
		UnmatchedAdded:    []ldif.Principal{},
		UnmatchedRemoved:  []ldif.Principal{},
	}

	next := Reader(f, format)
	type sourceRecord struct {
		computer string
		recordID uint64
	}
	seen := make(map[sourceRecord]MembershipEvent)
	sawComputer := false

	for {
		event, err := next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if event.ID == 0 || event.Channel == "" || event.Provider == "" {
			return nil, fmt.Errorf("expected Windows event with event ID, channel and provider")
		}
		if event.Channel != "Security" || (computer != "" && !strings.EqualFold(event.Computer, computer)) {
			continue
		}
		timestamp, err := time.Parse(time.RFC3339Nano, event.Created)
		if err != nil || event.RecordID == 0 || event.Computer == "" {
			return nil, fmt.Errorf("record %d has invalid time, record ID or computer", event.RecordID)
		}
		if !timestamp.After(since) || timestamp.After(until) {
			continue
		}
		sawComputer = true

		operation := ""
		switch event.ID {
		case 4728, 4732, 4756:
			operation = "add"
		case 4729, 4733, 4757:
			operation = "remove"
		case 1102, 4719:
		default:
			continue
		}

		expectedProvider := "Microsoft-Windows-Security-Auditing"
		if event.ID == 1102 {
			expectedProvider = "Microsoft-Windows-Eventlog"
		}
		if event.Provider != expectedProvider {
			continue
		}

		if operation != "" && event.Data["TargetSid"] == "" {
			return nil, fmt.Errorf("record %d has no group SID", event.RecordID)
		}
		if operation != "" && event.Data["TargetSid"] != groupSID {
			continue
		}

		ref := Reference{
			Computer: strings.ToLower(event.Computer),
			RecordID: event.RecordID,
			EventID:  event.ID,
			Time:     timestamp.UTC(),
		}
		change := MembershipEvent{
			Reference: ref,
			MemberSID: event.Data["MemberSid"],
			ActorSID:  event.Data["SubjectUserSid"],
			Operation: operation,
		}
		if operation != "" && (!strings.HasPrefix(change.MemberSID, "S-") || !strings.HasPrefix(change.ActorSID, "S-")) {
			return nil, fmt.Errorf("record %d has invalid member or actor SID", event.RecordID)
		}

		key := sourceRecord{computer: ref.Computer, recordID: ref.RecordID}
		if previous, exists := seen[key]; exists {
			if previous != change {
				return nil, fmt.Errorf("conflicting copies of record %d on %s", ref.RecordID, ref.Computer)
			}
			continue
		}
		seen[key] = change

		if operation == "" {
			evidence.AuditMarkers = append(evidence.AuditMarkers, ref)
		} else {
			evidence.Events = append(evidence.Events, change)
		}
	}

	if computer != "" && !sawComputer {
		return nil, fmt.Errorf("no Security records for computer %q in the capture window", computer)
	}
	sort.Slice(evidence.Events, func(i, j int) bool {
		return refBefore(evidence.Events[i].Reference, evidence.Events[j].Reference)
	})
	sort.Slice(evidence.AuditMarkers, func(i, j int) bool {
		return refBefore(evidence.AuditMarkers[i], evidence.AuditMarkers[j])
	})
	return evidence, nil
}

// Correlate compares single-group membership events against baseline/current snapshot members.
func (e *GroupAuditEvidence) Correlate(added, removed []ldif.Principal, before, after map[string]ldif.Principal) {
	additions := make(map[string]bool)
	removals := make(map[string]bool)
	latest := make(map[string]MembershipEvent)
	type memberOnComputer struct{ sid, computer string }
	pending := make(map[memberOnComputer]Reference)
	hosts := make(map[string]bool)

	for _, ev := range e.Events {
		hosts[ev.Computer] = true
		latest[ev.MemberSID] = ev
		key := memberOnComputer{ev.MemberSID, ev.Computer}
		if ev.Operation == "add" {
			additions[ev.MemberSID] = true
			pending[key] = ev.Reference
			continue
		}
		removals[ev.MemberSID] = true
		addRef, matched := pending[key]
		delete(pending, key)
		_, presentBefore := before[ev.MemberSID]
		_, presentAfter := after[ev.MemberSID]
		if matched && addRef.RecordID < ev.RecordID && !presentBefore && !presentAfter {
			e.Reversed = append(e.Reversed, ReversedAddition{
				MemberSID: ev.MemberSID,
				Added:     addRef,
				Removed:   ev.Reference,
			})
		}
	}

	e.MultipleComputers = len(hosts) > 1
	for _, ev := range e.Events {
		if e.MultipleComputers {
			break
		}
		if latest[ev.MemberSID] != ev {
			continue
		}
		_, present := after[ev.MemberSID]
		if present != (ev.Operation == "add") {
			e.EndpointConflicts = append(e.EndpointConflicts, ev)
		}
	}
	for _, m := range added {
		if !additions[m.SID] {
			e.UnmatchedAdded = append(e.UnmatchedAdded, m)
		}
	}
	for _, m := range removed {
		if !removals[m.SID] {
			e.UnmatchedRemoved = append(e.UnmatchedRemoved, m)
		}
	}
}

// ReadDirectoryDiffEvidence correlates Security events (group changes, Event 5136 DACL/attribute edits, and 1102/4719 markers)
// across all Tier-0 / directory objects in the snapshot window.
func ReadDirectoryDiffEvidence(path, format, computer string, since, until time.Time, watchedSIDs, watchedDNs map[string]bool) (*DirectoryDiffEvidence, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := &DirectoryDiffEvidence{
		Since:               since,
		Until:               until,
		Computer:            computer,
		MembershipEvents:    []MembershipEvent{},
		DirectoryChanges:    []DirectoryChangeEvent{},
		ReversedMemberships: []ReversedAddition{},
		ReversedDACLChanges: []ReversedDirectoryChange{},
		AuditMarkers:        []Reference{},
	}

	next := Reader(f, format)
	type sourceKey struct {
		computer string
		recordID uint64
	}
	seenSig := make(map[sourceKey]string)
	sawComputer := false

	for {
		ev, err := next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if ev.ID == 0 || ev.Channel == "" || ev.Provider == "" {
			return nil, fmt.Errorf("expected Windows event with event ID, channel and provider")
		}
		if ev.Channel != "Security" || (computer != "" && !strings.EqualFold(ev.Computer, computer)) {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, ev.Created)
		if err != nil || ev.RecordID == 0 || ev.Computer == "" {
			return nil, fmt.Errorf("record %d has invalid time, record ID or computer", ev.RecordID)
		}
		if !ts.After(since) || ts.After(until) {
			continue
		}
		sawComputer = true

		ref := Reference{
			Computer: strings.ToLower(ev.Computer),
			RecordID: ev.RecordID,
			EventID:  ev.ID,
			Time:     ts.UTC(),
		}
		key := sourceKey{computer: ref.Computer, recordID: ref.RecordID}

		switch ev.ID {
		case 1102, 4719:
			expected := "Microsoft-Windows-Security-Auditing"
			if ev.ID == 1102 {
				expected = "Microsoft-Windows-Eventlog"
			}
			if ev.Provider != expected {
				continue
			}
			sig := fmt.Sprintf("marker:%d:%s", ev.ID, ref.Time.Format(time.RFC3339Nano))
			if prev, dup := seenSig[key]; dup {
				if prev != sig {
					return nil, fmt.Errorf("conflicting copies of record %d on %s", ref.RecordID, ref.Computer)
				}
				continue
			}
			seenSig[key] = sig
			out.AuditMarkers = append(out.AuditMarkers, ref)

		case 4728, 4732, 4756, 4729, 4733, 4757:
			if ev.Provider != "Microsoft-Windows-Security-Auditing" {
				continue
			}
			targetSID := ev.Data["TargetSid"]
			if targetSID == "" {
				return nil, fmt.Errorf("record %d has no group SID", ev.RecordID)
			}
			if len(watchedSIDs) > 0 && !watchedSIDs[targetSID] {
				continue
			}
			op := "add"
			if ev.ID == 4729 || ev.ID == 4733 || ev.ID == 4757 {
				op = "remove"
			}
			memberSID := ev.Data["MemberSid"]
			actorSID := ev.Data["SubjectUserSid"]
			if !strings.HasPrefix(memberSID, "S-") || !strings.HasPrefix(actorSID, "S-") {
				return nil, fmt.Errorf("record %d has invalid member or actor SID", ev.RecordID)
			}
			sig := fmt.Sprintf("grp:%s:%s:%s:%s:%s", op, targetSID, memberSID, actorSID, ref.Time.Format(time.RFC3339Nano))
			if prev, dup := seenSig[key]; dup {
				if prev != sig {
					return nil, fmt.Errorf("conflicting copies of record %d on %s", ref.RecordID, ref.Computer)
				}
				continue
			}
			seenSig[key] = sig
			out.MembershipEvents = append(out.MembershipEvents, MembershipEvent{
				Reference: ref,
				GroupSID:  targetSID,
				MemberSID: memberSID,
				ActorSID:  actorSID,
				Operation: op,
			})

		case 5136:
			if ev.Provider != "Microsoft-Windows-Security-Auditing" {
				continue
			}
			objDN := ev.Data["ObjectDN"]
			attr := ev.Data["AttributeLDAPDisplayName"]
			if objDN == "" || !isSensitiveLDAPAttribute(attr) {
				continue
			}
			if len(watchedDNs) > 0 && !watchedDNs[strings.ToLower(objDN)] {
				continue
			}
			actorSID := ev.Data["SubjectUserSid"]
			op := normalize5136Op(ev.Data["OperationType"])
			sig := fmt.Sprintf("5136:%s:%s:%s:%s:%s", op, strings.ToLower(objDN), strings.ToLower(attr), actorSID, ref.Time.Format(time.RFC3339Nano))
			if prev, dup := seenSig[key]; dup {
				if prev != sig {
					return nil, fmt.Errorf("conflicting copies of record %d on %s", ref.RecordID, ref.Computer)
				}
				continue
			}
			seenSig[key] = sig
			out.DirectoryChanges = append(out.DirectoryChanges, DirectoryChangeEvent{
				Reference: ref,
				ActorSID:  actorSID,
				ObjectDN:  objDN,
				Attribute: attr,
				Operation: op,
			})
		}
	}

	if computer != "" && !sawComputer {
		return nil, fmt.Errorf("no Security records for computer %q in the capture window", computer)
	}

	sort.Slice(out.MembershipEvents, func(i, j int) bool {
		return refBefore(out.MembershipEvents[i].Reference, out.MembershipEvents[j].Reference)
	})
	sort.Slice(out.DirectoryChanges, func(i, j int) bool {
		return refBefore(out.DirectoryChanges[i].Reference, out.DirectoryChanges[j].Reference)
	})
	sort.Slice(out.AuditMarkers, func(i, j int) bool {
		return refBefore(out.AuditMarkers[i], out.AuditMarkers[j])
	})

	// Detect intra-window add+remove reversals on the same host.
	type grpKey struct{ host, groupSID, memberSID string }
	pendingGrp := make(map[grpKey]Reference)
	for _, ev := range out.MembershipEvents {
		k := grpKey{ev.Computer, ev.GroupSID, ev.MemberSID}
		if ev.Operation == "add" {
			pendingGrp[k] = ev.Reference
		} else if addRef, ok := pendingGrp[k]; ok && addRef.RecordID < ev.RecordID {
			delete(pendingGrp, k)
			out.ReversedMemberships = append(out.ReversedMemberships, ReversedAddition{
				GroupSID:  ev.GroupSID,
				MemberSID: ev.MemberSID,
				Added:     addRef,
				Removed:   ev.Reference,
			})
		}
	}

	type daclKey struct{ host, dn, attr string }
	pendingDACL := make(map[daclKey]Reference)
	for _, ev := range out.DirectoryChanges {
		k := daclKey{ev.Computer, strings.ToLower(ev.ObjectDN), strings.ToLower(ev.Attribute)}
		if ev.Operation == "value-added" {
			pendingDACL[k] = ev.Reference
		} else if ev.Operation == "value-deleted" {
			if addRef, ok := pendingDACL[k]; ok && addRef.RecordID < ev.RecordID {
				delete(pendingDACL, k)
				out.ReversedDACLChanges = append(out.ReversedDACLChanges, ReversedDirectoryChange{
					ObjectDN:  ev.ObjectDN,
					Attribute: ev.Attribute,
					Added:     addRef,
					Removed:   ev.Reference,
				})
			}
		}
	}

	return out, nil
}

func isSensitiveLDAPAttribute(attr string) bool {
	switch strings.ToLower(strings.TrimSpace(attr)) {
	case "ntsecuritydescriptor",
		"member",
		"sidhistory",
		"primarygroupid",
		"gplink",
		"msds-keycredentiallink",
		"msds-allowedtoactonbehalfofotheridentity",
		"serviceprincipalname":
		return true
	}
	return false
}

func normalize5136Op(raw string) string {
	switch strings.TrimSpace(raw) {
	case "%%14674", "Value Added", "value-added":
		return "value-added"
	case "%%14675", "Value Deleted", "value-deleted":
		return "value-deleted"
	default:
		if raw == "" {
			return "modified"
		}
		return raw
	}
}

func refBefore(a, b Reference) bool {
	if !a.Time.Equal(b.Time) {
		return a.Time.Before(b.Time)
	}
	if a.Computer != b.Computer {
		return a.Computer < b.Computer
	}
	if a.RecordID != b.RecordID {
		return a.RecordID < b.RecordID
	}
	return a.EventID < b.EventID
}
