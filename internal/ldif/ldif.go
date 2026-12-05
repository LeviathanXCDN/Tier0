package ldif

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/LeviathanXCDN/tier0-drift/internal/acl"
)

// Principal identifies a directory object by canonical SID and display name.
type Principal struct {
	SID  string `json:"sid"`
	Name string `json:"name"`
}

// Entry represents a parsed Active Directory LDIF record with identity, group, and DACL attributes.
type Entry struct {
	DN                 string
	SAMAccountName     string
	SID                string
	SIDHistory         []string
	PrimaryGroupID     uint32
	HasPrimaryGroupID  bool
	AdminCount         int
	ObjectClasses      []string
	MemberOf           []string
	MemberValues       map[string][]string
	SecurityDescriptor *acl.DescriptorSummary
	HasDescriptor      bool
}

// DisplayName returns sAMAccountName if present, falling back to DN.
func (e Entry) DisplayName() string {
	if e.SAMAccountName != "" {
		return e.SAMAccountName
	}
	return e.DN
}

// HasClass checks case-insensitively whether the entry has the given objectClass.
func (e Entry) HasClass(cls string) bool {
	for _, c := range e.ObjectClasses {
		if strings.EqualFold(c, cls) {
			return true
		}
	}
	return false
}

// IsGroup reports whether the entry has objectClass group.
func (e Entry) IsGroup() bool {
	return e.HasClass("group")
}

// IsDomainRoot reports whether the entry represents a domain root (domain or domainDNS).
func (e Entry) IsDomainRoot() bool {
	return e.HasClass("domain") || e.HasClass("domainDNS")
}

// ReadFile strictly parses an RFC 2849 LDIF file and returns all SID-bearing entries.
func ReadFile(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	type foldedLine struct {
		num  int
		text string
	}
	var lines []foldedLine
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024*1024), 32*1024*1024)
	rawLineNum := 0
	for scanner.Scan() {
		rawLineNum++
		line := strings.TrimRight(scanner.Text(), "\r")
		if strings.HasPrefix(line, " ") {
			if len(lines) == 0 {
				return nil, fmt.Errorf("LDIF line %d starts with a continuation space", rawLineNum)
			}
			lines[len(lines)-1].text += line[1:]
		} else {
			lines = append(lines, foldedLine{num: rawLineNum, text: line})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	var entries []Entry
	var cur Entry
	hasAttrs := false

	flush := func() error {
		if !hasAttrs {
			cur = Entry{}
			return nil
		}
		if cur.SID != "" {
			if cur.DN == "" {
				return fmt.Errorf("objectSid %q has no DN", cur.SID)
			}
			entries = append(entries, cur)
		}
		cur = Entry{}
		hasAttrs = false
		return nil
	}

	for _, item := range lines {
		line := item.text
		if strings.TrimSpace(line) == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			return nil, fmt.Errorf("LDIF line %d has no attribute separator", item.num)
		}
		attr := strings.ToLower(strings.TrimSpace(line[:idx]))
		if attr == "version" && !hasAttrs && len(entries) == 0 {
			continue
		}
		hasAttrs = true

		rest := line[idx+1:]
		isB64 := strings.HasPrefix(rest, ":")
		valStr := strings.TrimSpace(strings.TrimPrefix(rest, ":"))

		var rawBytes []byte
		if isB64 {
			decoded, err := base64.StdEncoding.DecodeString(valStr)
			if err != nil {
				return nil, fmt.Errorf("LDIF line %d has invalid base64 for %q: %w", item.num, attr, err)
			}
			rawBytes = decoded
			valStr = string(decoded)
		}

		if attr == "member" || strings.HasPrefix(attr, "member;") {
			if cur.MemberValues == nil {
				cur.MemberValues = make(map[string][]string)
			}
			if isB64 && valStr == "" {
				return nil, fmt.Errorf("LDIF line %d has empty encoded member value", item.num)
			}
			cur.MemberValues[attr] = append(cur.MemberValues[attr], valStr)
			continue
		}

		switch attr {
		case "dn":
			if cur.DN != "" {
				return nil, fmt.Errorf("LDIF line %d repeats dn", item.num)
			}
			cur.DN = valStr

		case "objectclass":
			cur.ObjectClasses = append(cur.ObjectClasses, valStr)

		case "samaccountname":
			cur.SAMAccountName = valStr

		case "memberof":
			cur.MemberOf = append(cur.MemberOf, strings.ToLower(valStr))

		case "primarygroupid":
			pgid, err := strconv.ParseUint(valStr, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("LDIF line %d has invalid primaryGroupID %q", item.num, valStr)
			}
			cur.PrimaryGroupID = uint32(pgid)
			cur.HasPrimaryGroupID = true

		case "admincount":
			ac, err := strconv.Atoi(valStr)
			if err != nil {
				return nil, fmt.Errorf("LDIF line %d has invalid adminCount %q", item.num, valStr)
			}
			cur.AdminCount = ac

		case "objectsid":
			if cur.SID != "" {
				return nil, fmt.Errorf("LDIF line %d repeats objectSid", item.num)
			}
			sid, err := decodeSIDValue(isB64, rawBytes, valStr)
			if err != nil {
				return nil, fmt.Errorf("LDIF line %d has invalid objectSid: %w", item.num, err)
			}
			cur.SID = sid

		case "sidhistory":
			sid, err := decodeSIDValue(isB64, rawBytes, valStr)
			if err != nil {
				return nil, fmt.Errorf("LDIF line %d has invalid sIDHistory: %w", item.num, err)
			}
			cur.SIDHistory = append(cur.SIDHistory, sid)

		case "ntsecuritydescriptor":
			if !isB64 {
				return nil, fmt.Errorf("LDIF line %d expected base64 binary nTSecurityDescriptor", item.num)
			}
			desc, err := acl.ParseSecurityDescriptorInspect(rawBytes)
			if err != nil {
				return nil, fmt.Errorf("LDIF line %d has malformed nTSecurityDescriptor: %w", item.num, err)
			}
			cur.SecurityDescriptor = desc
			cur.HasDescriptor = true
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}

	seenSID := make(map[string]string, len(entries))
	seenDN := make(map[string]string, len(entries))
	for _, entry := range entries {
		if priorDN, exists := seenSID[entry.SID]; exists {
			return nil, fmt.Errorf("duplicate SID %q in DNs %q and %q", entry.SID, priorDN, entry.DN)
		}
		seenSID[entry.SID] = entry.DN

		lowerDN := strings.ToLower(entry.DN)
		if priorSID, exists := seenDN[lowerDN]; exists && priorSID != entry.SID {
			return nil, fmt.Errorf("conflicting SIDs for DN %q", entry.DN)
		}
		seenDN[lowerDN] = entry.SID
	}
	return entries, nil
}

func decodeSIDValue(isB64 bool, rawBytes []byte, valStr string) (string, error) {
	if isB64 {
		// Allow base64-encoded string SID if someone encoded ASCII S-1-..., otherwise parse binary SID.
		if strings.HasPrefix(valStr, "S-1-") && acl.ValidSID(valStr) {
			return valStr, nil
		}
		sid, consumed, err := acl.ParseSID(rawBytes)
		if err != nil || consumed != len(rawBytes) {
			return "", fmt.Errorf("invalid binary SID")
		}
		return sid, nil
	}
	if !acl.ValidSID(valStr) {
		return "", fmt.Errorf("invalid SID %q", valStr)
	}
	return valStr, nil
}

type memberRange struct {
	start, end int
	last       bool
	values     []string
}

// GroupMemberDNs validates and flattens Active Directory forward member / member;range= attributes.
func GroupMemberDNs(evidence map[string][]string) ([]string, error) {
	if len(evidence) == 0 {
		return nil, fmt.Errorf("missing member evidence")
	}
	plain := evidence["member"]
	if len(plain) == 1 && plain[0] == "" {
		plain = nil // Explicit empty marker or AD's placeholder alongside ranged attributes.
	}
	if len(evidence) == 1 {
		if _, exists := evidence["member"]; exists {
			return plain, nil
		}
	}
	if len(plain) > 0 {
		return nil, fmt.Errorf("member evidence mixes plain and ranged values")
	}

	var ranges []memberRange
	for attr, values := range evidence {
		if attr == "member" {
			continue
		}
		spec, ranged := strings.CutPrefix(attr, "member;range=")
		low, high, split := strings.Cut(spec, "-")
		start, err := strconv.Atoi(low)
		if !ranged || !split || err != nil || start < 0 {
			return nil, fmt.Errorf("invalid member range %q", attr)
		}
		part := memberRange{start: start, last: high == "*", values: values}
		if !part.last {
			part.end, err = strconv.Atoi(high)
			if err != nil || part.end < part.start || part.end-part.start != len(values)-1 {
				return nil, fmt.Errorf("member range %q has inconsistent bounds or value count", attr)
			}
		}
		ranges = append(ranges, part)
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })

	var dns []string
	for i, part := range ranges {
		if part.start != len(dns) {
			return nil, fmt.Errorf("member ranges have a gap or overlap at index %d", len(dns))
		}
		if part.last != (i == len(ranges)-1) {
			return nil, fmt.Errorf("incomplete member ranges: expected exactly one terminal * range at the end")
		}
		dns = append(dns, part.values...)
	}
	return dns, nil
}

// ResolveGroupMembers resolves direct members of a single group entry using either "member" or "memberof".
func ResolveGroupMembers(entries []Entry, groupSID, source string) (Principal, map[string]Principal, error) {
	var group Entry
	found := false
	byDN := make(map[string]Principal, len(entries))
	for _, entry := range entries {
		byDN[strings.ToLower(entry.DN)] = Principal{SID: entry.SID, Name: entry.DisplayName()}
		if entry.SID == groupSID && entry.IsGroup() && entry.DN != "" {
			if found {
				return Principal{}, nil, fmt.Errorf("duplicate group SID %q", groupSID)
			}
			group = entry
			found = true
		}
	}
	if !found {
		return Principal{}, nil, fmt.Errorf("missing group SID %q with objectClass group and a DN", groupSID)
	}

	groupPrincipal := Principal{SID: group.SID, Name: group.DisplayName()}
	if source == "member" {
		dns, err := GroupMemberDNs(group.MemberValues)
		if err != nil {
			return groupPrincipal, nil, err
		}
		members := make(map[string]Principal, len(dns))
		for _, dn := range dns {
			member, exists := byDN[strings.ToLower(dn)]
			if !exists {
				return groupPrincipal, nil, fmt.Errorf("member DN %q has no matching SID in the snapshot", dn)
			}
			if _, dup := members[member.SID]; dup {
				return groupPrincipal, nil, fmt.Errorf("duplicate member SID %q", member.SID)
			}
			members[member.SID] = member
		}
		return groupPrincipal, members, nil
	}

	groupDN := strings.ToLower(group.DN)
	members := make(map[string]Principal)
	for _, entry := range entries {
		for _, mo := range entry.MemberOf {
			if mo == groupDN {
				members[entry.SID] = Principal{SID: entry.SID, Name: entry.DisplayName()}
				break
			}
		}
	}
	return groupPrincipal, members, nil
}
