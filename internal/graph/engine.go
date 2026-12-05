package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/LeviathanXCDN/tier0-drift/internal/acl"
	"github.com/LeviathanXCDN/tier0-drift/internal/ldif"
)

// Edge represents a directed privilege or membership relationship in Active Directory.
type Edge struct {
	FromSID    string `json:"from_sid"`
	ToSID      string `json:"to_sid"`
	Right      string `json:"right"`
	ACEType    string `json:"ace_type,omitempty"`
	ObjectGUID string `json:"object_guid,omitempty"`
	Inherited  bool   `json:"inherited,omitempty"`
	HasDenyACE bool   `json:"has_deny_ace,omitempty"`
}

// Node represents an Active Directory security principal or container object.
type Node struct {
	SID        string `json:"sid"`
	Name       string `json:"name"`
	DN         string `json:"dn,omitempty"`
	IsTierZero bool   `json:"is_tier_zero"`
	TierReason string `json:"tier_reason,omitempty"`
}

// CoverageStats records transparency metrics for an evaluated LDIF snapshot.
type CoverageStats struct {
	ObjectsLoaded     int `json:"objects_loaded"`
	TierZeroObjects   int `json:"tier_zero_objects"`
	DescriptorsParsed int `json:"descriptors_parsed"`
	EdgesEvaluated    int `json:"edges_evaluated"`
	SkippedACEs       int `json:"skipped_aces"`
}

// Environment holds the in-memory directed privilege graph of an LDIF snapshot.
type Environment struct {
	Nodes    map[string]Node
	Edges    map[string][]Edge
	Coverage CoverageStats
	extraT0  map[string]bool
}

// PrivilegePath represents a shortest discovered privilege path from a non-Tier-0 principal to a Tier-0 object.
type PrivilegePath struct {
	Source      Node   `json:"source"`
	Target      Node   `json:"target"`
	Hops        []Edge `json:"hops"`
	Fingerprint string `json:"fingerprint"`
	HasCaveats  bool   `json:"has_caveats,omitempty"`
}

// DiffResult captures both newly introduced and remediated Tier-0 privilege paths between snapshots.
type DiffResult struct {
	MaxDepth         int             `json:"max_depth"`
	BaselineCoverage CoverageStats   `json:"baseline_coverage"`
	CurrentCoverage  CoverageStats   `json:"current_coverage"`
	Introduced       []PrivilegePath `json:"introduced_paths"`
	Remediated       []PrivilegePath `json:"remediated_paths"`
	UnchangedCount   int             `json:"unchanged_path_count"`
}

// NewEnvironment constructs an empty directory graph with optional custom Tier-0 SIDs.
func NewEnvironment(customTier0SIDs ...string) *Environment {
	extra := make(map[string]bool, len(customTier0SIDs))
	for _, s := range customTier0SIDs {
		s = strings.TrimSpace(s)
		if s != "" {
			extra[s] = true
		}
	}
	return &Environment{
		Nodes:   make(map[string]Node),
		Edges:   make(map[string][]Edge),
		extraT0: extra,
	}
}

// BuildFromEntries populates an Environment from parsed LDIF entries, validating ranged member lists if present.
func BuildFromEntries(entries []ldif.Entry, customTier0SIDs ...string) (*Environment, error) {
	env := NewEnvironment(customTier0SIDs...)
	dnToSID := make(map[string]string, len(entries))
	for _, e := range entries {
		dnToSID[strings.ToLower(e.DN)] = e.SID
		t0, reason := classifyTierZero(e, env.extraT0)
		env.AddNode(Node{
			SID:        e.SID,
			Name:       e.DisplayName(),
			DN:         e.DN,
			IsTierZero: t0,
			TierReason: reason,
		})
	}
	env.Coverage.ObjectsLoaded = len(entries)

	for _, e := range entries {
		// 1. Forward group membership (member / member;range=), when present on group objects.
		if len(e.MemberValues) > 0 {
			dns, err := ldif.GroupMemberDNs(e.MemberValues)
			if err != nil {
				return nil, fmt.Errorf("group %q (%s): %w", e.DisplayName(), e.SID, err)
			}
			for _, memberDN := range dns {
				if memberSID, ok := dnToSID[strings.ToLower(memberDN)]; ok {
					env.AddEdge(Edge{FromSID: memberSID, ToSID: e.SID, Right: "MemberOf"})
				}
			}
		}

		// 2. Backlink group membership (memberOf) for exports where group forward lists were omitted.
		for _, grpDN := range e.MemberOf {
			if grpSID, ok := dnToSID[grpDN]; ok {
				env.AddEdge(Edge{FromSID: e.SID, ToSID: grpSID, Right: "MemberOf"})
			}
		}

		// 3. Primary group membership via primaryGroupID RID reconstruction (e.g., 516 Domain Controllers).
		if e.HasPrimaryGroupID && e.PrimaryGroupID != 513 {
			if prefix, _, ok := acl.DomainPrefixAndRID(e.SID); ok {
				pgSID := fmt.Sprintf("%s-%d", prefix, e.PrimaryGroupID)
				if _, exists := env.Nodes[pgSID]; exists {
					env.AddEdge(Edge{FromSID: e.SID, ToSID: pgSID, Right: "PrimaryGroup"})
				}
			}
		}

		// 4. SIDHistory equivalence edges.
		for _, histSID := range e.SIDHistory {
			env.ensureExternalNode(histSID)
			env.AddEdge(Edge{FromSID: e.SID, ToSID: histSID, Right: "SIDHistory"})
		}

		// 5. Security descriptor (Owner + DACL ACEs + paired DCSync synthesis).
		if e.HasDescriptor && e.SecurityDescriptor != nil {
			env.Coverage.DescriptorsParsed++
			sd := e.SecurityDescriptor
			env.Coverage.SkippedACEs += sd.SkippedACEs

			if sd.OwnerSID != "" && !isIgnoredTrusteeSID(sd.OwnerSID) {
				env.ensureExternalNode(sd.OwnerSID)
				env.AddEdge(Edge{
					FromSID:    sd.OwnerSID,
					ToSID:      e.SID,
					Right:      "Owns",
					ACEType:    "OWNER",
					HasDenyACE: sd.DenyPrincipals[sd.OwnerSID],
				})
			}

			type replMask struct {
				getChanges    bool
				getChangesAll bool
				inherited     bool
			}
			replBySID := make(map[string]replMask)

			for _, ace := range sd.AllowACEs {
				if isIgnoredTrusteeSID(ace.PrincipalSID) {
					continue
				}
				env.ensureExternalNode(ace.PrincipalSID)
				switch ace.Right {
				case "DSReplicationGetChanges":
					if e.IsDomainRoot() {
						r := replBySID[ace.PrincipalSID]
						r.getChanges = true
						r.inherited = r.inherited || ace.Inherited
						replBySID[ace.PrincipalSID] = r
						continue
					}
				case "DSReplicationGetChangesAll":
					if e.IsDomainRoot() {
						r := replBySID[ace.PrincipalSID]
						r.getChangesAll = true
						r.inherited = r.inherited || ace.Inherited
						replBySID[ace.PrincipalSID] = r
						continue
					}
				case "AllExtendedRights", "GenericAll":
					if e.IsDomainRoot() && ace.Right == "AllExtendedRights" {
						// AllExtendedRights on domain root satisfies both replication rights (DCSync) plus extended rights.
						env.AddEdge(Edge{
							FromSID:    ace.PrincipalSID,
							ToSID:      e.SID,
							Right:      "DCSync",
							ACEType:    ace.ACEType,
							ObjectGUID: ace.ObjectGUID,
							Inherited:  ace.Inherited,
							HasDenyACE: sd.DenyPrincipals[ace.PrincipalSID],
						})
					}
				}

				env.AddEdge(Edge{
					FromSID:    ace.PrincipalSID,
					ToSID:      e.SID,
					Right:      ace.Right,
					ACEType:    ace.ACEType,
					ObjectGUID: ace.ObjectGUID,
					Inherited:  ace.Inherited,
					HasDenyACE: sd.DenyPrincipals[ace.PrincipalSID],
				})
			}

			// Synthesize DCSync only when BOTH DS-Replication-Get-Changes AND DS-Replication-Get-Changes-All
			// are held on the domain root; otherwise record partial replication rights accurately.
			for sid, rm := range replBySID {
				if rm.getChanges && rm.getChangesAll {
					env.AddEdge(Edge{
						FromSID:    sid,
						ToSID:      e.SID,
						Right:      "DCSync",
						ACEType:    "ACCESS_ALLOWED_OBJECT_ACE",
						Inherited:  rm.inherited,
						HasDenyACE: sd.DenyPrincipals[sid],
					})
				} else if rm.getChanges {
					env.AddEdge(Edge{
						FromSID:    sid,
						ToSID:      e.SID,
						Right:      "DSReplicationGetChanges",
						ACEType:    "ACCESS_ALLOWED_OBJECT_ACE",
						ObjectGUID: acl.GUIDDSReplicationGetChanges,
						Inherited:  rm.inherited,
						HasDenyACE: sd.DenyPrincipals[sid],
					})
				} else if rm.getChangesAll {
					env.AddEdge(Edge{
						FromSID:    sid,
						ToSID:      e.SID,
						Right:      "DSReplicationGetChangesAll",
						ACEType:    "ACCESS_ALLOWED_OBJECT_ACE",
						ObjectGUID: acl.GUIDDSReplicationGetChangesAll,
						Inherited:  rm.inherited,
						HasDenyACE: sd.DenyPrincipals[sid],
					})
				}
			}
		}
	}

	t0Count := 0
	for _, n := range env.Nodes {
		if n.IsTierZero {
			t0Count++
		}
	}
	env.Coverage.TierZeroObjects = t0Count
	return env, nil
}

func (e *Environment) ensureExternalNode(sid string) {
	if _, exists := e.Nodes[sid]; exists {
		return
	}
	t0, reason := classifySIDOnly(sid, e.extraT0)
	e.Nodes[sid] = Node{
		SID:        sid,
		Name:       wellKnownSIDName(sid),
		IsTierZero: t0,
		TierReason: reason,
	}
}

// AddNode inserts or updates a node in the environment, applying built-in Tier-0 classification.
func (e *Environment) AddNode(n Node) {
	if !n.IsTierZero {
		t0, reason := classifySIDOnly(n.SID, e.extraT0)
		n.IsTierZero = t0
		if n.TierReason == "" {
			n.TierReason = reason
		}
	}
	if n.Name == "" {
		n.Name = wellKnownSIDName(n.SID)
	}
	e.Nodes[n.SID] = n
}

// AddEdge adds a deduplicated privilege or membership edge between two principals.
func (e *Environment) AddEdge(edge Edge) {
	if edge.FromSID == "" || edge.ToSID == "" || edge.FromSID == edge.ToSID {
		return
	}
	if isIgnoredTrusteeSID(edge.FromSID) {
		return
	}
	// Do not traverse outbound edges from principals that are already Tier-0.
	if src, ok := e.Nodes[edge.FromSID]; ok && src.IsTierZero {
		return
	}
	for _, existing := range e.Edges[edge.FromSID] {
		if existing.ToSID == edge.ToSID && existing.Right == edge.Right {
			return
		}
	}
	e.Edges[edge.FromSID] = append(e.Edges[edge.FromSID], edge)
	e.Coverage.EdgesEvaluated++
}

// FindAllTierZeroPaths runs deterministic BFS from every non-Tier-0 node up to maxDepth hops.
func (e *Environment) FindAllTierZeroPaths(maxDepth int) map[string]PrivilegePath {
	results := make(map[string]PrivilegePath)
	if maxDepth <= 0 {
		return results
	}

	var sources []string
	for sid, node := range e.Nodes {
		if !node.IsTierZero && !isIgnoredTrusteeSID(sid) {
			sources = append(sources, sid)
		}
	}
	sort.Strings(sources)

	for _, startSID := range sources {
		type state struct {
			sid  string
			path []Edge
		}
		visited := map[string]bool{startSID: true}
		queue := []state{{sid: startSID}}

		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]

			if len(curr.path) >= maxDepth {
				continue
			}

			edges := append([]Edge(nil), e.Edges[curr.sid]...)
			sort.Slice(edges, func(i, j int) bool {
				if edges[i].ToSID != edges[j].ToSID {
					return edges[i].ToSID < edges[j].ToSID
				}
				return edges[i].Right < edges[j].Right
			})

			for _, edge := range edges {
				// Partial replication right alone on a domain root is informational, not full Tier-0 control.
				if edge.Right == "DSReplicationGetChanges" || edge.Right == "DSReplicationGetChangesAll" {
					continue
				}
				nextPath := append(append([]Edge(nil), curr.path...), edge)
				targetNode, exists := e.Nodes[edge.ToSID]
				if exists && targetNode.IsTierZero {
					fp := fingerprintPath(nextPath)
					if _, seen := results[fp]; !seen {
						caveat := false
						for _, hop := range nextPath {
							if hop.HasDenyACE {
								caveat = true
								break
							}
						}
						results[fp] = PrivilegePath{
							Source:      e.Nodes[startSID],
							Target:      targetNode,
							Hops:        nextPath,
							Fingerprint: fp,
							HasCaveats:  caveat,
						}
					}
					continue
				}
				if !visited[edge.ToSID] {
					visited[edge.ToSID] = true
					queue = append(queue, state{sid: edge.ToSID, path: nextPath})
				}
			}
		}
	}
	return results
}

// DiffEnvironments compares baseline and current privilege graphs and returns introduced and remediated paths.
func DiffEnvironments(baseline, current *Environment, maxDepth int) DiffResult {
	basePaths := baseline.FindAllTierZeroPaths(maxDepth)
	currPaths := current.FindAllTierZeroPaths(maxDepth)

	introduced := make([]PrivilegePath, 0)
	remediated := make([]PrivilegePath, 0)
	unchanged := 0

	for fp, path := range currPaths {
		if _, existed := basePaths[fp]; existed {
			unchanged++
		} else {
			introduced = append(introduced, path)
		}
	}
	for fp, path := range basePaths {
		if _, existsNow := currPaths[fp]; !existsNow {
			remediated = append(remediated, path)
		}
	}

	sort.Slice(introduced, func(i, j int) bool {
		return introduced[i].Fingerprint < introduced[j].Fingerprint
	})
	sort.Slice(remediated, func(i, j int) bool {
		return remediated[i].Fingerprint < remediated[j].Fingerprint
	})

	return DiffResult{
		MaxDepth:         maxDepth,
		BaselineCoverage: baseline.Coverage,
		CurrentCoverage:  current.Coverage,
		Introduced:       introduced,
		Remediated:       remediated,
		UnchangedCount:   unchanged,
	}
}

// DisplayName returns a human-readable label for a SID in the environment.
func (e *Environment) DisplayName(sid string) string {
	if n, ok := e.Nodes[sid]; ok && n.Name != "" {
		return n.Name
	}
	return wellKnownSIDName(sid)
}

func fingerprintPath(hops []Edge) string {
	parts := make([]string, len(hops))
	for i, h := range hops {
		parts[i] = fmt.Sprintf("%s-[%s]->%s", h.FromSID, h.Right, h.ToSID)
	}
	return strings.Join(parts, " | ")
}

func classifyTierZero(e ldif.Entry, extra map[string]bool) (bool, string) {
	if t0, reason := classifySIDOnly(e.SID, extra); t0 {
		return true, reason
	}
	if e.IsDomainRoot() {
		return true, "domain-root"
	}
	lowerDN := strings.ToLower(e.DN)
	if strings.HasPrefix(lowerDN, "cn=adminsdholder,cn=system,") {
		return true, "adminsdholder"
	}
	return false, ""
}

func classifySIDOnly(sid string, extra map[string]bool) (bool, string) {
	if extra[sid] {
		return true, "custom-tier0-sid"
	}
	switch sid {
	case "S-1-5-18":
		return true, "local-system"
	case "S-1-5-32-544":
		return true, "builtin-administrators"
	case "S-1-5-32-548":
		return true, "builtin-account-operators"
	case "S-1-5-32-549":
		return true, "builtin-server-operators"
	case "S-1-5-32-550":
		return true, "builtin-print-operators"
	case "S-1-5-32-551":
		return true, "builtin-backup-operators"
	}
	if _, rid, ok := acl.DomainPrefixAndRID(sid); ok {
		switch rid {
		case 500:
			return true, "rid-500-administrator"
		case 502:
			return true, "rid-502-krbtgt"
		case 512:
			return true, "rid-512-domain-admins"
		case 516:
			return true, "rid-516-domain-controllers"
		case 518:
			return true, "rid-518-schema-admins"
		case 519:
			return true, "rid-519-enterprise-admins"
		case 521:
			return true, "rid-521-rodc-group"
		case 526:
			return true, "rid-526-key-admins"
		case 527:
			return true, "rid-527-enterprise-key-admins"
		}
	}
	return false, ""
}

// isIgnoredTrusteeSID skips OS/self pseudo-principals that are not actionable external accounts.
func isIgnoredTrusteeSID(sid string) bool {
	switch sid {
	case "S-1-5-18", // Local System
		"S-1-5-10", // Principal Self (unless explicitly WriteMember SelfMembership handled separately)
		"S-1-5-9",  // Enterprise Domain Controllers
		"S-1-3-0",  // Creator Owner
		"S-1-3-1":  // Creator Group
		return true
	}
	return false
}

func wellKnownSIDName(sid string) string {
	switch sid {
	case "S-1-1-0":
		return "Everyone"
	case "S-1-5-7":
		return "Anonymous Logon"
	case "S-1-5-11":
		return "Authenticated Users"
	case "S-1-5-32-544":
		return "Administrators"
	case "S-1-5-32-545":
		return "Users"
	case "S-1-5-32-548":
		return "Account Operators"
	case "S-1-5-32-549":
		return "Server Operators"
	case "S-1-5-32-550":
		return "Print Operators"
	case "S-1-5-32-551":
		return "Backup Operators"
	}
	return sid
}
