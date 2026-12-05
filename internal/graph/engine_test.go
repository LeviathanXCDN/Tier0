package graph

import (
	"testing"

	"github.com/LeviathanXCDN/tier0-drift/internal/acl"
	"github.com/LeviathanXCDN/tier0-drift/internal/ldif"
)

func TestDiffEnvironments_MultiHopAndRemediation(t *testing.T) {
	base := NewEnvironment()
	base.AddNode(Node{SID: "S-1-5-21-100-200-300-1101", Name: "svc_web"})
	base.AddNode(Node{SID: "S-1-5-21-100-200-300-1102", Name: "IT_Helpdesk"})
	base.AddNode(Node{SID: "S-1-5-21-100-200-300-1103", Name: "legacy_admin"})
	base.AddNode(Node{SID: "S-1-5-21-100-200-300-512", Name: "Domain Admins"})
	base.AddEdge(Edge{FromSID: "S-1-5-21-100-200-300-1102", ToSID: "S-1-5-21-100-200-300-512", Right: "WriteDacl"})
	base.AddEdge(Edge{FromSID: "S-1-5-21-100-200-300-1103", ToSID: "S-1-5-21-100-200-300-512", Right: "GenericAll"})

	curr := NewEnvironment()
	curr.AddNode(Node{SID: "S-1-5-21-100-200-300-1101", Name: "svc_web"})
	curr.AddNode(Node{SID: "S-1-5-21-100-200-300-1102", Name: "IT_Helpdesk"})
	curr.AddNode(Node{SID: "S-1-5-21-100-200-300-1103", Name: "legacy_admin"})
	curr.AddNode(Node{SID: "S-1-5-21-100-200-300-512", Name: "Domain Admins"})
	curr.AddEdge(Edge{FromSID: "S-1-5-21-100-200-300-1102", ToSID: "S-1-5-21-100-200-300-512", Right: "WriteDacl"})
	curr.AddEdge(Edge{FromSID: "S-1-5-21-100-200-300-1101", ToSID: "S-1-5-21-100-200-300-1102", Right: "WriteMember"})

	diff := DiffEnvironments(base, curr, 5)
	if len(diff.Introduced) != 1 {
		t.Fatalf("expected 1 introduced path, got %d", len(diff.Introduced))
	}
	if len(diff.Introduced[0].Hops) != 2 || diff.Introduced[0].Source.Name != "svc_web" {
		t.Fatalf("unexpected introduced path: %+v", diff.Introduced[0])
	}
	if len(diff.Remediated) != 1 || diff.Remediated[0].Source.Name != "legacy_admin" {
		t.Fatalf("expected 1 remediated path for legacy_admin, got %+v", diff.Remediated)
	}
	if diff.UnchangedCount != 1 {
		t.Fatalf("expected 1 unchanged path (IT_Helpdesk), got %d", diff.UnchangedCount)
	}
}

func TestDCSyncRequiresBothReplicationRights(t *testing.T) {
	domainEntry := ldif.Entry{
		DN:            "DC=corp,DC=example",
		SID:           "S-1-5-21-100-200-300",
		ObjectClasses: []string{"top", "domain", "domainDNS"},
		HasDescriptor: true,
		SecurityDescriptor: &acl.DescriptorSummary{
			DenyPrincipals: map[string]bool{},
			AllowACEs: []acl.ParsedACE{
				// Partial only: must NOT produce a Tier-0 DCSync escalation path.
				{PrincipalSID: "S-1-5-21-100-200-300-1110", Right: "DSReplicationGetChanges", ObjectGUID: acl.GUIDDSReplicationGetChanges},
				// Full pair: MUST produce a DCSync path.
				{PrincipalSID: "S-1-5-21-100-200-300-1111", Right: "DSReplicationGetChanges", ObjectGUID: acl.GUIDDSReplicationGetChanges},
				{PrincipalSID: "S-1-5-21-100-200-300-1111", Right: "DSReplicationGetChangesAll", ObjectGUID: acl.GUIDDSReplicationGetChangesAll},
			},
		},
	}
	partialUser := ldif.Entry{DN: "CN=mon,DC=corp,DC=example", SAMAccountName: "svc-monitor", SID: "S-1-5-21-100-200-300-1110"}
	syncUser := ldif.Entry{DN: "CN=sync,DC=corp,DC=example", SAMAccountName: "svc-sync", SID: "S-1-5-21-100-200-300-1111"}

	env, err := BuildFromEntries([]ldif.Entry{domainEntry, partialUser, syncUser})
	if err != nil {
		t.Fatalf("BuildFromEntries failed: %v", err)
	}
	paths := env.FindAllTierZeroPaths(5)
	if len(paths) != 1 {
		t.Fatalf("expected exactly 1 Tier-0 path (svc-sync DCSync), got %d: %+v", len(paths), paths)
	}
	for _, p := range paths {
		if p.Source.Name != "svc-sync" || p.Hops[0].Right != "DCSync" {
			t.Fatalf("unexpected path: %+v", p)
		}
	}
}
