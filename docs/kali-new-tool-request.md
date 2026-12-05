# Kali Linux New Tool Request (`bugs.kali.org`)

Submit at `https://bugs.kali.org` under project **Kali Linux** -> category **New Tool Requests**, Reproducibility **N/A**, Severity **minor**, Priority **normal**.

---

```text
[Name]
tier0-drift

[Version]
1.0.0

[Homepage]
https://github.com/LeviathanXCDN/tier0-drift

[Download]
https://github.com/LeviathanXCDN/tier0-drift/releases/tag/v1.0.0

[Author]
Yeezy <security@leviathanx.org>

[Licence]
MIT

[Description]
tier0-drift is an offline Active Directory Tier-0 ACL, privilege-path, and
Security event drift analyzer for penetration-testing retests, purple-team
assessments, and incident review.

Given before and after LDIF exports, it decodes raw binary nTSecurityDescriptor
DACLs, extended-right and property-write GUIDs (including paired replication
GUID checks for DCSync, WriteKeyCredentialLink, WriteRBCD, WriteGPLink,
WriteMember, ForceChangePassword, WriteDacl, WriteOwner, and GenericAll),
ranged group memberships (member;range=), primaryGroupID, and sIDHistory into a
directed privilege graph, isolating newly introduced and remediated multi-hop
paths to Tier-0 objects.

When given Windows Security event exports (Event XML or Chainsaw JSONL), it
correlates group changes (4728/4729/4732/4733/4756/4757), Directory Service
modifications (5136), and audit log clear/policy markers (1102/4719) to detect
transient privilege grants added and reversed between snapshot captures.

[Dependencies]
Runtime: None (single static Go binary, CGO_ENABLED=0, Go standard library only).
Build: golang-any (>= 2:1.22~), debhelper-compat (= 13), dh-golang.
Optional companion: chainsaw (already in Kali) for converting raw .evtx files
to JSONL prior to --events-format chainsaw-jsonl import.

[Similar tools]
BloodHound:
Interactive graph analysis platform requiring Neo4j/PostgreSQL and collector
JSON ingestion; does not perform deterministic CLI diffing of raw LDIF binary
nTSecurityDescriptor snapshots or correlate intra-window Security event
reversals.

Chainsaw:
Searches EVTX logs using Sigma and custom rules; does not parse AD LDIF
snapshots, binary DACLs, ranged member attributes, or multi-hop AD privilege
paths.

tier0-drift bridges offline LDIF posture snapshots and Chainsaw/Event XML logs
in a lightweight (<4 MB), dependency-free CLI with deterministic JSON/text
output and CI/retest exit codes.

[Activity]
Active upstream development; v1.0.0 released December 2026 with unit tests,
fuzzing targets, synthetic AD fixtures, man page, and autopkgtest suite.

[How to install]
From tagged source:
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/tier0-drift

From included Debian packaging:
  dpkg-buildpackage -us -uc -b

[How to use]
  # Diff multi-hop Tier-0 ACL/membership paths and correlate DC Security events
  tier0-drift diff \
    --baseline testdata/tier0-baseline.ldif \
    --current testdata/tier0-retest.ldif \
    --events testdata/tier0-events.xml \
    --since 2026-12-05T10:00:00Z \
    --until 2026-12-05T10:30:00Z

  # Audit single-group ranged membership and transient grant/reversal pairs
  tier0-drift audit-membership \
    --baseline testdata/baseline.ldif \
    --current testdata/baseline.ldif \
    --group-sid S-1-5-21-4242-700-1-2200 \
    --events testdata/security-events.xml \
    --since 2026-12-05T09:00:00Z \
    --until 2026-12-05T09:14:00Z

[Packaged]
Complete Debian source packaging (debian/control, debian/rules,
debian/copyright, debian/changelog, debian/tier0-drift.manpages, and
debian/tests/smoke autopkgtest) is maintained upstream and verified with
dpkg-buildpackage on Kali Rolling.
```
