# Tier0-drift
# BUT IS IT GOOD ENOUGH ?
## No nothing is ever good enough but Tier0 the point my first full AD fully in golang cuz well i find it quite efficient tier0 get the joke cuz its my first tool I am going to submit to offsec and tier0 is ah nvm lol listen to this track ##
# Its 3am anyways gn
<p align="center">
  <a href="https://music.youtube.com/watch?v=kToCuYfkGI4&list=RDAMVMkToCuYfkGI4">
    <img
      src="assets/spinning-vinyl.gif"
      alt="Spinning vinyl record — listen to “Cool Cat” by Queen"
      width="150"
    >
  </a>
  <br>
  <a href="https://music.youtube.com/watch?v=kToCuYfkGI4&list=RDAMVMkToCuYfkGI4">
    ▶ Listen to “Cool Cat” by Queen on YouTube Music
  </a>
</p>

**Offline Active Directory Tier-0 ACL, privilege-path, and Security event drift analyzer for security assessments, purple-team verification, and remediation retests.**

`tier0-drift` compares two offline Active Directory LDIF snapshots (`baseline` vs. `current`) by decoding raw MS-DTYP self-relative binary `nTSecurityDescriptor` DACLs, extended-right and property-write GUIDs, forward ranged `member;range=` attributes, `memberOf` backlinks, `primaryGroupID` RIDs, and `sIDHistory` into a deterministic privilege graph. It reports **both newly introduced and remediated multi-hop paths** to Tier-0 objects—and optionally correlates Windows Security event exports (`4728`, `4729`, `4732`, `4733`, `4756`, `4757`, `5136`, `1102`, `4719`) to uncover **transient grants added and reversed between snapshot captures**.

Zero external dependencies (`CGO_ENABLED=0`, Go standard library only), zero network calls, and deterministic text/JSON output with CI-friendly exit codes.

---

## Why `tier0-drift`? (Comparison with Existing Tools)

| Capability | BloodHound | Chainsaw | `tier0-drift` |
| --- | --- | --- | --- |
| Primary workflow | Interactive AD graph exploration (Neo4j/Postgres + GUI) | Fast EVTX threat hunting with Sigma/custom rules | Deterministic snapshot-to-snapshot AD posture diffing + intra-window event correlation |
| Raw LDIF binary `nTSecurityDescriptor` diffing | No (ingests SharpHound/bloodhound-python JSON) | No | **Yes** (self-relative DACLs, Owner SID, object GUIDs, `INHERIT_ONLY` filtering, `DENY` caveats) |
| Paired `DCSync` validation (`1131f6aa` + `1131f6ad`) | Yes | No | **Yes** (avoids single-GUID partial replication false positives) |
| AD `member;range=` completeness checks | Collector-side | No | **Yes** (rejects gaps, overlaps, or missing terminal `*` ranges) |
| Transient intra-window change detection (Event `5136` / `4728` / `1102`) | No | Searches logs only; does not diff AD state | **Yes** (correlates Event XML & Chainsaw JSONL against LDIF endpoints) |
| Runtime footprint | Database + web stack | Single binary | **Single static Go binary (`CGO_ENABLED=0`), stdlib only** |

---

## Technical Capabilities

1. **Binary MS-DTYP `nTSecurityDescriptor` Inspection (`internal/acl`):**
   - Evaluates `ACCESS_ALLOWED_ACE` (`0x00`), `ACCESS_ALLOWED_OBJECT_ACE` (`0x05`), explicit Owner SIDs (`Owns`), and `ACCESS_DENIED` / `ACCESS_DENIED_OBJECT` (`0x01`, `0x06`) caveats.
   - Ignores `INHERIT_ONLY_ACE` (`AceFlags & 0x08`) on the container itself so child-only delegation ACEs do not produce false direct object control edges.
   - Resolves `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `WriteAllProperties`, `AllExtendedRights`, `WriteMember`, `SelfMembership`, `WriteKeyCredentialLink`, `WriteRBCD`, `WriteGPLink`, `WriteSPN`, `ForceChangePassword`, `CertificateEnroll`, and paired `DCSync` (`DS-Replication-Get-Changes` + `DS-Replication-Get-Changes-All` on domain roots).
2. **Identity & Group Completeness (`internal/ldif`, `internal/graph`):**
   - Validates RFC 2849 folded lines, base64 attributes, binary/string `objectSid`, `sIDHistory`, and `primaryGroupID` RID reconstruction.
   - Enforces unbroken AD ranged retrieval (`member;range=0-1499`, ..., `N-*`) so truncated LDAP exports fail closed (exit `2`) instead of impersonating mass removals.
   - Classifies Tier-0 targets automatically (`domainDNS` root, `CN=AdminSDHolder`, RIDs `500/502/512/516/518/519/521/526/527`, built-in `S-1-5-32-544/548/549/550/551`, plus repeatable `--tier0-sid`).
3. **Intra-Window Security Event Correlation (`internal/events`):**
   - Streams UTF-8 Windows Event XML or Chainsaw JSONL (`chainsaw --no-banner dump --jsonl -q Security.evtx`).
   - Correlates group membership changes (`4728/4729`, `4732/4733`, `4756/4757`), Directory Service modifications (`5136` on `nTSecurityDescriptor`, `member`, `gPLink`, `msDS-KeyCredentialLink`, `msDS-AllowedToActOnBehalfOfOtherIdentity`, `sIDHistory`), and audit tampering markers (`1102`, `4719`).

---

## Quick Start (Synthetic Assessment Retest)

```sh
go build -trimpath -o tier0-drift ./cmd/tier0-drift

# 1. Multi-hop Tier-0 privilege-path diff + Event 5136/1102 correlation
./tier0-drift diff \
  --baseline testdata/tier0-baseline.ldif \
  --current testdata/tier0-retest.ldif \
  --events testdata/tier0-events.xml \
  --since 2026-12-05T10:00:00Z \
  --until 2026-12-05T10:30:00Z

# 2. Focused single-group membership & transient grant reversal audit
./tier0-drift audit-membership \
  --baseline testdata/baseline.ldif \
  --current testdata/baseline.ldif \
  --group-sid S-1-5-21-4242-700-1-2200 \
  --events testdata/security-events.xml \
  --since 2026-12-05T09:00:00Z \
  --until 2026-12-05T09:14:00Z
```

Add `--format json` to either subcommand for deterministic machine-readable output.

---

## Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Completed; zero newly introduced Tier-0 paths, membership changes, or relevant Security event markers |
| `1` | Drift or forensic evidence detected (introduced Tier-0 path, membership delta, matching event, or `1102`/`4719` marker) |
| `2` | Input I/O error, malformed LDIF/DACL/event record, or incomplete `member;range=` export |
| `3` | Invalid CLI arguments |

---

## Scope & Limitations (What This Does Not Prove)

- **Evidence-bounded:** Results reflect only the objects, attributes, DACLs, and Security event records present in the supplied files, bounded by `--max-depth`.
- **ACE evaluation caveats:** Explicit `ACCESS_DENIED` ACEs on a target object are flagged (`has_deny_ace` / `has_caveats`) for analyst verification against exact ACE ordering and group token composition.
- **No live network or active exploitation:** `tier0-drift` never connects to Domain Controllers, modifies directory state, or executes active attacks.

---

## Build & Debian Packaging

```sh
# Unit tests & static analysis
go fmt ./...
go vet ./...
go test -v ./...

# Static Linux builds (amd64 & arm64)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.Version=1.0.0" -o dist/tier0-drift-linux-amd64 ./cmd/tier0-drift
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.Version=1.0.0" -o dist/tier0-drift-linux-arm64 ./cmd/tier0-drift

# Build Debian binary package (.deb)
dpkg-buildpackage -us -uc -b
```

---

## Author & License

Authored by **Yeezy** (`security@leviathanx.org`).  
Released under the [MIT License](LICENSE).
