# Changelog

## [1.0.0] - 2026-12-05

- Unified MS-DTYP binary `nTSecurityDescriptor` DACL parser (`internal/acl`) supporting allow/object ACEs, explicit Owner SIDs, `INHERIT_ONLY` filtering, `ACCESS_DENIED` caveats, and paired `DCSync` replication GUID verification.
- Directed multi-hop Tier-0 privilege-path diffing (`tier0-drift diff`) reporting introduced, remediated, and unchanged exposure paths with transparent snapshot coverage metrics.
- Strict RFC 2849 LDIF reader (`internal/ldif`) with `sIDHistory`, `primaryGroupID` RID mapping, and unbroken `member;range=` completeness checks.
- Streaming Windows Security Event XML and Chainsaw JSONL correlation (`internal/events`) across Events `4728/4729/4732/4733/4756/4757`, `5136`, and `1102/4719` for both `diff` and `audit-membership`.
- Zero external Go dependencies (`CGO_ENABLED=0`, standard library only) with complete Debian `dh-golang` packaging, `autopkgtest` smoke suite, and `tier0-drift(1)` manual page.
