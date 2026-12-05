# Security Policy

## Scope & Design Guarantees

`tier0-drift` is an offline static analysis utility for local LDIF snapshots and Windows Event exports:

- No network sockets, LDAP binds, or telemetry calls are made at runtime.
- `CGO_ENABLED=0` pure Go standard library implementation prevents memory-corruption vulnerabilities in binary `nTSecurityDescriptor` and SID parsing; fuzz targets (`FuzzParseSecurityDescriptor`) guard bounds checking.
- Untrusted LDIF and XML/JSONL inputs are parsed strictly without invoking external shell commands.

## Reporting a Vulnerability

Report security issues privately to `security@leviathanx.org` with a minimal synthetic reproduction input (never send real engagement directory exports or production event logs).
