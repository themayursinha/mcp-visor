# Security Policy

## Reporting a Vulnerability

Do not open a public issue. Email the maintainer directly with:

- Affected version or commit hash
- Reproduction steps
- Impact assessment
- Suggested mitigation if available

## Security Model

MCP Visor is a deterministic policy enforcement proxy. It does not use an LLM to make decisions and cannot be sweet-talked by prompt injection.

### Trust Boundaries

- **Trusted:** The visor binary, policy file, and audit log directory
- **Untrusted:** The MCP client/agent, MCP server, and all tool implementations
- **Partially trusted:** The approval operator (authenticated via filesystem access)

### Defense Layers

1. **Deterministic policy** — No AI in the decision path
2. **Fail-closed** — Unknown tools denied by default; a missing or non-durable `-audit-log` denies every allow. Policy compilation rejects unsupported rule types, invalid deny/query/chain/redaction regular expressions, malformed path globs, and unresolved identity and taint references before startup or reload. A rejected reload keeps the previously active policy.
3. **Pattern redaction** — Replaces configured matches in arguments and textual outputs; encoded, structured, and unmatched secrets can pass
4. **Chain detection** — Blocks read→send patterns regardless of individual tool policies
5. **Audit logging** — JSONL on a trusted regular file. Terminal allows are fully appended and `Sync()`'d before relay (H19). Other selected events are appended without `Sync()`. Healthy files recover hash linkage on reopen; incomplete/corrupt tails fail closed.

### Known Limitations

- Policy file integrity relies on host filesystem permissions
- Output-only redaction lacks a dedicated JSONL event; plain allows emit `tool_call_allowed` and must be `Sync()`'d before relay
- Audit hash linkage recovers across reopen for healthy files; incomplete/corrupt tails fail closed for `NewLogger` (MustLogger may fall back to stderr, which then fail-closes allows)
- `Log()` (denies and non-allow events) does not `Sync()`; a crash after a successful allow-commit is in the H19 model, a crash during a deny write is not an equivalent durability guarantee
- The logger is not opened with `O_SYNC`. Hostile audit-directory mutation is outside the trust model
- Built-in TCP/UDP SIEM export is plaintext and uses a reduced event envelope that omits hash-link fields and arguments; do not use it as the sole retention ledger
- No end-to-end cryptographic attestation of all policy decisions
- `stdio_invocation_sha256_v1` attestation is a pre-launch local invocation measurement cached for the proxy lifecycle, not an OS-bound measurement of child process memory, TPM/TEE attestation, dependency-closure proof, or registry provenance. The digest is a versioned SHA-256 over an injectively framed serialization of the resolved launcher executable, every literal argv value in order, and only the policy-declared entry payload contents; different invocation structures never hash to the same input. It cannot defend against replacing the artifact between measurement and `exec` (TOCTOU), an attacker with host artifact-write authority, or altered transitive/lazy dependencies; host filesystem integrity remains a trust assumption. Identity is resolved once at proxy construction; hot reload never re-hashes launcher or payload paths, so introducing or changing a pin requires a server restart and denies `tools/call` as unresolved/restart-required until then.
- Session state is ephemeral (in-memory, lost on restart)
- No built-in rate limiting or DoS protection
- Approval is file-based; an attacker with write access to the approval directory can forge approvals
- Durable approval engine persists pending/receipts under a state directory but is not yet the default serve path
- A non-empty server-level `allowed_destinations` or `denied_destinations` list fails policy load. Empty or omitted lists still load. Destination control is the tool rule `allow_destination`.
- Path rules omit `uri`, and basename-only sensitive-file matching has gaps
- OTLP `policy.reason`, dashboard/trace data, and pre-logger SIEM/webhook events can expose values not removed by configured redaction
- Notification-form `tools/call` is blocked on stdio and remote client paths, including the post-initialize handshake slot (no relay, no JSON-RPC response).
- Recognizable malformed `tools/call` envelopes with an `id` receive an error response and are not relayed; unrelated invalid JSON is still forwarded unchanged.
- Duplicate `method` keys where any value resolves to `tools/call` are blocked before relay.
- JSON-RPC batches containing a `tools/call` element are blocked before relay; non-tools batches forward unchanged.
- Strict lint is not a complete enforcement gate; `--no-warnings` can neutralize strict warning failures. Loader errors still prevent activation, including unsupported rule types such as `deny_command_pattern_composite`.
- H32 is an optional authenticated, request-bound assertion gate. `settings.instruction_authority_continuity` (default off) requires a policy-pinned Ed25519 assertion from a trusted issuer outside the MCP client/model. Assertions bind the exact canonical pre-redaction request, object/root, session, client, logical server, tool, expiry, and a single-use nonce. Visor strips `params._meta["mcp-visor/instruction-authority/v1"]` before relay and preserves unrelated metadata. An unsigned self-asserted `TRUSTED_USER` envelope is denied. Standard MCP clients omit this assertion: they are unprotected while off and denied while on. Share `--session-id`/`--client-id` with the issuer out of band. No private key enters Visor. This does not claim “Wiz fixed” or universal production prevention.
- H33–H43 remain isolated evaluators and are not invoked on the proxy `tools/call` path. A passing island demo does not mean that class is enforced in production.

### Hardening Recommendations

Before deploying beyond local development:

1. Run the visor as a dedicated user with minimal privileges
2. Store the policy file with root/administrator ownership, readable by the visor user
3. Place audit logs on a separate volume with append-only permissions
4. Use the `--approval-dir` flag with a directory only writable by trusted operators
5. Run the MCP server as a separate user with least-privilege access
6. Monitor audit logs for unusual patterns (chains, denials, approval timeouts)
7. Deploy behind a process supervisor (systemd, Docker, Kubernetes)
