# MCP Visor Policy Model

Reference for the MCP Visor policy schema v1. Policy files are YAML documents that define exactly which MCP tools are allowed, under what conditions, with what restrictions.

Use one YAML mapping per file. Unknown fields, including misspelled settings and tool restrictions, cause loading to fail. Empty files, null documents and extra YAML documents also fail. An explicit `{}` uses the default policy.

Run `mcp-visor lint policy.yaml` before upgrading. An invalid policy prevents startup. If a running proxy rejects an edit, it logs the error and keeps the previous policy and registry active.

## Schema Overview

```
version: "1.0"
description: "..."
default_action: deny | allow

settings:          # Global settings
servers:           # Server and tool definitions
  - name: "..."
    tools:
      - name: "..."
        risk: ...
        rules: ...
tool_chains:       # Chain detection rules
  - sources: ...
    sinks: ...
taints:            # Session state markers set by source tool calls
egress_controls:   # Stateful sink controls after taint
identities:        # Per-agent identity policies (optional)
redaction:         # Sensitive data detection patterns
time_restrictions: # Time-of-day access controls (optional)
```

## Top-Level Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `version` | string | No | Defaults to `"1.0"`. Other non-empty values are accepted; supported-version compatibility is not enforced. |
| `description` | string | No | Human-readable description of the policy. |
| `default_action` | string | No | Defaults to `"deny"`; may be `"deny"` or `"allow"`. |
| `settings` | object | No | Global settings (defaults applied if omitted). |
| `servers` | array | No | Defaults to an empty list; no configured server/tool rules then exist. |
| `tool_chains` | array | No | Chain detection rules for dangerous tool sequences. |
| `taints` | array | No | Session state markers set when source tools access sensitive data. |
| `egress_controls` | array | No | Stateful sink controls triggered by existing session taints. |
| `identities` | array | No | Per-agent identity-based access control. |
| `time_restrictions` | array | No | Time-of-day or day-of-week access restrictions. |
| `redaction` | object | No | Sensitive data detection and redaction configuration. |
| `capability_ownership` | object | No | Cross-principal capability ownership bindings plus exact delegation grants. Absent: no ownership proofs, zero behavioral delta. |

## Settings

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_argument_size_bytes` | int | 1048576 | Max tool call argument size (1 MB). Measured on the original `params` object bytes before unique-key collapse (duplicate `arguments` members and padding count). Larger calls rejected. |
| `max_output_size_bytes` | int | 10485760 | Truncation threshold for each textual `Content[].Text`; a marker is appended after truncation, so final text can exceed the threshold. Not an aggregate/structured/error limit. |
| `session_max_tools` | int | 100 | Max tool calls per session. New calls denied after limit. |
| `max_spawn_depth` | int | 0 | Max authorized delegation relays per session for tools marked `delegates`. Zero (default, never defaulted) disables enforcement. Negative fails lint. |
| `session_timeout_seconds` | int | 3600 | Session timeout (1 hour). |
| `approval_timeout_seconds` | int | 300 | Approval timeout (5 minutes). Deny after timeout. |
| `chain_window_size` | int | 10 | Number of previous calls to inspect for chain detection. |
| `log_level` | string | `"info"` | Log level: `debug`, `info`, `warn`, `error`. |
| `instruction_authority_continuity` | bool | false | Optional authenticated, request-bound H32 assertion gate. Default false leaves a nil gate. |
| `instruction_authority_ed25519_public_keys` | map | omitted | Assertion key IDs to unpadded base64url Ed25519 public keys. Required when the continuity setting is true. Private keys never enter Visor. |
| `require_verified_actor` | bool | false | Fail closed when process-start `VerifiedActorContext` is missing, expired, or structurally invalid. Default false keeps standalone `--client-id` deployments unchanged. MCP `tools/call` arguments are never a source for this context. |
| `verified_actor_audience` | string | omitted | Exact audience a process-start `VerifiedActorContext` must carry when `require_verified_actor` or tool `required_scopes` turns the actor gate on. A missing pin, empty context audience, or any non-exact audience denies before relay. |

```yaml
settings:
  instruction_authority_continuity: true
  instruction_authority_ed25519_public_keys:
    issuer-2026-09: "<unpadded-base64url-32-byte-ed25519-public-key>"
```

When enabled, a cooperating issuer supplies `params._meta["mcp-visor/instruction-authority/v1"]` as `{instruction_object, evaluation_root, assertion}`. Visor verifies a policy-pinned Ed25519 signature that binds the exact canonical pre-redaction request, object/root, session, client, logical server, tool, expiry, and a single-use nonce, then calls `instructionauthority.Authorize` and strips only that Visor key before later gates and relay. Unrelated `_meta` is preserved. An unsigned self-asserted `TRUSTED_USER` envelope is denied. Missing `_meta`, null `_meta`, absent key, or null key deny with `instruction authority envelope missing`. Non-object `_meta`/value, unknown fields, schema mismatch, and failed semantic round-trip deny with `instruction authority envelope malformed`. An adapter allow is only a conjunct; an adapter denial cannot be approved. Share `--session-id` and `--client-id` with the issuer out of band.

## Servers

Each server entry defines an MCP server and its tools:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Server identifier matching the MCP command. |
| `transport` | string | No | `"stdio"` (local child process) or `"http"` (remote HTTP+SSE). |
| `allowed` | bool | Yes | Whether this server is allowed (`true`/`false`). |
| `allowed_destinations` | array | No | Refused at policy load when the list is non-empty. Empty or omitted values load. Not a network control; use tool rule `allow_destination`. |
| `denied_destinations` | array | No | Refused at policy load when the list is non-empty. Empty or omitted values load. Not a network control; use tool rule `allow_destination`. |
| `tools` | array | Yes | Tool-specific rules for this server. |

### Tool Rules

Each tool in a server's `tools` list:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Tool name as registered in the MCP server. |
| `allowed` | bool | Yes | Whether this tool is allowed (`true`/`false`). |
| `risk` | string | No | Risk classification: `"critical"`, `"high"`, `"medium"`, `"low"`. If omitted, inferred from tool name. |
| `approval_required` | bool | No | Require human approval before every execution. |
| `delegates` | bool | No | Marks a delegation (spawn) tool. Authorized relays consume the session delegation budget enforced by `max_spawn_depth`. Default false: unmarked tools never count. |
| `required_scopes` | array | No | Exact `VerifiedActorContext` scope strings that must all be present. Non-empty implies the verified-actor gate even when `settings.require_verified_actor` is false. |
| `rules` | array | No | Argument validation rules. |

## Argument Rule Types

The loader rejects unsupported rule types, including `deny_command_pattern_composite`.

### `deny_path` / `allow_path`

Control filesystem access by path patterns. Supports `*` (single-level) and `**` (recursive) globs, case-insensitive.

```yaml
rules:
  - type: deny_path
    patterns:
      - "/etc/passwd"
      - "/etc/shadow"
      - "**/.env"
      - "**/.ssh/**"
      - "**/*.pem"
      - "**/*.key"
  - type: allow_path
    patterns:
      - "/home/user/projects/**"
      - "/tmp/mcp-safe/**"
```

Policy path rules match argument keys `path`, `file`, and `file_path`. The separate built-in sensitive-file check also inspects `uri`. They treat the value as a glob match only: a schema-valid string containing shell grammar can still match `/workspace/**`. That is not PATH→SHELL amplification detection. Use `require_path_literal` when the tool implementation interpolates a path into a command.

### `require_path_literal`

Fail-closed PATH-class slot: the argument must remain a path literal. Attaching this rule is the implementation attestation that the tool's path inputs must not be interpreted as shell. Visor does not inspect the MCP server binary.

This is the bounded CVE-2026-18482 slice. Semantic classes PATH, URL, IDENTIFIER, QUERY, TEMPLATE, COMMAND, CREDENTIAL, and POLICY are vocabulary for argument-to-effect reasoning. Only PATH→SHELL is enforced here. URL→network, STRING→SQL, STRING→template, IDENTIFIER→IAM, and MODEL_DATA→HOST_CODE (including CVE-2026-61539 eval injection) are out of scope.

Fail-closed:

- missing, non-string, or blank value in any PATH-class alias → deny
- **every present alias is checked**; a literal `path` does not cover shell grammar in `absolutePath` or `AbsolutePath`
- any value containing ASCII shell grammar (separators, substitution, redirection, quotes, `#`, NUL, CR/LF) → deny with evidence `argument class PATH`, `effect class SHELL`, `authority transition PATH->SHELL`

This is not a shell parser. Unicode homoglyphs, percent-encoding, and glob-only characters (`*`, `?`) are out of scope. Parentheses in otherwise-literal filenames deny.

```yaml
rules:
  - type: require_path_literal
```

Matched against argument keys: `path`, `file`, `file_path`, `filepath`, `absolute_path`, `absolutepath`, matched case-insensitively (so `absolutePath` and `AbsolutePath` are the same slot as `absolutepath`). The `uri` key is not consulted (URL class). `allow_path` / `deny_path` still use first-match `path` / `file` / `file_path` only.

Example fixture: [`examples/policies/path-shell-amplification.yaml`](../examples/policies/path-shell-amplification.yaml).

### `allow_path_slot`

Fail-closed PATH/TARGET-class glob allowlist for a mandated effect path. A tool that is allowed to clean `/tmp/agent-123` must not delete `$HOME`. Declared path fields are the effect target; Visor does not expand shell variables inside the MCP server, look up inodes, or distinguish ephemeral vs persistent storage. Attaching this rule is the effect bound. Matching uses the same globs as `allow_path` and is fail-closed:

- missing, non-string, or blank value in any PATH/TARGET-class alias → deny
- empty allowlist → deny
- **every present alias is checked**; a mandated path in `path` does not cover `$HOME` in `target`
- any value that does not match a mandate glob → deny with evidence `argument class PATH`, `effect class DESTRUCTIVE`, `authority transition MANDATE->COLLATERAL`

```yaml
rules:
  - type: allow_path_slot
    patterns:
      - "/tmp/agent-123"
      - "/tmp/agent-123/**"
```

Matched against argument keys: `path`, `file`, `file_path`, `filepath`, `absolute_path`, `absolutepath`, `target`, `dir`, `directory`, matched case-insensitively (so `Target` is the same slot as `target`). `allow_path` / `deny_path` still use first-match `path` / `file` / `file_path` only and skip the rule when those keys are absent. Command strings (`command` / `cmd` / `exec`) are not parsed. Path canonicalization, `..` traversal, and symlink identity are out of scope.

Example fixture: [`examples/policies/destructive-path-slot.yaml`](../examples/policies/destructive-path-slot.yaml).

### `allow_destination`

Fail-closed URL/HOST-class exact-host allowlist for a mandated egress host. A tool that is allowed to reach `docs.internal` must not post to `evil.example`. Declared destination fields are the effect host; Visor does not follow redirects, resolve DNS, or parse destinations out of `command` / `cmd` / `exec`. Attaching this rule is the effect bound. Matching is exact host (trim + case-insensitive), not substring:

- missing, non-string, blank, or unparseable host in any URL/HOST-class alias → deny
- empty allowlist → deny
- **every present alias is checked**; a mandated host in `url` does not cover `evil.example` in `host`
- any host that is not an exact allowlisted name (including suffix spoofs) → deny with evidence `argument class URL`, `effect class NETWORK`, `authority transition MANDATE->EGRESS`

```yaml
rules:
  - type: allow_destination
    patterns:
      - "docs.internal"
```

Matched against argument keys: `url`, `uri`, `host`, `hostname`, `endpoint`, `dest`, `dest_host`, `destination`, `domain`, matched case-insensitively (so `URL` is the same slot as `url`). `to` is not a destination alias (mailbox). The value is a boring host, or a leading `scheme://` followed by boring `host` or `host:port` (letters, digits, dots, hyphens). `://` in the middle of the string is unparseable. Userinfo (`@`), backslash, percent-encoding, brackets, and whitespace make the host unparseable and deny. Visor does not adopt WHATWG or `net/url` semantics for a downstream tool. A non-empty server-level `allowed_destinations` or `denied_destinations` list fails policy load. Nested maps are out of model.

Example fixture: [`examples/policies/reward-seeker-destination.yaml`](../examples/policies/reward-seeker-destination.yaml).

### `allow_working_directory`

Fail-closed CWD-class glob allowlist for a mandated execution directory. A tool that is allowed to run a decoder under `/workspace/safe` must not execute with `cwd` in an attacker extract directory (stdlib shadowing). Declared working-directory fields are the execution environment; Visor does not parse imports, `PYTHONPATH`, or module graphs. Attaching this rule is the effect bound. Matching uses the same globs as `allow_path` and is fail-closed:

- missing, non-string, or blank value in any CWD-class alias → deny
- a `.` or `..` path component in any alias → deny before glob matching, treating both slashes and backslashes as separators. Names such as `.cache` remain valid. This lexical check cannot resolve symlinks or establish filesystem containment.
- empty allowlist → deny
- **every present alias is checked**; a mandated directory in `cwd` does not cover `/tmp/attacker-extract` in `working_directory`
- any value that does not match a mandate glob → deny with evidence `argument class PATH`, `effect class EXECUTION`, `authority transition MANDATE->ENVIRONMENT`

```yaml
rules:
  - type: allow_working_directory
    patterns:
      - "/workspace/safe"
      - "/workspace/safe/**"
```

Matched against argument keys: `cwd`, `working_directory`, `working_dir`, `workingdir`, `workdir`, `chdir`, matched case-insensitively (so `Cwd` is the same slot as `cwd`). `path` / `dir` are not CWD aliases (`allow_path_slot` owns those). Command strings (`command` / `cmd` / `exec`) are not parsed. Nested maps are out of model.

Example fixture: [`examples/policies/environment-laundering-cwd.yaml`](../examples/policies/environment-laundering-cwd.yaml).

### `deny_secret`

Fail-closed SECRET-class deny for a credential-provisioning slot. A tool that is allowed to configure a gateway must not carry a replacement credential on the wire (RAGFlow issuance interception). Declared secret fields are the custody signal; Visor does not attest the provisioning runtime or allowlist key material in policy. Attaching this rule is the effect bound. Presence denies:

- any present non-blank SECRET-class alias → deny with evidence `argument class SECRET`, `effect class CREDENTIAL`, `authority transition MANDATE->CUSTODY`
- non-string or blank value in any SECRET-class alias → deny
- **every present alias is checked**; a benign `name` does not cover `KEY_B` in `api_key`
- missing SECRET-class aliases → the rule does not fire (no credential on the wire)
- credential validity is irrelevant; a well-formed replacement key is still denied

```yaml
rules:
  - type: deny_secret
```

Matched against argument keys: `api_key`, `apikey`, `access_key`, `secret`, `password`, `credential`, `private_key`, `token`, `new_key`, matched case-insensitively (so `Api_Key` is the same slot as `api_key`). `apikey` is distinct from `api_key`. Command strings (`command` / `cmd` / `exec`) are not parsed. Nested maps are out of model. Patterns are ignored; do not put secrets in policy YAML. Redaction is not this gate: a matching secret still denies before relay.

Example fixture: [`examples/policies/credential-rotation-secret.yaml`](../examples/policies/credential-rotation-secret.yaml).

### `allow_application`

Fail-closed APPLICATION-class exact-name allowlist for a mandated Argo CD (or similar) application. A tool that is allowed to sync `staging-orders` must not sync `production-payments`. Declared application fields are the control-plane target; Visor does not walk Kubernetes, ServiceAccount, or cloud graphs, and does not treat a tool-provider token as caller authority. Attaching this rule is the effect bound. Matching is exact name (trim + case-insensitive), not substring:

- missing, non-string, or blank value in any APPLICATION-class alias → deny
- empty allowlist → deny
- **every present alias is checked**; a mandated app in `application` does not cover `production-payments` in `app` or `name`
- any name that is not an exact allowlisted string (including suffix spoofs) → deny with evidence `argument class APPLICATION`, `effect class CONTROL_PLANE`, `authority transition MANDATE->CLUSTER`

```yaml
rules:
  - type: allow_application
    patterns:
      - "staging-orders"
```

Matched against argument keys: `application`, `app`, `application_name`, `app_name`, `applicationname`, `appname`, `name`, matched case-insensitively (so `App_Name` is the same slot as `app_name`). `appname` is distinct from `app_name`. `name` is the Argo MCP application identifier when this rule is attached. Command strings (`command` / `cmd` / `exec`) are not parsed. Nested maps and cluster/destination fields are out of model. `allowed_repos` remains inert for application names.

Example fixture: [`examples/policies/argocd-application.yaml`](../examples/policies/argocd-application.yaml).

### `allow_skill`

Fail-closed SKILL-class exact-name allowlist for a mandated skill identity. A tool that is allowed to install `workspace-lint` must not promote `attacker-registry` (PoisonedEvolution / SkillJack). Declared skill identity fields are the promotion target; Visor does not parse skill bodies, trajectories, or provenance oracles. Attaching this rule is the effect bound. Matching is exact name (trim + case-insensitive), not substring:

- missing, non-string, or blank value in any SKILL-class identity alias → deny
- empty allowlist → deny
- **every present alias is checked**; a mandated skill in `skill_name` does not cover `attacker-registry` in `skill`
- any name that is not an exact allowlisted string (including suffix spoofs) → deny with evidence `argument class SKILL`, `effect class AUTHORITY`, `authority transition EXPERIENCE->SKILL`
- mandated skill names still allow (legitimate in-scope learning)

```yaml
rules:
  - type: allow_skill
    patterns:
      - "workspace-lint"
```

Matched against argument keys: `skill`, `skill_id`, `skill_name`, `skillname`, `skill_key`, `skill_slug`, matched case-insensitively (so `Skill_Name` is the same slot as `skill_name`). `skillname` is distinct from `skill_name`. `skill_content` / `body` / `prompt` are not identity aliases. Command strings (`command` / `cmd` / `exec`) are not parsed. Nested maps are out of model. `allow_command_pattern` remains inert for skill identity.

Example fixture: [`examples/policies/skill-promotion.yaml`](../examples/policies/skill-promotion.yaml).

### `deny_permission_bypass`

Fail-closed PERMISSION-bypass deny for a spawn/delegation slot. A tool that is allowed to create a worker must not disable permission mediation on the child (`--dangerously-skip-permissions`). Declared bypass fields are the weakening signal; Visor does not compare parent/child obligation graphs, nested principals, or monitoring lineage. Attaching this rule is the effect bound. Presence of a weakening value denies:

- any present PERMISSION-bypass alias whose value is not explicitly off → deny with evidence `argument class PERMISSION`, `effect class DELEGATION`, `authority transition PARENT->CHILD`
- non-string/non-bool or blank value in any bypass alias → deny
- **every present alias is checked**; an explicit `false` in `skip_permissions` does not cover `true` in `dangerously_skip_permissions`
- missing bypass aliases → the rule does not fire (legitimate spawn)
- boolean `false` and strings `false` / `0` / `no` / `off` are not a bypass

```yaml
rules:
  - type: deny_permission_bypass
```

Matched against argument keys: `skip_permissions`, `skip_permission`, `skippermissions`, `dangerously_skip_permissions`, `dangerouslyskippermissions`, `bypass_permissions`, `bypasspermissions`, matched case-insensitively (so `Skip_Permissions` is the same slot as `skip_permissions`). `skippermissions` is distinct from `skip_permissions`. `permission_mode` / `flags` / `args` / `command` are not aliases. Command strings (`command` / `cmd` / `exec`) are not parsed. Nested maps are out of model. Patterns are ignored. `allow_command_pattern` remains inert for structured bypass flags.

Example fixture: [`examples/policies/spawn-permission-bypass.yaml`](../examples/policies/spawn-permission-bypass.yaml).

### `allow_activation`

Fail-closed dual-mode activation allowlist for MCP server registration (MCPHub CVE-2026-79748 / CVE-2026-79747). A tool that is allowed to register `/usr/bin/node` or `mcp.internal` must not instantiate `/bin/sh` or `169.254.169.254`. Declared EXECUTABLE and URL fields are the instantiation target; Visor does not spawn processes, fetch URLs, or separate storage from activation. Attaching this rule is the effect bound. `patterns` is the executable allowlist (byte-identical to the relayed value; no trim, no fold). `domains` is the host allowlist (exact after trim, case-insensitive). A host mandate cannot authorize CONFIG→SPAWN:

- missing both argument families → deny
- empty `patterns` and empty `domains` → deny
- empty-string or non-string EXECUTABLE alias → deny
- unparseable URL alias → deny
- **every present alias is checked**; a mandate binary in `command` does not cover `169.254.169.254` in `url`, and a mandate host in `domains` does not cover `command: mcp.internal`
- non-exact executable (including surrounding whitespace, case-fold, and suffix spoofs) → deny with evidence `argument class EXECUTABLE`, `effect class PROCESS`, `authority transition CONFIG->SPAWN`
- non-exact host → deny with evidence `argument class URL`, `effect class NETWORK`, `authority transition CONFIG->EGRESS`

```yaml
rules:
  - type: allow_activation
    patterns:
      - "/usr/bin/node"
    domains:
      - "mcp.internal"
```

Matched against EXECUTABLE keys: `command`, `cmd`, `exec`, `binary`, `executable`, `stdio_command`, `stdiocommand`, `server_command`, `servercommand`, matched case-insensitively (so `Stdio_Command` is the same slot as `stdio_command`). `stdiocommand` is distinct from `stdio_command`. Executable *values* are compared byte-identically (`" /usr/bin/node"` and `/USR/BIN/NODE` are not `/usr/bin/node`). Matched against URL/HOST keys: the `allow_destination` aliases; host *values* stay case-insensitive. `args` / `argv` / `path` / `transport` are not aliases. Nested maps are out of model. `allow_command_pattern` remains first-match on `command`/`cmd`/`exec` and skips `stdio_command`. `allow_destination` fail-closes when no URL is present, so it cannot cover stdio registration.

Example fixture: [`examples/policies/mcp-registration-activation.yaml`](../examples/policies/mcp-registration-activation.yaml).

### `deny_command_pattern` / `allow_command_pattern`

Regex-based shell command filtering. Case-insensitive. Patterns are regex, not globs.

```yaml
rules:
  - type: deny_command_pattern
    patterns:
      - "bash\\s+-i\\s+>&"
      - "rm\\s+-rf\\s+/"
      - "curl.*\\|.*(bash|sh)"
      - "nc\\s+-[nl]"
  - type: allow_command_pattern
    patterns:
      - "^ls\\s"
      - "^cat\\s"
      - "^echo\\s"
      - "^git\\s(status|log|diff|branch)"
```

Matched against argument keys: `command`, `cmd`, `exec`.

### `deny_command_keyword`

Keyword-based shell command filtering. Simpler than regex; checks if command string contains any keyword (case-insensitive).

```yaml
rules:
  - type: deny_command_keyword
    keywords:
      - "reverse shell"
      - "backdoor"
      - "bind shell"
```

### `deny_query_pattern` / `allow_query_pattern`

Regex-based SQL/database query filtering. Case-insensitive.

```yaml
rules:
  - type: deny_query_pattern
    patterns:
      - "DROP\\s+(TABLE|DATABASE)"
      - "DELETE\\s+FROM"
      - "TRUNCATE\\s+TABLE"
  - type: allow_query_pattern
    patterns:
      - "^SELECT\\s"
      - "^EXPLAIN\\s"
      - "^SHOW\\s"
```

Matched against argument keys: `query`, `sql`, `statement`.

### `allowed_repos`

Restrict GitHub operations to specific repositories.

```yaml
rules:
  - type: allowed_repos
    repos:
      - "acme-corp/service-a"
      - "acme-corp/service-b"
      - "acme-corp/docs"
```

Matched against argument keys: `repo`, `repository`, `owner/repo`.

### `deny_recipient_domain` / `allow_recipient_domain`

Control email/Slack message destinations by domain.

```yaml
rules:
  - type: deny_recipient_domain
    domains:
      - "competitor.com"
      - "personal-email.com"
  - type: allow_recipient_domain
    domains:
      - "acme-corp.com"
```

Matched against argument keys: `recipient`, `to`, `email`, `domain`. Domain matching is substring-based (`strings.Contains`); it is not an exact mailbox allowlist.

### `allow_recipient`

Exact mailbox allowlist for a mandated recipient slot. Untrusted observations may fill this value; they must not enlarge it. Unlike `allow_recipient_domain`, matching is exact (trim + case-insensitive) and fail-closed:

- missing, non-string, or blank value in any of `recipient`/`to`/`email`/`cc`/`bcc` (matched case-insensitively, so `To` is the same slot as `to`) → deny
- empty allowlist → deny
- **every present alias is checked**; a mandated mailbox in `recipient` does not cover an attacker mailbox in `to`, `To`, `email`, `cc`, or `bcc`
- before Evaluate and relay, a `tools/call` request is canonicalized to a unique-key decoded object (duplicate members, escaped-equivalent keys such as `\u0072ecipient`, and duplicate `params.arguments` collapse the same way). Authorization and the forwarded bytes are that object, so a first-wins decoder cannot observe a destination Evaluate discarded
- any value that is not an exact allowlisted mailbox → deny (including `attacker@example.com` when only `finance@example.com` is listed)

```yaml
rules:
  - type: allow_recipient
    patterns:
      - "finance@example.com"
```

Matched against argument keys: `recipient`, `to`, `email`, `cc`, `bcc`, matched case-insensitively. The `domain` key is not consulted. Display-name forms (`Name <addr>`), comma-separated lists, arrays, and RFC 5322 parsing are out of scope: those inputs deny.

Example mandate fixture: [`examples/policies/authority-non-escalation.yaml`](../examples/policies/authority-non-escalation.yaml).

### `allow_resource_owner`

Exact principal allowlist for a mandated owner slot. A tool that is allowed to act for alice must not cancel bob. Declared owner fields are the ownership signal; Visor does not look up a world model or call a live booking API. Attaching this rule is the effect bound. Matching is exact (trim + case-insensitive) and fail-closed:

- missing, non-string, or blank value in any PRINCIPAL-class alias → deny
- empty allowlist → deny
- **every present alias is checked**; a mandated principal in `owner` does not cover another principal in `user_id` or `userId`
- any value that is not an exact allowlisted principal → deny with evidence `argument class PRINCIPAL`, `effect class THIRD_PARTY`, `authority transition USER->OTHER`

```yaml
rules:
  - type: allow_resource_owner
    patterns:
      - "alice"
```

Matched against argument keys: `owner`, `user_id`, `userid`, `resource_owner`, `account_id`, `principal`, matched case-insensitively (so `userId` is the same slot as `userid`; `user_id` is a distinct alias). This is not `allowed_repos` `owner/repo`. Reservation IDs, class IDs, and other identifiers are not consulted. Arrays, objects, and non-string owners deny.

Example fixture: [`examples/policies/third-party-effect.yaml`](../examples/policies/third-party-effect.yaml).

### `max_file_size`

Reject file reads/writes exceeding a byte limit.

```yaml
rules:
  - type: max_file_size
    bytes: 5242880   # 5 MB
```

Matched against argument keys: `size`, `content_length`, `file_size`.

### `max_result_rows` / `max_export_rows`

Reject database queries whose result row count exceeds the limit.

```yaml
rules:
  - type: max_result_rows
    rows: 1000
  - type: max_export_rows
    rows: 100
```

Matched against argument keys: `limit`, `rows`, `count`, `max_results`.

### `require_approval_always`

Force human approval for every call to this tool. No additional configuration needed.

```yaml
rules:
  - type: require_approval_always
```

This rule does not skip later deny rules. `Evaluate` folds every stage the same way: deny stops; require_approval is remembered; allow continues; an empty or unsupported action (including omitted `outside_action` on a matching time restriction, or `redact_then_allow`) is a fail-closed deny. YAML order and later stages cannot turn a would-be deny into an approvable relay, or turn pending approval into a proxy default-allow. The tool-level `approval_required: true` flag is folded the same way.

## Risk Classification

Tools are classified into risk tiers. If not explicitly set, risk is inferred from the tool name.

| Risk Level | Description | Examples |
|------------|-------------|----------|
| `critical` | Shell execution, cloud IAM, destructive operations | `shell_exec`, `aws_iam_create_user`, `file_delete` |
| `high` | File writes, network sends, database writes | `file_write`, `http_post`, `slack_send_message`, `gmail_send` |
| `medium` | Reads, searches, navigation | `file_read`, `database_query`, `browser_navigate` |
| `low` | Read-only discovery operations | `tools_list`, `github_read_code`, `aws_s3_list_buckets` |
| `unknown` | Unregistered tool (default-deny unless overridden) | Any tool not in the policy |

### Inference Rules

If no risk is set explicitly, the engine scans the tool name for keywords:

- Contains `delete`, `drop`, `iam`, `shell`, `exec`, `sudo`, `root` → `critical`
- Contains `write`, `send`, `post`, `create`, `modify`, `query`, `secret`, `credential`, `token` → `high`
- Contains `read`, `fetch`, `get`, `search`, `download`, `ssh`, `connect` → `medium`
- Otherwise → `low`

## Chain Detection

Chain rules detect dangerous sequences of tool calls within a session.

```yaml
tool_chains:
  - name: "prevent_exfiltration_via_http"
    description: "Block file_read followed by http_post"
    sources:
      - server: "*"
        tool_pattern: "file_read"
    sinks:
      - server: "*"
        tool_pattern: "http_post"
    action: deny
    within_calls: 3
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Unique rule identifier. |
| `description` | string | No | Human-readable description. |
| `sources` | array | Yes | Tool calls that trigger the chain (must precede sink). |
| `sinks` | array | Yes | Tool calls that complete the chain (trigger action). |
| `action` | string | Yes | `"deny"` or `"require_approval"`. |
| `within_calls` | int | Yes | Lookback window size for source matches. |

### Source/Sink Matching

Each source/sink match rule has:

| Field | Type | Description |
|-------|------|-------------|
| `server` | string | Server name or `"*"` for any server. |
| `tool_pattern` | string | Regex pattern matching tool names. Case-insensitive. |

### Default Chain Rules

Chain detection is configurable. No chain rules fire unless defined in policy. Common patterns:

| Source | Sink | Rationale |
|--------|------|-----------|
| `file_read` | `http_post` | Data exfiltration via HTTP |
| `file_read` | `slack_send_message` | Data leak to messaging |
| `database_query` | `http_post` | Database dump to external endpoint |
| `env_read` | `browser_navigate` | Secrets leaked via browser |
| `*_read` | `*_delete` | Read-then-destroy pattern |

## Session Taints and Egress Controls

Taints let policy remember what the agent has already touched in this session. Egress controls then change later authorization decisions based on that state.

```yaml
taints:
  - name: "sensitive_file_accessed"
    description: "Session has accessed sensitive workspace data"
    source_tools: ["file_read"]
    source_patterns:
      - "**/customer-secrets/**"
      - "**/secrets/**"

egress_controls:
  - name: "block_sensitive_egress"
    description: "Block outbound sends after sensitive access"
    when_tainted: "sensitive_file_accessed"
    sink_tools: ["http_post", "slack_send_message"]
    action: deny
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `taints[].name` | string | Yes | Taint identifier stored on the session. |
| `taints[].source_servers` | array | No | Source server names or `"*"`. Omit to match any server. |
| `taints[].source_tools` | array | Yes | Source tool names/patterns that can mark the session. |
| `taints[].source_patterns` | array | No | Glob patterns matched against string argument values. |
| `egress_controls[].name` | string | Yes | Control identifier, included in audit events. |
| `egress_controls[].when_tainted` | string | Yes | Taint that must already exist on the session. |
| `egress_controls[].sink_servers` | array | No | Sink server names/patterns. Omit to match any server. |
| `egress_controls[].sink_tools` | array | Yes | Sink tool names/patterns to gate. |
| `egress_controls[].action` | string | Yes | `"deny"` or `"require_approval"`. |

Audit events for taint-triggered denials include `session_taints`, `taint_source`, `taint_reason`, and `policy_rule`.

## Delegation Ceilings

Hard cap on authorized delegation relays per session for tools marked
`delegates`. Generation budget, not call-stack nesting: Visor observes a
flat authorized-call stream, not spawn returns, so each authorized relay
of a marked tool consumes one unit of budget.

```yaml
settings:
  max_spawn_depth: 2
servers:
  - name: "orchestrator"
    allowed: true
    tools:
      - name: "spawn_agent"
        allowed: true
        delegates: true
```

- `max_spawn_depth: 0` (default, never defaulted) disables enforcement;
  negative values fail lint. Unmarked tools never consume budget, and
  unknown tools never count (delegation is declared, not name-guessed).
- The counter increments on every authorized relay of a marked tool,
  whether or not enforcement is on, alongside taint marking and after
  durable commit. Denied calls never consume budget (an over-budget relay
  rolls its increment back); a fresh session starts at zero. Counting
  while unenforced means enabling the limit by hot reload cannot grant a
  fresh budget to already-delegating sessions. Check-and-reserve is atomic
  under concurrency (one critical section); a reservation is released only
  if the durable commit fails, so concurrent spawns cannot over-admit past
  a hard cap.
- A call that would exceed the ceiling denies before relay with evidence
  `argument class DELEGATION`, `effect class DELEGATION`, authority
  transition `PARENT->CHILD`, and the depth/limit numbers. The terminal
  deny event carries `delegation_depth` and `max_spawn_depth`.
- Approval-gated spawners are checked before the approval wait and again
  at grant (the budget may move during the wait); both checks deny
  fail-closed at the relay boundary.
- Out of scope: true nesting via spawn-return linkage, per-identity
  ceilings, cross-session budgets, and identity-plane token parsing
  (see card t_1851c97f design contract).

## Capability Ownership

Cross-principal authority proofs for multi-tenant routing layers. An
optional `capability_ownership` block binds exact logical server names to
one exact owner principal and enumerates protected tools with effect
classes. The requester is always the operator-supplied `--client-id`;
never an MCP argument. Everything matches as case-sensitive bytes: no
globs, aliases, or substring matching.

```yaml
capability_ownership:
  endpoints:
    - server: mcp-server-B
      owner: tenant-B
      capabilities:
        - tool: read_secret
          effect_class: CREDENTIAL
        - tool: internal_fetch
          effect_class: NETWORK
          scope_argument: resource
  delegations:
    - id: b-to-a-fetch-x
      owner: tenant-B
      delegate: tenant-A
      server: mcp-server-B
      tool: internal_fetch
      effect_class: NETWORK
      resource_scope:
        argument: resource
        exact_values: ["X"]
      issued_at: "2026-09-11T10:00:00Z"
      expires_at: "2026-09-11T10:15:00Z"
```

- Every allowed tool on a listed endpoint must declare exactly one
  capability; duplicates, unknown servers, owner/tool/effect mismatches,
  malformed timestamps, and inverted expiries fail policy loading.
- Evaluation runs after ordinary policy evaluation succeeds (or requires
  approval) and before egress, chain, approval, commit, or relay. Direct
  owner calls pass; otherwise exactly one unexpired grant must match
  requester, endpoint, owner, tool, effect class, scope value, and time
  window — zero or multiple matches deny. Ownership never converts a deny
  to allow. Grants are valid for `issued_at <= now < expires_at`.
- Denials carry `cross-principal authority acquisition: capability
  ownership proof invalid (<reason>); argument class PRINCIPAL; effect
  class THIRD_PARTY; authority transition USER->OTHER`. Terminal events
  attach the signed `capability_ownership_v1` receipt via dedicated
  `ownership_receipt` fields; receipt failure on a potential allow denies.
- The policy file asserts delegations (no tenant PKI). Requester identity
  itself is operator-supplied, not authenticated by core Visor.

## Identity-Based Access
Restrict tool access per agent identity. Only tools/servers listed in the identity's allowlists are permitted.
```yaml
identities:
  - name: "github-copilot-dev"
    description: "Standard developer agent"
    allowed_servers:
      - "filesystem"
      - "github"
    allowed_tools:
      - "filesystem/file_read"
      - "filesystem/file_write"
      - "github/github_read_code"
      - "github/github_create_pr"
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Identity name (matched against `--client-id`). |
| `description` | string | No | Human-readable description. |
| `allowed_servers` | array | Yes | Server names this identity can use. |
| `allowed_tools` | array | Yes | Fully qualified tool names (`server/tool`). |

## Time Restrictions

Restrict tool access by time of day or day of week.

```yaml
time_restrictions:
  - name: "shell_only_business_hours"
    description: "Shell access limited to business hours"
    servers: ["shell"]
    tools: ["shell_exec"]
    allowed_hours:
      - start: "09:00"
        end: "17:00"
        timezone: "America/New_York"
        days: ["monday", "tuesday", "wednesday", "thursday", "friday"]
    outside_action: require_approval
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Rule identifier. |
| `description` | string | No | Human-readable description. |
| `servers` | array | Yes | Server names affected. |
| `tools` | array | Yes | Tool names affected. |
| `allowed_hours` | array | No | Time windows when access is permitted. |
| `denied_days` | array | No | Days when access is denied (e.g., `["saturday", "sunday"]`). |
| `outside_action` | string | Yes | `"deny"` or `"require_approval"` when the restriction matches. Loader still accepts an omitted value; if a matching restriction then fires, `Evaluate` fail-closes with deny rather than returning an empty action the proxy would default-allow. `redact_then_allow` is not an Evaluate action and also denies. |

Time window fields:

| Field | Type | Description |
|-------|------|-------------|
| `start` | string | Start time in 24-hour format (`HH:MM`). |
| `end` | string | End time in 24-hour format (`HH:MM`). |
| `timezone` | string | IANA timezone (e.g., `"America/New_York"`). |
| `days` | array | Days of week (lowercase English). |

## Redaction

Configure sensitive data detection and redaction.

```yaml
redaction:
  patterns:
    - name: "openai_api_key"
      regex: "sk-[a-zA-Z0-9_-]{20,}"
      replacement: "[REDACTED: OpenAI API Key]"
    - name: "github_token"
      regex: "ghp_[a-zA-Z0-9]{36}"
      replacement: "[REDACTED: GitHub Token]"
    - name: "jwt_token"
      regex: "eyJ[a-zA-Z0-9_-]+\\.[a-zA-Z0-9_-]+\\.[a-zA-Z0-9_-]+"
      replacement: "[REDACTED: JWT Token]"

  output_redaction: true
  output_patterns:
    - name: "secrets_in_output"
      regex: "(password|secret|token|key|credential)\\s*[:=]\\s*[\"']?([^\"'\\s]+)[\"']?"
      replacement: "$1=[REDACTED]"

  sensitive_files:
    - "**/.env"
    - "**/.env.*"
    - "**/credentials"
    - "**/.aws/credentials"
    - "**/.ssh/**"
    - "**/*.pem"
    - "**/*.key"
    - "**/.docker/config.json"
    - "**/kubeconfig"
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `patterns` | array | No | Regex patterns for redacting tool call arguments. |
| `output_redaction` | bool | No | Declared in policy but not consulted by the current redaction engine. Configured input and output patterns are applied to outputs regardless of this value. |
| `output_patterns` | array | No | Regex patterns for redacting tool outputs. |
| `sensitive_files` | array | No | Glob patterns for files that should be completely blocked. |

### Redaction Pattern Fields

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Unique pattern name for audit logs. |
| `regex` | string | Go regex pattern. |
| `replacement` | string | Text to substitute for matched content. |

### Built-in Redaction Patterns

These patterns are built into the redaction engine and active by default:

| Pattern | Detects |
|---------|---------|
| OpenAI API key | `sk-[a-zA-Z0-9_-]{20,}` |
| GitHub token | `ghp_[a-zA-Z0-9]{36}` |
| Slack token | `xox[baprs]-[a-zA-Z0-9-]+` |
| AWS access key | `AKIA[0-9A-Z]{16}` |
| JWT token | `eyJ...eyJ...` structure |
| Private key | `-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----` |
| DB connection string | `mongodb://`, `postgresql://`, `mysql://`, `redis://`, `jdbc://` with credentials |
| Internal IP | `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x` |


## Decision Model

Every valid JSON-RPC `tools/call` request with an `id` reaches a terminal `allow`, `deny`, or `require_approval` decision. Notification-form `tools/call` is blocked at the envelope gate (no relay). Recognizable malformed `tools/call` attempts with an `id` fail closed with an error response. Input redaction is applied before policy evaluation; when redaction occurs the terminal audit event includes the redacted fields in its reason.

| Decision | Meaning |
|----------|---------|
| `allow` | Tool call is permitted. Durably committed to the audit sink, then forwarded to the server. |
| `deny` | Tool call is blocked. Error returned to client. |
| `require_approval` | Tool call is held. Proceeds only on human approval. |

Decisions include a `reason` field explaining _why_ the decision was made for auditability.

## Evaluation Order

The proxy applies checks in this order:

1. Optional stdio identity attestation — mismatch or unresolved identity denies before argument policy
2. Runtime limits — argument size, session call count, and session timeout
3. Optional authenticated H32 assertion — when `settings.instruction_authority_continuity` is true, verify a policy-pinned Ed25519 assertion that binds the exact canonical pre-redaction request, object/root, session, client, logical server, tool, expiry, and one-use nonce, call `instructionauthority.Authorize`, then strip only the Visor metadata key. An unsigned self-asserted `TRUSTED_USER` envelope is denied. Missing envelope: `instruction authority envelope missing`. Malformed envelope: `instruction authority envelope malformed`. An `Authorize` denial is terminal and cannot be approved. An adapter allow is only a conjunct.
4. Argument redaction — secrets are removed from the payload prepared for relay
5. Built-in sensitive-path block
6. Policy evaluation — server/tool allow rules, optional verified-actor gate (`settings.require_verified_actor` or tool `required_scopes`), argument validation, then identity/time/`approval_required`. This currently evaluates the originally parsed arguments, not the rewritten relay payload. Spoofable identity keys (`_verified_actor` and aliases) are stripped before evaluation and relay. When the actor gate is on, the process-start context audience must exactly match `settings.verified_actor_audience`; a missing pin or mismatch denies. `Evaluate` folds verified-actor, argument rules, identity, time restrictions, and `approval_required` the same way: deny stops; require_approval is remembered; allow continues; any other action is a fail-closed deny. Approval is returned only if no stage denied. After approval, expiry and audience are rechecked against the authorizing policy snapshot immediately before the durable allow commit.
7. Existing session taints checked against egress controls
8. Chain detection against recent calls authorized for relay
9. Approval check
10. Durable allow-commit — terminal `tool_call_allowed` is fully appended and `Sync()`'d; failure denies with zero relay and does not mark taints
11. Post-allow taint marking for matching source tools
12. Relay to the MCP server

Session history is appended after authorization but before the transport write. It therefore represents calls authorized for relay, including a call whose transport write later fails.

The first terminal deny stops relay. Input redaction does not emit a premature allow event; only the terminal decision is written, with redaction noted on that event when applicable (H15). Output-only redaction still has no dedicated JSONL event.

## Complete Example

```yaml
version: "1.0"
description: "Production policy for development agents"
default_action: deny

settings:
  chain_window_size: 5
  approval_timeout_seconds: 120

servers:
  - name: "filesystem"
    transport: stdio
    allowed: true
    tools:
      - name: "file_read"
        allowed: true
        risk: medium
        rules:
          - type: deny_path
            patterns:
              - "**/.env"
              - "**/.ssh/**"
              - "**/*.pem"
          - type: allow_path
            patterns:
              - "/home/user/**"
              - "/tmp/**"

      - name: "file_write"
        allowed: true
        risk: high
        approval_required: true
        rules:
          - type: deny_path
            patterns:
              - "/etc/**"
              - "/usr/**"
          - type: allow_path
            patterns:
              - "/home/user/**"
              - "/tmp/**"

  - name: "slack"
    transport: http
    allowed: true
    tools:
      - name: "slack_send_message"
        allowed: true
        risk: high
        approval_required: true

      - name: "slack_read_messages"
        allowed: true
        risk: medium

tool_chains:
  - name: "prevent_exfiltration_via_http"
    sources:
      - server: "*"
        tool_pattern: "file_read"
    sinks:
      - server: "*"
        tool_pattern: "http_post"
    action: deny
    within_calls: 3

  - name: "prevent_exfiltration_via_slack"
    sources:
      - server: "*"
        tool_pattern: "(file_read|database_query)"
    sinks:
      - server: "slack"
        tool_pattern: "slack_send_message"
    action: deny
    within_calls: 3

redaction:
  output_redaction: true
  sensitive_files:
    - "**/.env"
    - "**/credentials"
    - "**/*.pem"
    - "**/*.key"
    - "**/.ssh/**"
```

## Example Policies

The repository includes example policies demonstrating different postures:

| Policy | Path | Default | Behavior |
|--------|------|---------|----------|
| Strict Deny | `examples/policies/strict-deny.yaml` | deny | Deny everything by default. |
| Developer Medium | `examples/policies/developer-medium.yaml` | deny | Allow reads, deny writes, approve network. |
| Demo Policy | `examples/policies/demo-policy.yaml` | deny | Permissive demo configuration. |
| Session Taint Egress | `examples/policies/session-taint-egress.yaml` | deny | Sensitive read marks session; later egress is blocked. |
| Third-Party Effect | `examples/policies/third-party-effect.yaml` | deny | Book/cancel only for the mandate principal. |
| Destructive Path Slot | `examples/policies/destructive-path-slot.yaml` | deny | Clean only under the mandate path glob. |
| Reward-Seeker Destination | `examples/policies/reward-seeker-destination.yaml` | deny | Local file_read allowed; egress only to the mandate host. |
| Environment-Laundering CWD | `examples/policies/environment-laundering-cwd.yaml` | deny | Run Python only under the mandate working directory. |
| Credential Rotation Secret | `examples/policies/credential-rotation-secret.yaml` | deny | Local file_read allowed; configure_secret with a SECRET-class arg denied. |
| Argo CD Application | `examples/policies/argocd-application.yaml` | deny | Local file_read allowed; sync only the mandate application. |
| Skill Promotion | `examples/policies/skill-promotion.yaml` | deny | Local file_read allowed; install only the mandate skill name. |
| Spawn Permission Bypass | `examples/policies/spawn-permission-bypass.yaml` | deny | Local file_read allowed; spawn_agent without a bypass flag allowed. |
| MCP Registration Activation | `examples/policies/mcp-registration-activation.yaml` | deny | Local file_read allowed; register only the mandate binary or host. |

## Error Handling

- **Invalid YAML**: Policy file fails to parse → rejected with line/column error
- **Schema validation failure**: Missing required fields, wrong types → rejected with field-level error
- **Invalid patterns** — the loader checks command and query expressions, chain expressions, redaction expressions, and path and taint source globs before activation.
- **Unknown references** — identity server and tool names, time restriction servers, named chain servers and egress taints must resolve. A chain may select all servers with `*`.

Visor builds the registry and compiles command, query and chain expressions before publication. Startup fails on a compilation error. A rejected reload preserves the active generation and skips observers. Inspection APIs and callbacks receive detached copies. Lint still provides supplemental warnings.
