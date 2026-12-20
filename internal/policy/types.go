package policy

import "github.com/themayursinha/mcp-visor/internal/lineage"

type Action string

const (
	ActionAllow           Action = "allow"
	ActionDeny            Action = "deny"
	ActionRequireApproval Action = "require_approval"
	ActionRedactThenAllow Action = "redact_then_allow"
)

type RiskLevel string

const (
	RiskCritical RiskLevel = "critical"
	RiskHigh     RiskLevel = "high"
	RiskMedium   RiskLevel = "medium"
	RiskLow      RiskLevel = "low"
	RiskUnknown  RiskLevel = "unknown"
)

type Policy struct {
	Version          string              `yaml:"version"`
	Description      string              `yaml:"description"`
	DefaultAction    Action              `yaml:"default_action"`
	Settings         Settings            `yaml:"settings"`
	Servers          []Server            `yaml:"servers"`
	ToolChains       []ChainRule         `yaml:"tool_chains"`
	Taints           []TaintRule         `yaml:"taints"`
	EgressControls   []EgressControlRule `yaml:"egress_controls"`
	Identities       []Identity          `yaml:"identities"`
	TimeRestrictions []TimeRestriction   `yaml:"time_restrictions"`
	Redaction        RedactionConfig     `yaml:"redaction"`
	// CapabilityOwnership binds logical servers to owner principals plus
	// exact delegation grants. Nil (absent) disables ownership proofs with
	// zero behavioral delta.
	CapabilityOwnership *CapabilityOwnership `yaml:"capability_ownership,omitempty"`
	Identity            *IdentitySection     `yaml:"identity,omitempty" json:"Identity,omitempty"`
	Trajectories        []lineage.Trajectory `yaml:"trajectories,omitempty" json:"Trajectories,omitempty"`
}

// IdentitySection is the opt-in agent-identity lineage registry (version 1).
type IdentitySection struct {
	Version int                      `yaml:"version"`
	Agents  []lineage.AgentIdentity  `yaml:"agents"`
	Grants  []lineage.AuthorityGrant `yaml:"grants"`
}

type Settings struct {
	MaxArgumentSizeBytes int `yaml:"max_argument_size_bytes"`
	MaxOutputSizeBytes   int `yaml:"max_output_size_bytes"`
	SessionMaxTools      int `yaml:"session_max_tools"`
	SessionTimeoutSecs   int `yaml:"session_timeout_seconds"`
	ApprovalTimeoutSecs  int `yaml:"approval_timeout_seconds"`
	// MaxSpawnDepth caps authorized delegation relays per session for tools
	// marked delegates. Zero (default, never defaulted) disables enforcement.
	MaxSpawnDepth   int    `yaml:"max_spawn_depth"`
	ChainWindowSize int    `yaml:"chain_window_size"`
	LogLevel        string `yaml:"log_level"`
	// CapabilityEval opts the session into the capability accounting evaluator (default false = no-op evaluator, zero behavioral delta).
	CapabilityEval bool `yaml:"capability_accounting"`
	// InstructionAuthorityContinuity opts tools/call into the H32 instruction-authority gate.
	// False is the default and preserves the legacy path with a nil gate.
	InstructionAuthorityContinuity bool `yaml:"instruction_authority_continuity"`
	// InstructionAuthorityEd25519PublicKeys maps assertion key IDs to
	// unpadded base64url Ed25519 public keys. Private keys never enter Visor.
	InstructionAuthorityEd25519PublicKeys map[string]string `yaml:"instruction_authority_ed25519_public_keys,omitempty"`
	// RequireVerifiedActor fails closed when process-start VerifiedActorContext
	// is missing, expired, or structurally invalid. Default false keeps
	// standalone --client-id deployments unchanged. omitempty so identity-less
	// policy JSON bytes stay exact.
	RequireVerifiedActor bool `yaml:"require_verified_actor" json:"RequireVerifiedActor,omitempty"`
	// VerifiedActorAudience is the exact audience a process-start
	// VerifiedActorContext must carry when the verified-actor gate is on.
	// Empty means the pin is absent; actor-gated calls then fail closed.
	VerifiedActorAudience string `yaml:"verified_actor_audience" json:"VerifiedActorAudience,omitempty"`
}

type Server struct {
	Name      string `yaml:"name"`
	Transport string `yaml:"transport"`
	Allowed   bool   `yaml:"allowed"`
	// AllowedDestinations and DeniedDestinations are accepted only when empty
	// or omitted. A non-empty list fails policy load. Destination control is
	// the tool rule allow_destination.
	AllowedDestinations []string           `yaml:"allowed_destinations"`
	DeniedDestinations  []string           `yaml:"denied_destinations"`
	WorkspaceRoot       string             `yaml:"workspace_root,omitempty"`
	Attestation         *ServerAttestation `yaml:"attestation,omitempty"`
	Tools               []ToolRule         `yaml:"tools"`
}

// ServerAttestation pins an out-of-band identity claim for a logical server.
// For this slice only kind "stdio_invocation_sha256_v1" is supported: the
// digest is a versioned SHA-256 of the canonical framed serialization of the
// launched stdio invocation (resolved launcher executable, every literal argv
// value in order, and only declared entry payload contents) and is never
// derived from MCP metadata. The v1 suffix is part of the contract: future
// serialization changes use a new kind rather than silently reinterpreting
// existing pins.
//
// EntryArgPositions declares which ServerArgs entries (zero-based, excluding
// the executable) select local entry payload files whose resolved regular-file
// content is part of the digest. Omitted or empty means launcher + literal
// argv only: undeclared file-valued args (logs, databases, datasets, output
// paths) are never opened or hashed.
type ServerAttestation struct {
	Kind              string `yaml:"kind"`
	Digest            string `yaml:"digest"`
	EntryArgPositions []int  `yaml:"entry_arg_positions,omitempty"`
}

type ToolRule struct {
	Name             string    `yaml:"name"`
	Allowed          bool      `yaml:"allowed"`
	Risk             RiskLevel `yaml:"risk"`
	ApprovalRequired bool      `yaml:"approval_required"`
	// Delegates marks tools that spawn delegated sub-agents. Authorized
	// relays of such tools consume the session delegation budget enforced
	// by settings.max_spawn_depth. Default false: unknown tools never count.
	Delegates bool      `yaml:"delegates"`
	Rules     []ArgRule `yaml:"rules"`
	// RequiredScopes are exact VerifiedActorContext scope strings that must
	// all be present. Non-empty implies the verified-actor gate even when
	// settings.require_verified_actor is false. omitempty preserves legacy
	// identity-less JSON.
	RequiredScopes []string `yaml:"required_scopes,omitempty" json:"RequiredScopes,omitempty"`
}

type ArgRule struct {
	Type     string   `yaml:"type"`
	Patterns []string `yaml:"patterns"`
	Keywords []string `yaml:"keywords"`
	Bytes    int      `yaml:"bytes"`
	Rows     int      `yaml:"rows"`
	Count    int      `yaml:"count"`
	Domains  []string `yaml:"domains"`
	Repos    []string `yaml:"repos"`
	Days     []string `yaml:"days"`
	Start    string   `yaml:"start"`
	End      string   `yaml:"end"`
	Timezone string   `yaml:"timezone"`
}

type ChainRule struct {
	Name        string       `yaml:"name"`
	Description string       `yaml:"description"`
	Sources     []ChainMatch `yaml:"sources"`
	Sinks       []ChainMatch `yaml:"sinks"`
	Action      Action       `yaml:"action"`
	WithinCalls int          `yaml:"within_calls"`
}

type ChainMatch struct {
	Server      string `yaml:"server"`
	ToolPattern string `yaml:"tool_pattern"`
}

type TaintRule struct {
	Name           string   `yaml:"name"`
	Description    string   `yaml:"description"`
	SourceServers  []string `yaml:"source_servers"`
	SourceTools    []string `yaml:"source_tools"`
	SourcePatterns []string `yaml:"source_patterns"`
}

type EgressControlRule struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	WhenTainted string   `yaml:"when_tainted"`
	SinkServers []string `yaml:"sink_servers"`
	SinkTools   []string `yaml:"sink_tools"`
	Action      Action   `yaml:"action"`
	Reason      string   `yaml:"reason"`
}

type Identity struct {
	Name           string   `yaml:"name"`
	Description    string   `yaml:"description"`
	AllowedServers []string `yaml:"allowed_servers"`
	AllowedTools   []string `yaml:"allowed_tools"`
}

type TimeRestriction struct {
	Name          string       `yaml:"name"`
	Description   string       `yaml:"description"`
	Servers       []string     `yaml:"servers"`
	Tools         []string     `yaml:"tools"`
	AllowedHours  []TimeWindow `yaml:"allowed_hours"`
	DeniedDays    []string     `yaml:"denied_days"`
	OutsideAction Action       `yaml:"outside_action"`
}

type TimeWindow struct {
	Start    string   `yaml:"start"`
	End      string   `yaml:"end"`
	Timezone string   `yaml:"timezone"`
	Days     []string `yaml:"days"`
}

type RedactionConfig struct {
	Patterns        []RedactionPattern `yaml:"patterns"`
	OutputRedaction bool               `yaml:"output_redaction"`
	OutputPatterns  []RedactionPattern `yaml:"output_patterns"`
	SensitiveFiles  []string           `yaml:"sensitive_files"`
}

type RedactionPattern struct {
	Name        string `yaml:"name"`
	Regex       string `yaml:"regex"`
	Replacement string `yaml:"replacement"`
}

type Decision struct {
	Action  Action
	Reason  string
	Lineage *lineage.Evidence
}
