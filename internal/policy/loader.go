package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

// serverAttestationDigestRe validates the pinned stdio invocation digest.
var serverAttestationDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var instructionAuthorityKeyIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func LoadFile(path string) (*Policy, error) {
	c, err := loadCompiledFile(path)
	if err != nil {
		return nil, err
	}
	return c.policy, nil
}

func loadCompiledFile(path string) (*compiledPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file: %w", err)
	}
	return decodePolicy(data)
}

func Load(data []byte) (*Policy, error) {
	c, err := decodePolicy(data)
	if err != nil {
		return nil, err
	}
	return c.policy, nil
}

func decodePolicy(data []byte) (*compiledPolicy, error) {
	policy := DefaultPolicy()
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&policy); err == io.EOF {
		return nil, fmt.Errorf("parse policy: empty policy file")
	} else if err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if policy == nil {
		return nil, fmt.Errorf("parse policy: expected a YAML mapping")
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("parse policy: expected exactly one YAML document")
		}
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	c, err := compile(policy)
	if err != nil {
		return nil, fmt.Errorf("validate policy: %w", err)
	}
	return c, nil
}

func DefaultPolicy() *Policy {
	return &Policy{
		Version:       "1.0",
		DefaultAction: ActionDeny,
		Settings: Settings{
			MaxArgumentSizeBytes: 1048576,
			MaxOutputSizeBytes:   10485760,
			SessionMaxTools:      100,
			SessionTimeoutSecs:   3600,
			ApprovalTimeoutSecs:  300,
			ChainWindowSize:      10,
			LogLevel:             "info",
		},
		Redaction: RedactionConfig{
			OutputRedaction: true,
			Patterns:        DefaultRedactionPatterns(),
			OutputPatterns:  DefaultOutputRedactionPatterns(),
			SensitiveFiles: []string{
				"**/.env", "**/.env.*",
				"**/credentials", "**/secrets",
				"**/.aws/credentials", "**/.ssh/**",
				"**/.docker/config.json", "**/kubeconfig",
				"**/.npmrc", "**/*.pem", "**/*.key",
			},
		},
	}
}

func DefaultRedactionPatterns() []RedactionPattern {
	return []RedactionPattern{
		{Name: "openai_api_key", Regex: `sk-[a-zA-Z0-9_-]{20,}`, Replacement: "[REDACTED: OpenAI API Key]"},
		{Name: "github_token", Regex: `ghp_[a-zA-Z0-9]{36}`, Replacement: "[REDACTED: GitHub Token]"},
		{Name: "slack_token", Regex: `xox[baprs]-[a-zA-Z0-9-]+`, Replacement: "[REDACTED: Slack Token]"},
		{Name: "aws_key", Regex: `AKIA[0-9A-Z]{16}`, Replacement: "[REDACTED: AWS Access Key]"},
		{Name: "jwt_token", Regex: `eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+`, Replacement: "[REDACTED: JWT]"},
		{Name: "private_key", Regex: `-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----`, Replacement: "[REDACTED: Private Key]"},
		{Name: "connection_string", Regex: `(mongodb|postgresql|mysql|redis|jdbc)://[^:]+:[^@]+@[^\s]+`, Replacement: "[REDACTED: Connection String]"},
		{Name: "internal_ip", Regex: `(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})`, Replacement: "[REDACTED: Internal IP]"},
	}
}

func DefaultOutputRedactionPatterns() []RedactionPattern {
	return []RedactionPattern{
		{Name: "secrets_in_output", Regex: `(password|secret|token|key|credential)\s*[:=]\s*["']?([^"'\s]+)["']?`, Replacement: "$1=[REDACTED]"},
	}
}

func (p *Policy) validateSchema() error {
	if p.Version == "" {
		return fmt.Errorf("policy version is required")
	}
	if p.DefaultAction != ActionAllow && p.DefaultAction != ActionDeny {
		return fmt.Errorf("default_action must be 'allow' or 'deny', got '%s'", p.DefaultAction)
	}

	seenServers := make(map[string]bool)
	for i, srv := range p.Servers {
		if srv.Name == "" {
			return fmt.Errorf("server at index %d: name is required", i)
		}
		if seenServers[srv.Name] {
			return fmt.Errorf("duplicate server: %s", srv.Name)
		}
		seenServers[srv.Name] = true

		if len(srv.AllowedDestinations) > 0 {
			return fmt.Errorf("server %s: allowed_destinations is not supported; use tool rule allow_destination", srv.Name)
		}
		if len(srv.DeniedDestinations) > 0 {
			return fmt.Errorf("server %s: denied_destinations is not supported; use tool rule allow_destination", srv.Name)
		}

		if srv.Attestation != nil {
			if srv.Attestation.Kind != "stdio_invocation_sha256_v1" {
				return fmt.Errorf("server %s: unsupported attestation kind '%s' (supported: stdio_invocation_sha256_v1)", srv.Name, srv.Attestation.Kind)
			}
			if !serverAttestationDigestRe.MatchString(srv.Attestation.Digest) {
				return fmt.Errorf("server %s: attestation digest must match sha256:<64 lowercase hex>", srv.Name)
			}
			seenPos := make(map[int]bool)
			for _, pos := range srv.Attestation.EntryArgPositions {
				if pos < 0 {
					return fmt.Errorf("server %s: attestation entry_arg_positions must be non-negative, got %d", srv.Name, pos)
				}
				if seenPos[pos] {
					return fmt.Errorf("server %s: duplicate attestation entry_arg_positions %d", srv.Name, pos)
				}
				seenPos[pos] = true
			}
		}

		seenTools := make(map[string]bool)
		for j, tool := range srv.Tools {
			if tool.Name == "" {
				return fmt.Errorf("server %s, tool index %d: name is required", srv.Name, j)
			}
			if seenTools[tool.Name] {
				return fmt.Errorf("server %s: duplicate tool: %s", srv.Name, tool.Name)
			}
			seenTools[tool.Name] = true

			if tool.Risk != "" {
				switch tool.Risk {
				case RiskCritical, RiskHigh, RiskMedium, RiskLow, RiskUnknown:
				default:
					return fmt.Errorf("server %s, tool %s: invalid risk level '%s'", srv.Name, tool.Name, tool.Risk)
				}
			}
		}
	}

	for i, chain := range p.ToolChains {
		if chain.Name == "" {
			return fmt.Errorf("chain rule at index %d: name is required", i)
		}
		if len(chain.Sources) == 0 {
			return fmt.Errorf("chain rule %s: at least one source is required", chain.Name)
		}
		if len(chain.Sinks) == 0 {
			return fmt.Errorf("chain rule %s: at least one sink is required", chain.Name)
		}
	}

	for i, taint := range p.Taints {
		if taint.Name == "" {
			return fmt.Errorf("taint rule at index %d: name is required", i)
		}
		if len(taint.SourceTools) == 0 {
			return fmt.Errorf("taint rule %s: at least one source tool is required", taint.Name)
		}
	}

	for i, control := range p.EgressControls {
		if control.Name == "" {
			return fmt.Errorf("egress control at index %d: name is required", i)
		}
		if control.WhenTainted == "" {
			return fmt.Errorf("egress control %s: when_tainted is required", control.Name)
		}
		if len(control.SinkTools) == 0 {
			return fmt.Errorf("egress control %s: at least one sink tool is required", control.Name)
		}
		if control.Action != ActionDeny && control.Action != ActionRequireApproval {
			return fmt.Errorf("egress control %s: action must be 'deny' or 'require_approval', got '%s'", control.Name, control.Action)
		}
	}

	if err := p.CapabilityOwnership.Validate(p); err != nil {
		return err
	}
	if err := p.validateInstructionAuthorityKeys(); err != nil {
		return err
	}
	if err := p.validateLineage(); err != nil {
		return err
	}

	return nil
}

func (p *Policy) validateInstructionAuthorityKeys() error {
	keys := p.Settings.InstructionAuthorityEd25519PublicKeys
	if p.Settings.InstructionAuthorityContinuity && len(keys) == 0 {
		return fmt.Errorf("settings.instruction_authority_ed25519_public_keys: at least one key is required when instruction_authority_continuity is true")
	}
	for id, enc := range keys {
		if !instructionAuthorityKeyIDRe.MatchString(id) {
			return fmt.Errorf("settings.instruction_authority_ed25519_public_keys: invalid key id %q", id)
		}
		b, err := base64.RawURLEncoding.DecodeString(enc)
		if err != nil || len(b) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(b) != enc {
			return fmt.Errorf("settings.instruction_authority_ed25519_public_keys[%q]: must be canonical unpadded base64url for a 32-byte Ed25519 public key", id)
		}
	}
	return nil
}

func (p *Policy) SetDefaults() {
	if p.DefaultAction == "" {
		p.DefaultAction = ActionDeny
	}
	if p.Settings.MaxArgumentSizeBytes == 0 {
		p.Settings.MaxArgumentSizeBytes = 1048576
	}
	if p.Settings.MaxOutputSizeBytes == 0 {
		p.Settings.MaxOutputSizeBytes = 10485760
	}
	if p.Settings.SessionMaxTools == 0 {
		p.Settings.SessionMaxTools = 100
	}
	if p.Settings.SessionTimeoutSecs == 0 {
		p.Settings.SessionTimeoutSecs = 3600
	}
	if p.Settings.ApprovalTimeoutSecs == 0 {
		p.Settings.ApprovalTimeoutSecs = 300
	}
	if p.Settings.ChainWindowSize == 0 {
		p.Settings.ChainWindowSize = 10
	}
	if p.Settings.LogLevel == "" {
		p.Settings.LogLevel = "info"
	}
}
