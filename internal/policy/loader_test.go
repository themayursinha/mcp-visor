package policy_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/themayursinha/mcp-visor/internal/policy"
)

func TestLoadRejectsAmbiguousPolicy(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"top level", "default_acton: deny", "default_acton"},
		{"setting", "settings: {require_verified_actorr: true}", "require_verified_actorr"},
		{"tool", "servers: [{name: demo, allowed: true, tools: [{name: read, allowed: true, required_scope: [read]}]}]", "required_scope"},
		{"second document", "default_action: allow\n---\ndefault_action: deny", "one YAML document"},
		{"malformed trailing document", "default_action: allow\n---\n[", "parse policy"},
		{"empty", "# no active policy", "parse policy"},
		{"null", "null", "parse policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := policy.Load([]byte(tc.input))
			if p != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want rejection mentioning %q, got %v", tc.want, err)
			}
		})
	}
}

func TestLoadExamplePolicies(t *testing.T) {
	for _, pattern := range []string{"../../examples/policies/*.yaml", "../../examples/policies/interop/*.yaml"} {
		paths, err := filepath.Glob(pattern)
		if err != nil || len(paths) == 0 {
			t.Fatalf("finding %s: %v", pattern, err)
		}
		for _, path := range paths {
			if _, err := policy.LoadFile(path); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
	}
}
