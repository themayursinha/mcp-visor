package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/themayursinha/mcp-visor/internal/mcp"
	"github.com/themayursinha/mcp-visor/internal/policy"
)

func TestInvalidPolicySemantics(t *testing.T) {
	const prefix = "servers: [{name: fs, allowed: true, tools: [{name: read, allowed: true}]}]\n"
	const rule = "servers: [{name: fs, tools: [{name: read, rules: ["
	for _, tc := range []struct{ name, input, want string }{
		{"unknown rule", rule + "{type: deny_command_pattern_composite}]}]}]", "unsupported rule"},
		{"command", rule + "{type: deny_command_pattern, patterns: ['[']}]}]}]", "deny_command_pattern"},
		{"query", rule + "{type: allow_query_pattern, patterns: ['(']}]}]}]", "allow_query_pattern"},
		{"glob", rule + "{type: deny_path, patterns: ['[']}]}]}]", "deny_path"},
		{"chain", prefix + "tool_chains: [{name: move, sources: [{server: fs, tool_pattern: '['}], sinks: [{server: fs, tool_pattern: read}]}]", "invalid tool_pattern"},
		{"server", prefix + "identities: [{name: agent, allowed_servers: [typo]}]", "unknown server"},
		{"tool", prefix + "identities: [{name: agent, allowed_servers: [fs], allowed_tools: [fs/typo]}]", "unknown tool"},
		{"time server", prefix + "time_restrictions: [{name: work, servers: [typo], tools: [read]}]", "unknown server"},
		{"day", prefix + "time_restrictions: [{name: work, servers: [fs], tools: [read], denied_days: [not-a-real-day]}]", "invalid day"},
		{"time zone", prefix + "time_restrictions: [{name: work, servers: [fs], tools: [read], allowed_hours: [{start: '09:00', end: '17:00', timezone: 'Bad/Zone'}]}]", "time restriction"},
		{"egress", prefix + "egress_controls: [{name: block, when_tainted: missing, sink_tools: [read], action: deny}]", "unknown taint"},
		{"redaction", "redaction: {output_patterns: [{name: broken, regex: '['}]}", "invalid regex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := policy.Load([]byte(tc.input)); got != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestCompiledPolicyOwnsItsInputs(t *testing.T) {
	p, err := policy.Load([]byte(environmentLaunderingPolicy))
	if err != nil {
		t.Fatal(err)
	}
	e := policy.NewEngine(p)
	change := func(q *policy.Policy) { q.Servers[0].Tools[1].Rules[0].Patterns[0] = "/other" }
	check := func() {
		t.Helper()
		if got := evalWorkspaceTool(e, "run_python", map[string]any{"cwd": "/other"}); got.Action != policy.ActionDeny {
			t.Fatal("mutation reached active policy")
		}
	}
	change(p)
	change(e.Policy())
	change(e.Registry().Policy())
	check()
	e.OnReload(change)
	next := e.Policy()
	e.Reload(next)
	change(next)
	check()
	next.Servers[0].Tools[1].Rules[0].Type = "typo"
	e.Reload(next)
	check()
	if got := evalWorkspaceTool(e, "run_python", map[string]any{"cwd": "/workspace/safe"}); got.Action != policy.ActionAllow {
		t.Fatal("rejected reload lost the previous policy")
	}
}

func TestInvalidCompiledReloadDoesNotPublish(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(environmentLaunderingPolicy), 0600); err != nil {
		t.Fatal(err)
	}
	w, err := policy.NewWatcher(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	e := policy.NewEngineWithWatcher(w)
	w.OnReload(func(*policy.Policy) { t.Error("observer called for rejected generation") })
	snapshot, registry := w.Current()
	snapshot.DefaultAction = policy.ActionAllow
	tool, _ := registry.Tool("workspace", "run_python")
	tool.Rules = nil
	if err := os.WriteFile(path, []byte("default_action: allow\nredaction: {patterns: [{regex: '['}]}"), 0600); err != nil {
		t.Fatal(err)
	}
	w.Reload()
	if got := evalWorkspaceTool(e, "run_python", map[string]any{"cwd": "/other"}); got.Action != policy.ActionDeny || e.Policy().DefaultAction != policy.ActionDeny {
		t.Fatal("active generation changed")
	}
}

func TestConcurrentPolicyActivation(t *testing.T) {
	a := policy.DefaultPolicy()
	b := policy.DefaultPolicy()
	b.DefaultAction = policy.ActionAllow
	b.Servers = []policy.Server{{Name: "blocked", Allowed: false, Tools: []policy.ToolRule{{Name: "read", Allowed: true}}}}
	a.Servers = []policy.Server{{Name: "blocked", Allowed: true}}
	e := policy.NewEngine(a)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			e.Reload(b)
			e.Reload(a)
		}
	})
	for range 1000 {
		if got := e.Evaluate("blocked", mcp.ToolsCallRequest{Name: "read"}); got.Action != policy.ActionDeny {
			t.Error("observed mixed generations")
			break
		}
	}
	wg.Wait()
}
