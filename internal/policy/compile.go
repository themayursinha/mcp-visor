package policy

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// A generation owns both the rule inputs and the indexes built from them.
// Only package-private evaluation paths may borrow its data.
type compiledPolicy struct {
	policy   *Policy
	registry *Registry
	patterns map[string]*regexp.Regexp
}

func (p *Policy) Validate() error {
	_, err := compile(p)
	return err
}

func compile(p *Policy) (*compiledPolicy, error) {
	if err := p.validateSchema(); err != nil {
		return nil, err
	}
	c := &compiledPolicy{policy: p, registry: NewRegistry(p), patterns: make(map[string]*regexp.Regexp)}
	if err := c.validateReferences(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *compiledPolicy) addRegex(expr string) error {
	if c.patterns[expr] != nil {
		return nil
	}
	re, err := regexp.Compile(expr)
	if err == nil {
		c.patterns[expr] = re
	}
	return err
}

func checkPathPattern(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("empty glob")
	}
	if strings.Contains(pattern, "**") {
		_, err := regexp.Compile(globToRegexString(pattern))
		return err
	}
	_, err := filepath.Match(pattern, "")
	return err
}

func (c *compiledPolicy) checkRulePattern(kind, pattern string) error {
	switch kind {
	case "allow_command_pattern", "deny_command_pattern", "allow_query_pattern", "deny_query_pattern":
		if pattern == "" {
			return fmt.Errorf("empty regex")
		}
		return c.addRegex("(?i)" + pattern)
	case "allow_path", "deny_path", "allow_path_slot", "allow_working_directory":
		return checkPathPattern(pattern)
	}
	return nil
}

func (c *compiledPolicy) validateReferences() error {
	p := c.policy
	qualified := make(map[string]bool)
	for _, s := range p.Servers {
		for _, t := range s.Tools {
			qualified[s.Name+"/"+t.Name] = true
			for i, r := range t.Rules {
				if !knownRuleTypes[r.Type] {
					return fmt.Errorf("server %s, tool %s, rule %d: unsupported rule type %q", s.Name, t.Name, i, r.Type)
				}
				switch r.Type {
				case "allow_command_pattern", "deny_command_pattern", "allow_query_pattern", "deny_query_pattern", "allow_path", "deny_path":
					if len(r.Patterns) == 0 {
						return fmt.Errorf("server %s, tool %s: %s requires patterns", s.Name, t.Name, r.Type)
					}
				}
				for j, pattern := range r.Patterns {
					if err := c.checkRulePattern(r.Type, pattern); err != nil {
						return fmt.Errorf("server %s, tool %s, %s pattern %d: %w", s.Name, t.Name, r.Type, j, err)
					}
				}
			}
		}
	}
	ids := make(map[string]bool)
	for _, id := range p.Identities {
		if id.Name == "" || ids[id.Name] {
			return fmt.Errorf("empty or duplicate identity %q", id.Name)
		}
		ids[id.Name] = true
		for _, name := range id.AllowedServers {
			if _, ok := c.registry.Server(name); !ok {
				return fmt.Errorf("identity %s: unknown server %q", id.Name, name)
			}
		}
		for _, name := range id.AllowedTools {
			if !qualified[name] {
				return fmt.Errorf("identity %s: unknown tool %q", id.Name, name)
			}
		}
	}
	for _, chain := range p.ToolChains {
		for _, matches := range [][]ChainMatch{chain.Sources, chain.Sinks} {
			for _, m := range matches {
				if _, ok := c.registry.Server(m.Server); !ok && m.Server != "*" {
					return fmt.Errorf("chain %s: unknown server %q", chain.Name, m.Server)
				}
				if m.ToolPattern == "" {
					return fmt.Errorf("chain %s: empty tool_pattern", chain.Name)
				}
				if err := c.addRegex("(?i)^" + m.ToolPattern + "$"); err != nil {
					return fmt.Errorf("chain %s: invalid tool_pattern: %w", chain.Name, err)
				}
			}
		}
	}
	for _, tr := range p.TimeRestrictions {
		for _, name := range tr.Servers {
			if _, ok := c.registry.Server(name); !ok {
				return fmt.Errorf("time restriction %s: unknown server %q", tr.Name, name)
			}
		}
		for _, day := range tr.DeniedDays {
			if !isValidDay(day) {
				return fmt.Errorf("time restriction %s: invalid day %q", tr.Name, day)
			}
		}
		for _, window := range tr.AllowedHours {
			if !isValidTimeFormat(window.Start) || !isValidTimeFormat(window.End) {
				return fmt.Errorf("time restriction %s: invalid time window", tr.Name)
			}
			if _, err := time.LoadLocation(window.Timezone); err != nil {
				return fmt.Errorf("time restriction %s: %w", tr.Name, err)
			}
			for _, day := range window.Days {
				if !isValidDay(day) {
					return fmt.Errorf("time restriction %s: invalid day %q", tr.Name, day)
				}
			}
		}
	}
	taints := make(map[string]bool)
	for _, t := range p.Taints {
		if taints[t.Name] {
			return fmt.Errorf("duplicate taint %q", t.Name)
		}
		taints[t.Name] = true
		for _, pattern := range t.SourcePatterns {
			if err := checkPathPattern(pattern); err != nil {
				return fmt.Errorf("taint %s: invalid source pattern: %w", t.Name, err)
			}
		}
	}
	for _, control := range p.EgressControls {
		if !taints[control.WhenTainted] {
			return fmt.Errorf("egress control %s: unknown taint %q", control.Name, control.WhenTainted)
		}
	}
	for _, patterns := range [][]RedactionPattern{p.Redaction.Patterns, p.Redaction.OutputPatterns} {
		for _, pattern := range patterns {
			if pattern.Regex == "" {
				return fmt.Errorf("redaction %s: empty regex", pattern.Name)
			}
			if _, err := regexp.Compile(pattern.Regex); err != nil {
				return fmt.Errorf("redaction %s: invalid regex: %w", pattern.Name, err)
			}
		}
	}
	return nil
}
