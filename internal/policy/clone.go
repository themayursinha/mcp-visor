package policy

import (
	"maps"
	"slices"
)

// clone detaches the mutable policy tree at the activation and inspection
// boundaries. Evaluation itself uses the private, shared generation.
func (p *Policy) clone() *Policy {
	q := *p
	q.Settings.InstructionAuthorityEd25519PublicKeys = maps.Clone(p.Settings.InstructionAuthorityEd25519PublicKeys)
	q.Servers = slices.Clone(p.Servers)
	for i := range q.Servers {
		s := &q.Servers[i]
		s.AllowedDestinations = slices.Clone(s.AllowedDestinations)
		s.DeniedDestinations = slices.Clone(s.DeniedDestinations)
		if s.Attestation != nil {
			a := *s.Attestation
			a.EntryArgPositions = slices.Clone(a.EntryArgPositions)
			s.Attestation = &a
		}
		s.Tools = slices.Clone(s.Tools)
		for j := range s.Tools {
			t := &s.Tools[j]
			t.RequiredScopes = slices.Clone(t.RequiredScopes)
			t.Rules = slices.Clone(t.Rules)
			for k := range t.Rules {
				r := &t.Rules[k]
				r.Patterns = slices.Clone(r.Patterns)
				r.Keywords = slices.Clone(r.Keywords)
				r.Domains = slices.Clone(r.Domains)
				r.Repos = slices.Clone(r.Repos)
				r.Days = slices.Clone(r.Days)
			}
		}
	}
	q.ToolChains = slices.Clone(p.ToolChains)
	for i := range q.ToolChains {
		r := &q.ToolChains[i]
		r.Sources = slices.Clone(r.Sources)
		r.Sinks = slices.Clone(r.Sinks)
	}
	q.Taints = slices.Clone(p.Taints)
	for i := range q.Taints {
		r := &q.Taints[i]
		r.SourceServers = slices.Clone(r.SourceServers)
		r.SourceTools = slices.Clone(r.SourceTools)
		r.SourcePatterns = slices.Clone(r.SourcePatterns)
	}
	q.EgressControls = slices.Clone(p.EgressControls)
	for i := range q.EgressControls {
		r := &q.EgressControls[i]
		r.SinkServers = slices.Clone(r.SinkServers)
		r.SinkTools = slices.Clone(r.SinkTools)
	}
	q.Identities = slices.Clone(p.Identities)
	for i := range q.Identities {
		r := &q.Identities[i]
		r.AllowedServers = slices.Clone(r.AllowedServers)
		r.AllowedTools = slices.Clone(r.AllowedTools)
	}
	q.TimeRestrictions = slices.Clone(p.TimeRestrictions)
	for i := range q.TimeRestrictions {
		r := &q.TimeRestrictions[i]
		r.Servers = slices.Clone(r.Servers)
		r.Tools = slices.Clone(r.Tools)
		r.DeniedDays = slices.Clone(r.DeniedDays)
		r.AllowedHours = slices.Clone(r.AllowedHours)
		for j := range r.AllowedHours {
			r.AllowedHours[j].Days = slices.Clone(r.AllowedHours[j].Days)
		}
	}
	q.Redaction.Patterns = slices.Clone(p.Redaction.Patterns)
	q.Redaction.OutputPatterns = slices.Clone(p.Redaction.OutputPatterns)
	q.Redaction.SensitiveFiles = slices.Clone(p.Redaction.SensitiveFiles)
	if p.CapabilityOwnership != nil {
		c := *p.CapabilityOwnership
		c.Endpoints = slices.Clone(c.Endpoints)
		for i := range c.Endpoints {
			c.Endpoints[i].Capabilities = slices.Clone(c.Endpoints[i].Capabilities)
		}
		c.Delegations = slices.Clone(c.Delegations)
		for i := range c.Delegations {
			d := &c.Delegations[i]
			if d.ResourceScope != nil {
				s := *d.ResourceScope
				s.ExactValues = slices.Clone(s.ExactValues)
				d.ResourceScope = &s
			}
		}
		q.CapabilityOwnership = &c
	}
	if p.Identity != nil {
		id := *p.Identity
		id.Agents = slices.Clone(id.Agents)
		id.Grants = slices.Clone(id.Grants)
		for i := range id.Grants {
			g := &id.Grants[i]
			g.Capabilities = slices.Clone(g.Capabilities)
			g.ResourceScope = slices.Clone(g.ResourceScope)
		}
		q.Identity = &id
	}
	q.Trajectories = slices.Clone(p.Trajectories)
	for i := range q.Trajectories {
		q.Trajectories[i].ResourceScope = slices.Clone(q.Trajectories[i].ResourceScope)
	}
	return &q
}
