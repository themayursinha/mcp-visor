package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/themayursinha/mcp-visor/internal/actorcontext"
	"github.com/themayursinha/mcp-visor/internal/audit"
	"github.com/themayursinha/mcp-visor/internal/capability"
	"github.com/themayursinha/mcp-visor/internal/instructionauthority"
	"github.com/themayursinha/mcp-visor/internal/lineage"
	"github.com/themayursinha/mcp-visor/internal/mcp"
	"github.com/themayursinha/mcp-visor/internal/policy"
	"github.com/themayursinha/mcp-visor/internal/receipt"
	"github.com/themayursinha/mcp-visor/internal/redaction"
	"github.com/themayursinha/mcp-visor/internal/trajectory"
)

// toolsCallResponder sends JSON-RPC errors back to the MCP client.
type toolsCallResponder func(id any, message string)

func (p *Proxy) processToolsCall(
	req mcp.Request,
	callReq mcp.ToolsCallRequest,
	raw, originalRaw json.RawMessage,
	argumentBytes int,
	serverName string,
	respond toolsCallResponder,
) (json.RawMessage, string) {
	started := time.Now()
	argsMap := extractArgs(callReq.Arguments)
	if stripped, changed := actorcontext.StripArgumentIdentity(argsMap); changed {
		rewritten, err := p.rewriteArgs(raw, stripped)
		if err != nil {
			respond(req.ID, "invalid tools/call arguments")
			p.metrics.IncrementProcessed()
			p.metrics.IncrementDenied()
			p.logDenied(serverName, callReq.Name, argsMap, "invalid tools/call arguments", policy.RiskUnknown)
			return raw, "denied"
		}
		raw = rewritten
		originalRaw = rewritten
		argsMap = stripped
		if encoded, err := json.Marshal(stripped); err == nil {
			callReq.Arguments = encoded
		}
	}
	p.metrics.IncrementProcessed()

	// Hold a shared barrier with applyPolicyRuntime so a single call cannot
	// redact under the old redactor and evaluate against a newly published policy.
	p.runtimeMu.RLock()
	held := true
	release := func() {
		if held {
			p.runtimeMu.RUnlock()
			held = false
		}
	}
	defer release()
	if revoked, reason := p.kineticGate(); revoked {
		return p.denyKineticRevoked(req, callReq, raw, respond, release, serverName, reason, started)
	}
	// Capture the FULL runtime snapshot (policy, redactor, approval, and the
	// immutable server identity evidence) ONCE while the barrier is held.
	// Every terminal allow/deny/approval event for this call copies identity
	// evidence from this same snapshot; nothing after the identity gate may
	// recompute it from mutable live proxy state or from the filesystem.
	snapshot := p.runtimeSnapshotLocked(serverName)
	redactor := snapshot.redactor

	// Server identity attestation is the first tools/call gate. It runs
	// before runtime limits, redaction, argument policy, taint, chains,
	// approval, or relay so poisoned MCP metadata can never reach
	// argument-dependent authorization without an artifact proof. The verdict
	// is derived from the snapshot evidence: a configured pin that the
	// captured launch identity does not satisfy (or that was never captured
	// because the proxy started unattested) fails closed and requires a
	// server restart. A reload can never retroactively attest an
	// already-running process.
	identity := snapshot.identity
	if identity.configured && !identity.attested {
		reason := "server identity attestation failed: " + identity.reason
		respond(req.ID, reason)
		p.metrics.IncrementDenied()
		attested := false
		risk := p.engine.GetRiskLevel(serverName, callReq.Name)
		identityDeniedEvent := audit.Event{
			EventType:              audit.EventToolDenied,
			SessionID:              p.session.ID,
			AgentID:                p.cfg.ClientID,
			Server:                 serverName,
			Tool:                   callReq.Name,
			Decision:               string(policy.ActionDeny),
			Reason:                 reason,
			RiskLevel:              string(risk),
			ServerIdentityKind:     identity.kind,
			ServerIdentityExpected: identity.expected,
			ServerIdentityResolved: identity.resolved,
			ServerAttested:         &attested,
			ServerClaimedName:      identity.claimedName,
			ServerClaimedVersion:   identity.claimedVersion,
		}
		_ = p.audit.Log(identityDeniedEvent)
		release()
		p.forwardAudit(identityDeniedEvent)
		p.logger.Warn("server identity attestation failed",
			"tool", callReq.Name,
			"server", serverName,
			"reason", identity.reason,
			"session", p.session.ID,
		)
		p.observeToolCall("denied", reason, serverName, callReq.Name, string(risk), false, started)
		return raw, "denied"
	}

	if decision := p.evaluateRuntimeLimits(argumentBytes, snapshot.policy.Settings); decision.Action == policy.ActionDeny {
		respond(req.ID, decision.Reason)
		p.metrics.IncrementDenied()
		rtDeniedEvent := audit.Event{
			EventType: audit.EventToolDenied,
			SessionID: p.session.ID,
			AgentID:   p.cfg.ClientID,
			Server:    serverName,
			Tool:      callReq.Name,
			Decision:  string(policy.ActionDeny),
			Reason:    decision.Reason,
			RiskLevel: string(p.engine.GetRiskLevel(serverName, callReq.Name)),
		}
		p.attachServerIdentity(&rtDeniedEvent, snapshot.identity)
		_ = p.audit.Log(rtDeniedEvent)
		release()
		p.forwardAudit(rtDeniedEvent)
		p.observeToolCall("denied", decision.Reason, serverName, callReq.Name, string(p.engine.GetRiskLevel(serverName, callReq.Name)), false, started)
		return raw, "denied"
	}

	if authorize := snapshot.instructionAuthorize; authorize != nil {
		env, classErr := classifyInstructionAuthorityEnvelope(raw)
		reason := classErr
		execute := false
		if classErr == "" {
			if env.Assertion == nil {
				reason = "instruction authority assertion missing"
			} else {
				stripped, err := instructionAuthorityStrip(raw)
				if err != nil {
					reason = "instruction authority metadata strip failed"
				} else if bindErr := p.verifyInstructionAuthorityAssertion(env, stripped, callReq, serverName, snapshot); bindErr != "" {
					reason = bindErr
				} else {
					execute, reason = authorize(env.InstructionObject, instructionauthority.EvaluationRoot{
						Origin:             env.EvaluationRoot.Origin,
						InstructionBearing: env.EvaluationRoot.InstructionBearing,
						EffectClass:        env.EvaluationRoot.EffectClass,
						ContentSHA256:      env.EvaluationRoot.ContentSHA256,
					})
					if execute {
						raw = stripped
						originalRaw = stripped
					}
				}
			}
		}
		if !execute {
			respond(req.ID, reason)
			p.metrics.IncrementDenied()
			h32Denied := audit.Event{
				EventType: audit.EventToolDenied,
				SessionID: p.session.ID,
				AgentID:   p.cfg.ClientID,
				Server:    serverName,
				Tool:      callReq.Name,
				Decision:  string(policy.ActionDeny),
				Reason:    reason,
				RiskLevel: string(p.engine.GetRiskLevel(serverName, callReq.Name)),
			}
			p.attachServerIdentity(&h32Denied, snapshot.identity)
			_ = p.audit.Log(h32Denied)
			release()
			p.forwardAudit(h32Denied)
			p.observeToolCall("denied", reason, serverName, callReq.Name, string(p.engine.GetRiskLevel(serverName, callReq.Name)), false, started)
			return raw, "denied"
		}
	}

	redactedArgs, redactionResult := redactor.RedactArgs(argsMap)
	if redactionResult.Redacted {
		p.metrics.AddBytesRedacted(int64(len(raw)))
		p.logger.Info("arguments redacted",
			"tool", callReq.Name,
			"fields", redactionResult.RedactedFields,
			"session", p.session.ID,
		)
		// Do not audit here: emit a single terminal decision event after policy
		// evaluation so allow/deny/approval paths stay one-event-per-call.
		rewritten, err := p.rewriteArgs(raw, redactedArgs)
		if err == nil {
			raw = rewritten
		}
	}

	sensitivePath := p.extractPath(callReq)
	if sensitivePath != "" && redactor.IsSensitiveFile(sensitivePath) {
		reason := fmt.Sprintf("sensitive file: %s", sensitivePath)
		respond(req.ID, fmt.Sprintf("access to sensitive file denied: %s", sensitivePath))
		p.metrics.IncrementDenied()
		risk := p.engine.GetRiskLevel(serverName, callReq.Name)

		sensitiveDeniedEvent := audit.Event{
			EventType: audit.EventToolDenied,
			SessionID: p.session.ID,
			AgentID:   p.cfg.ClientID,
			Server:    serverName,
			Tool:      callReq.Name,
			Arguments: redactedArgs,
			Decision:  string(policy.ActionDeny),
			Reason:    withRedactionNote(reason, redactionResult),
			RiskLevel: string(risk),
		}
		p.attachServerIdentity(&sensitiveDeniedEvent, snapshot.identity)
		_ = p.audit.Log(sensitiveDeniedEvent)
		release()
		p.forwardAudit(sensitiveDeniedEvent)
		p.logger.Warn("sensitive file denied",
			"tool", callReq.Name,
			"path", sensitivePath,
			"session", p.session.ID,
		)
		p.observeToolCall("denied", reason, serverName, callReq.Name, string(risk), false, started)
		return raw, "denied"
	}

	decision := p.engine.Evaluate(serverName, callReq)
	lineageInfo := p.audit.SanitizeLineage(auditLineageInfo(decision.Lineage))
	risk := p.engine.GetRiskLevel(serverName, callReq.Name)
	advice, anomalous := p.assessTrajectory(serverName, callReq.Name)
	var chainContext []string
	chainTriggered := false
	var egressContext egressTaintDecision
	egressTriggered := false

	// Capability ownership gate: allow-bound protected calls prove
	// ownership before egress, chain, capability-accounting, approval,
	// durable commit, or relay. Ownership never converts a deny to allow.
	var ownReceipt *receipt.CapabilityOwnershipReceipt
	if decision.Action == policy.ActionAllow || decision.Action == policy.ActionRequireApproval {
		rec, deny := p.checkCapabilityOwnership(serverName, callReq, redactedArgs, originalRaw, snapshot.policy, p.now())
		ownReceipt = rec
		if deny != nil {
			return p.denyOwnership(req, raw, respond, release, serverName, callReq, redactedArgs, redactionResult, risk, snapshot, chainTriggered, started, deny, advice, anomalous, lineageInfo)
		}
	}

	if decision.Action != policy.ActionDeny {
		if egressDecision, matched := p.evaluateEgressControls(serverName, callReq, snapshot.policy); matched {
			egressTriggered = true
			egressContext = egressDecision
			decision = egressDecision.decision
		}
	}

	if decision.Action != policy.ActionDeny {
		chainDecision, previousCalls := p.checkChain(serverName, callReq, redactedArgs, risk, snapshot.policy.Settings.ChainWindowSize)
		if chainDecision.Action == policy.ActionDeny {
			p.metrics.IncrementDenied()
			p.metrics.IncrementChains()
			respond(req.ID, "chain rule: tool sequence matches dangerous pattern")

			chainDeniedEvent := audit.Event{
				EventType:    audit.EventToolDenied,
				SessionID:    p.session.ID,
				AgentID:      p.cfg.ClientID,
				Server:       serverName,
				Tool:         callReq.Name,
				Arguments:    redactedArgs,
				Decision:     string(policy.ActionDeny),
				Reason:       withRedactionNote(chainDecision.Reason, redactionResult),
				RiskLevel:    string(risk),
				ChainContext: previousCalls,
				Lineage:      lineageInfo,
			}
			p.attachServerIdentity(&chainDeniedEvent, snapshot.identity)
			attachTrajectoryAdvice(&chainDeniedEvent, advice, anomalous)
			_ = p.audit.Log(chainDeniedEvent)
			release()
			p.forwardAudit(chainDeniedEvent)
			p.observeToolCall("denied", chainDecision.Reason, serverName, callReq.Name, string(risk), true, started)
			return raw, "denied"
		}
		if chainDecision.Action == policy.ActionRequireApproval {
			p.metrics.IncrementChains()
			chainTriggered = true
			decision = chainDecision
			chainContext = previousCalls
		}
	}

	// Capability accounting adapter (opt-in). With the evaluator disabled
	// (nil = no-op default) this block is skipped entirely: zero behavioral
	// delta. When opted in, the redacted observation of this call is reduced
	// to a hash-linked receipt BEFORE the policy switch. The evaluator is
	// ACCOUNTING, not a second allow gate: an ALLOW receipt falls through to
	// the existing decision unchanged; a PAUSE_REQUIRE_NEW_PROOF receipt or
	// an evaluator error routes to the EXISTING approval gate (pause-to-
	// approval) so an operator can supply fresh proof, and fails closed
	// (denies) only when approval is unavailable or rejected. Never a silent
	// allow and never a hard deny that skips the approval gate.
	//
	// Eval is consulted once, on this post-gate pre-forward path. Identity,
	// runtime-limit, sensitive-file, and chain-deny already failed closed
	// above; those terminal denies are not capability-accounted. Post-relay
	// Result Eval is out of scope (a second hash-chain step per tools/call).
	capPauseReason := ""
	var capArtifact any
	if p.capEval != nil {
		step := capability.Step{
			SessionID: p.session.ID,
			Tool:      callReq.Name,
			Args:      stringArgs(redactedArgs),
			Path:      pathArgFromRedacted(callReq.Name, redactedArgs),
			DestIP:    destIPFromArgs(callReq.Name, redactedArgs),
			DestHost:  destHostFromArgs(callReq.Name, redactedArgs),
			Declared:  capabilityDeclaredAuthority(snapshot.policy, serverName),
		}
		p.capEvalMu.Lock()
		p.capStepID++
		step.StepID = p.capStepID
		receipt, err := p.capEval.Eval(context.Background(), step, p.capLastHash)
		if err != nil {
			stepID := step.StepID
			prevHash := p.capLastHash
			// Evaluator error: seal the pause-to-proof artifact, make it the
			// predecessor for the next step (so the chain cannot fork around
			// the pause), and route to the approval gate. Do not deny inline.
			if pr, err2 := capability.NewPauseReceipt(p.session.ID, stepID, prevHash, err); err2 == nil {
				capArtifact = pr
				p.capLastHash = pr.Hash
				if adv, ok := p.capEval.(interface{ AdvanceAfterError(int, string) }); ok {
					adv.AdvanceAfterError(stepID, pr.Hash)
				}
			}
			p.capEvalMu.Unlock()
			capPauseReason = "capability boundary: PAUSE_REQUIRE_NEW_PROOF (evaluator error)"
		} else {
			if receipt != nil {
				p.capLastHash = receipt.Hash
				capArtifact = receipt
				if receipt.Decision == capability.DecisionPauseRequireProof {
					// Boundary signal not attributable to the declared envelope (E5):
					// route to the approval gate so an operator can supply fresh proof.
					// Fail closed when approval is unavailable or rejected. Never deny
					// inline and never silently allow.
					capPauseReason = "capability boundary: PAUSE_REQUIRE_NEW_PROOF (effect outside declared envelope)"
				}
			}
			p.capEvalMu.Unlock()
		}
		// Route the pause through the existing approval gate: set decision to
		// ActionRequireApproval and fall through to the switch below. The
		// approval case owns evidence, the audit event, the blocking operator
		// wait, fail-closed denial on unavailable/rejected approval, and the
		// allow/forward path. Do NOT release here — the approval case owns the
		// barrier release.
		//
		// Guard: the capability adapter is ACCOUNTING and may only upgrade a
		// non-deny decision to pause-to-approval. A terminal policy/chain deny
		// is the strongest fail-closed signal and must never be downgraded
		// into an approvable request.
		if capPauseReason != "" && decision.Action != policy.ActionDeny {
			decision = policy.Decision{Action: policy.ActionRequireApproval, Reason: capPauseReason}
		}
	}
	// Delegation ceiling: an allow-bound delegation call atomically checks
	// the budget and reserves one unit here; a spent budget becomes a deny
	// flowing through the deny path below (metrics, audit with depth
	// fields, SIEM, release handling). The unit is released below if the
	// durable commit fails. Approval-bound calls are checked at grant time
	// instead.
	var ceiling *ceilingDenyInfo
	delegationReserved := false
	if decision.Action == policy.ActionAllow {
		var reserved bool
		ceiling, reserved = tryReserveDelegation(snapshot.policy, p.session, serverName, callReq.Name)
		if ceiling != nil {
			decision = policy.Decision{Action: policy.ActionDeny, Reason: ceiling.reason}
		} else {
			delegationReserved = reserved
		}
	}

	switch decision.Action {
	case policy.ActionDeny:
		p.metrics.IncrementDenied()
		respond(req.ID, decision.Reason)

		deniedEvent := audit.Event{
			EventType: audit.EventToolDenied,
			SessionID: p.session.ID,
			AgentID:   p.cfg.ClientID,
			Server:    serverName,
			Tool:      callReq.Name,
			Arguments: redactedArgs,
			Decision:  string(decision.Action),
			Reason:    withRedactionNote(decision.Reason, redactionResult),
			RiskLevel: string(risk),
			Lineage:   lineageInfo,
		}
		if ceiling != nil {
			deniedEvent.DelegationDepth = ceiling.depth
			deniedEvent.MaxSpawnDepth = ceiling.max
		}
		if egressTriggered {
			deniedEvent.SessionTaints = p.session.TaintNames()
			deniedEvent.TaintSource = egressContext.taint.SourceServer + ":" + egressContext.taint.SourceTool
			deniedEvent.TaintReason = egressContext.taint.Reason
			deniedEvent.PolicyRule = egressContext.control.Name
		}
		p.attachServerIdentity(&deniedEvent, snapshot.identity)
		p.attachVerifiedActor(&deniedEvent, snapshot.redactor)
		attachCapabilityArtifact(&deniedEvent, capArtifact)
		attachTrajectoryAdvice(&deniedEvent, advice, anomalous)
		_ = p.audit.Log(deniedEvent)
		release()
		p.forwardAudit(deniedEvent)
		p.logger.Warn("policy denied",
			"tool", callReq.Name,
			"reason", decision.Reason,
			"session", p.session.ID,
		)
		p.observeToolCall("denied", decision.Reason, serverName, callReq.Name, string(risk), chainTriggered, started)
		return raw, "denied"

	case policy.ActionRequireApproval:
		// Delegation ceiling: deny before any approval work when the budget
		// is already spent; the grant site rechecks for races.
		if info := checkDelegationCeiling(snapshot.policy, p.session, serverName, callReq.Name); info != nil {
			return p.denyDelegationCeiling(req, raw, respond, release, serverName, callReq, redactedArgs, redactionResult, risk, snapshot, capArtifact, chainTriggered, started, info, advice, anomalous, lineageInfo)
		}
		// The runtime snapshot was captured at the top of this call while
		// runtimeMu.RLock was held and remains authoritative: the barrier is
		// held until just before the blocking approval wait, so reloads
		// cannot change policy, redactor, or identity evidence underneath it.
		// Evidence, receipt metadata, and approval timeout stay pinned to the
		// SAME snapshot used for evaluation and the identity gate.
		evidence := p.buildApprovalEvidence(originalRaw, redactedArgs, chainContext, snapshot.policy)
		approvalEvent := approvalRequiredEvent(p, serverName, callReq, redactedArgs, withRedactionNote(decision.Reason, redactionResult), risk, chainContext, evidence)
		approvalEvent.Lineage = lineageInfo
		// Persist the capability receipt (ALLOW, E5 pause, or evaluator-error
		// pause) on the terminal event so the accounting trajectory is
		// durable. Dropping a successful Eval receipt would leave only the
		// in-memory hash, which disappears on process exit.
		attachCapabilityArtifact(&approvalEvent, capArtifact)
		attachTrajectoryAdvice(&approvalEvent, advice, anomalous)
		// Write the JSONL ledger record while holding runtimeMu to
		// preserve audit ordering with respect to policy reloads.
		_ = p.audit.Log(approvalEvent)
		// Release barrier before the blocking wait and before SIEM
		// forwarding so slow SIEM/webhook sinks cannot stall reloads.
		release()
		p.forwardAudit(approvalEvent)
		outcome := p.requestApproval(serverName, callReq, redactedArgs, decision.Reason, risk, originalRaw, chainContext, snapshot, evidence, redactionResult, advice, anomalous, lineageInfo)
		if !outcome.Approved {
			reason := fmt.Sprintf("execution denied: approval not granted (%s)", outcome.Reason)
			respond(req.ID, reason)
			p.metrics.IncrementDenied()
			p.observeToolCall("denied", reason, serverName, callReq.Name, string(risk), chainTriggered, started)
			return raw, "denied"
		}

		allowEvent := audit.Event{
			EventType: audit.EventToolAllowed,
			SessionID: p.session.ID,
			AgentID:   p.cfg.ClientID,
			Server:    serverName,
			Tool:      callReq.Name,
			Arguments: redactedArgs,
			Decision:  string(policy.ActionAllow),
			Reason:    withRedactionNote("approved by human operator", redactionResult),
			RiskLevel: string(risk),
			Lineage:   lineageInfo,
		}
		p.attachServerIdentity(&allowEvent, snapshot.identity)
		p.attachVerifiedActor(&allowEvent, snapshot.redactor)
		p.attachReceiptEvidence(&allowEvent, outcome.Receipt)
		attachTrajectoryAdvice(&allowEvent, advice, anomalous)
		// Ownership recheck: a grant valid at request time may have expired
		// during the approval wait. Fresh clock, fresh receipt; a stale
		// pre-wait verdict never authorizes.
		if rec, deny := p.checkCapabilityOwnership(serverName, callReq, redactedArgs, originalRaw, snapshot.policy, p.now()); deny != nil {
			return p.denyOwnership(req, raw, respond, release, serverName, callReq, redactedArgs, redactionResult, risk, snapshot, chainTriggered, started, deny, advice, anomalous, lineageInfo)
		} else {
			ownReceipt = rec
			attachOwnershipReceipt(&allowEvent, ownReceipt)
		}
		// Delegation ceiling recheck: the budget may have been spent while
		// the approval wait was outstanding. Atomic reserve; released below
		// if the commit fails.
		if info, reserved := tryReserveDelegation(snapshot.policy, p.session, serverName, callReq.Name); info != nil {
			return p.denyDelegationCeiling(req, raw, respond, release, serverName, callReq, redactedArgs, redactionResult, risk, snapshot, capArtifact, chainTriggered, started, info, advice, anomalous, lineageInfo)
		} else {
			delegationReserved = reserved
		}
		if revoked, reason := p.kineticGate(); revoked {
			if delegationReserved {
				p.session.ReleaseDelegation()
			}
			return p.denyKineticRevoked(req, callReq, raw, respond, release, serverName, reason, started)
		}
		// Lineage recheck: actor/grant validity is [start, expiry). A grant
		// that was valid when approval started may have expired while the
		// operator waited. Fresh clock, same immutable snapshot policy; a
		// stale pre-wait lineage allow never authorizes.
		if lineageInfo != nil {
			d := p.engine.EvaluateLineageAt(serverName, callReq.Name, extractArgs(callReq.Arguments), snapshot.policy, p.now())
			if d.Action == policy.ActionDeny {
				if delegationReserved {
					p.session.ReleaseDelegation()
				}
				return p.denyPostApprovalLineage(req, raw, respond, release, serverName, callReq, redactedArgs, redactionResult, risk, snapshot, chainTriggered, started, d.Reason, lineageInfo, advice, anomalous)
			}
			// Terminal allow evidence must be the identity that passed this
			// check, not the pre-approval snapshot (an expired optional
			// context may have fallen back to --client-id).
			lineageInfo = sanitizeLineageSnapshot(snapshot.redactor, auditLineageInfo(d.Lineage))
			allowEvent.Lineage = lineageInfo
		}
		if err := p.recheckVerifiedActor(snapshot.policy, serverName, callReq.Name); err != nil {
			if delegationReserved {
				p.session.ReleaseDelegation()
			}
			return p.denyPostApprovalVerifiedActor(req, raw, respond, release, serverName, callReq, redactedArgs, redactionResult, risk, snapshot, chainTriggered, started, err.Error(), lineageInfo, advice, anomalous)
		}
		// Durable commit before any relay: the runtime barrier is already
		// released (approval wait happened above), so a failure here only
		// denies; it does not touch chain/taint/metric state.
		if err := p.audit.CommitAuthorization(allowEvent); err != nil {
			if delegationReserved {
				p.session.ReleaseDelegation()
			}
			p.denyCommitFailure(req, respond, serverName, callReq.Name, risk, chainTriggered, started)
			return raw, "denied"
		}
		p.markMatchingTaints(serverName, callReq, redactedArgs, risk, snapshot.policy)
		p.logger.Info("approval granted", "tool", callReq.Name, "session", p.session.ID)
		p.metrics.IncrementApproved()
		p.forwardAudit(allowEvent)
		p.observeToolCall("approved", "approved by human operator", serverName, callReq.Name, string(risk), chainTriggered, started)
		return raw, "forward"

	case policy.ActionAllow:
		reason := withRedactionNote(decision.Reason, redactionResult)
		allowEvent := audit.Event{
			EventType: audit.EventToolAllowed,
			SessionID: p.session.ID,
			AgentID:   p.cfg.ClientID,
			Server:    serverName,
			Tool:      callReq.Name,
			Arguments: redactedArgs,
			Decision:  string(policy.ActionAllow),
			Reason:    reason,
			RiskLevel: string(risk),
			Lineage:   lineageInfo,
		}
		p.attachServerIdentity(&allowEvent, snapshot.identity)
		p.attachVerifiedActor(&allowEvent, snapshot.redactor)
		attachCapabilityArtifact(&allowEvent, capArtifact)
		attachOwnershipReceipt(&allowEvent, ownReceipt)
		attachTrajectoryAdvice(&allowEvent, advice, anomalous)
		if err := p.audit.CommitAuthorization(allowEvent); err != nil {
			if delegationReserved {
				p.session.ReleaseDelegation()
			}
			release()
			p.denyCommitFailure(req, respond, serverName, callReq.Name, risk, chainTriggered, started)
			return raw, "denied"
		}
		p.markMatchingTaints(serverName, callReq, redactedArgs, risk, snapshot.policy)
		p.metrics.IncrementAllowed()
		release()
		p.forwardAudit(allowEvent)
		p.observeToolCall("allowed", reason, serverName, callReq.Name, string(risk), chainTriggered, started)
		return raw, "forward"

	default:
		reason := withRedactionNote(decision.Reason, redactionResult)
		defaultAllowEvent := audit.Event{
			EventType: audit.EventToolAllowed,
			SessionID: p.session.ID,
			AgentID:   p.cfg.ClientID,
			Server:    serverName,
			Tool:      callReq.Name,
			Arguments: redactedArgs,
			Decision:  string(policy.ActionAllow),
			Reason:    reason,
			RiskLevel: string(risk),
			Lineage:   lineageInfo,
		}
		p.attachServerIdentity(&defaultAllowEvent, snapshot.identity)
		p.attachVerifiedActor(&defaultAllowEvent, snapshot.redactor)
		attachCapabilityArtifact(&defaultAllowEvent, capArtifact)
		attachOwnershipReceipt(&defaultAllowEvent, ownReceipt)
		attachTrajectoryAdvice(&defaultAllowEvent, advice, anomalous)
		if err := p.audit.CommitAuthorization(defaultAllowEvent); err != nil {
			if delegationReserved {
				p.session.ReleaseDelegation()
			}
			release()
			p.denyCommitFailure(req, respond, serverName, callReq.Name, risk, chainTriggered, started)
			return raw, "denied"
		}
		p.markMatchingTaints(serverName, callReq, redactedArgs, risk, snapshot.policy)
		p.metrics.IncrementAllowed()
		release()
		p.forwardAudit(defaultAllowEvent)
		p.observeToolCall("allowed", reason, serverName, callReq.Name, string(risk), chainTriggered, started)
		return raw, "forward"
	}
}

// denyCommitFailure responds to a durable authorization commit failure and
// records the denied metric/observation without touching chain, taint, or
// allowed/approved state. Callers must release the runtime barrier if held.
func (p *Proxy) denyCommitFailure(req mcp.Request, respond toolsCallResponder, serverName, toolName string, risk policy.RiskLevel, chainTriggered bool, started time.Time) {
	reason := "execution denied: durable authorization audit commit failed"
	respond(req.ID, reason)
	p.metrics.IncrementDenied()
	p.observeToolCall("denied", reason, serverName, toolName, string(risk), chainTriggered, started)
}

func (p *Proxy) assessTrajectory(serverName, toolName string) (trajectory.Advice, bool) {
	if p.trajectoryAdvisor == nil {
		return trajectory.Advice{}, false
	}
	advice, anomalous := p.trajectoryAdvisor.Assess(trajectory.Observation{Server: serverName, Tool: toolName})
	if anomalous {
		p.metrics.IncrementTrajectoryAnomalies()
	}
	return advice, anomalous
}

func attachTrajectoryAdvice(event *audit.Event, advice trajectory.Advice, anomalous bool) {
	if event == nil || !anomalous {
		return
	}
	event.TrajectoryAdvice = &audit.TrajectoryAdvice{
		Advisor:           advice.Advisor,
		Kind:              advice.Kind,
		Sequence:          append([]string(nil), advice.Sequence...),
		WindowTransitions: advice.WindowTransitions,
		SourceSupport:     advice.SourceSupport,
		TransitionSupport: advice.TransitionSupport,
	}
}

func (p *Proxy) denyPostApprovalLineage(
	req mcp.Request,
	raw json.RawMessage,
	respond toolsCallResponder,
	release func(),
	serverName string,
	callReq mcp.ToolsCallRequest,
	redactedArgs map[string]any,
	redactionResult redaction.Result,
	risk policy.RiskLevel,
	snapshot runtimeSnapshot,
	chainTriggered bool,
	started time.Time,
	reason string,
	lineage *audit.LineageInfo,
	advice trajectory.Advice,
	anomalous bool,
) (json.RawMessage, string) {
	p.metrics.IncrementDenied()
	respond(req.ID, reason)
	deniedEvent := audit.Event{
		EventType: audit.EventToolDenied,
		SessionID: p.session.ID,
		AgentID:   p.cfg.ClientID,
		Server:    serverName,
		Tool:      callReq.Name,
		Arguments: redactedArgs,
		Decision:  string(policy.ActionDeny),
		Reason:    withRedactionNote(reason, redactionResult),
		RiskLevel: string(risk),
		Lineage:   lineage,
	}
	p.attachServerIdentity(&deniedEvent, snapshot.identity)
	attachTrajectoryAdvice(&deniedEvent, advice, anomalous)
	_ = p.audit.Log(deniedEvent)
	release()
	p.forwardAudit(deniedEvent)
	p.logger.Warn("lineage denied after approval",
		"tool", callReq.Name,
		"reason", reason,
		"session", p.session.ID,
	)
	p.observeToolCall("denied", reason, serverName, callReq.Name, string(risk), chainTriggered, started)
	return raw, "denied"
}

func (p *Proxy) recheckVerifiedActor(pol *policy.Policy, serverName, toolName string) error {
	if p.cfg.VerifiedActor == nil || !verifiedActorRequired(pol, serverName, toolName) {
		return nil
	}
	if err := p.cfg.VerifiedActor.Check(p.now()); err != nil {
		return err
	}
	return policy.CheckVerifiedActorAudience(p.cfg.VerifiedActor, pol)
}

func verifiedActorRequired(pol *policy.Policy, serverName, toolName string) bool {
	if pol == nil {
		return false
	}
	if pol.Settings.RequireVerifiedActor {
		return true
	}
	srv := findServerByName(pol, serverName)
	if srv == nil {
		return false
	}
	for i := range srv.Tools {
		if srv.Tools[i].Name == toolName && len(srv.Tools[i].RequiredScopes) > 0 {
			return true
		}
	}
	return false
}

func (p *Proxy) denyPostApprovalVerifiedActor(
	req mcp.Request,
	raw json.RawMessage,
	respond toolsCallResponder,
	release func(),
	serverName string,
	callReq mcp.ToolsCallRequest,
	redactedArgs map[string]any,
	redactionResult redaction.Result,
	risk policy.RiskLevel,
	snapshot runtimeSnapshot,
	chainTriggered bool,
	started time.Time,
	reason string,
	lineage *audit.LineageInfo,
	advice trajectory.Advice,
	anomalous bool,
) (json.RawMessage, string) {
	p.metrics.IncrementDenied()
	respond(req.ID, reason)
	deniedEvent := audit.Event{
		EventType: audit.EventToolDenied,
		SessionID: p.session.ID,
		AgentID:   p.cfg.ClientID,
		Server:    serverName,
		Tool:      callReq.Name,
		Arguments: redactedArgs,
		Decision:  string(policy.ActionDeny),
		Reason:    withRedactionNote(reason, redactionResult),
		RiskLevel: string(risk),
		Lineage:   lineage,
	}
	p.attachServerIdentity(&deniedEvent, snapshot.identity)
	p.attachVerifiedActor(&deniedEvent, snapshot.redactor)
	attachTrajectoryAdvice(&deniedEvent, advice, anomalous)
	_ = p.audit.Log(deniedEvent)
	release()
	p.forwardAudit(deniedEvent)
	p.logger.Warn("verified actor denied after approval",
		"tool", callReq.Name,
		"reason", reason,
		"session", p.session.ID,
	)
	p.observeToolCall("denied", reason, serverName, callReq.Name, string(risk), chainTriggered, started)
	return raw, "denied"
}

func withRedactionNote(reason string, result redaction.Result) string {
	if !result.Redacted || len(result.RedactedFields) == 0 {
		return reason
	}
	note := fmt.Sprintf("redacted fields: %v", result.RedactedFields)
	if reason == "" {
		return note
	}
	return reason + "; " + note
}

func auditLineageInfo(ev *lineage.Evidence) *audit.LineageInfo {
	if ev == nil {
		return nil
	}
	chain := ev.GrantChain
	if chain != nil {
		chain = append([]string(nil), chain...)
	}
	return &audit.LineageInfo{
		ActorAgentID:     ev.ActorAgentID,
		ParentAgentID:    ev.ParentAgentID,
		HumanPrincipalID: ev.HumanPrincipalID,
		GrantID:          ev.GrantID,
		GrantChain:       chain,
		Capability:       ev.Capability,
		Resource:         ev.Resource,
		Effect:           ev.Effect,
		TrajectoryID:     ev.TrajectoryID,
		PriorStateHash:   ev.PriorStateHash,
		Rule:             ev.Rule,
	}
}

func sanitizeLineageSnapshot(redactor *redaction.Engine, info *audit.LineageInfo) *audit.LineageInfo {
	if info == nil {
		return nil
	}
	out := *info
	redact := func(s string) string {
		if redactor == nil {
			return s
		}
		return redactor.RedactOutput(s)
	}
	out.ActorAgentID = redact(info.ActorAgentID)
	out.ParentAgentID = redact(info.ParentAgentID)
	out.HumanPrincipalID = redact(info.HumanPrincipalID)
	out.GrantID = redact(info.GrantID)
	out.Capability = redact(info.Capability)
	out.Resource = redact(info.Resource)
	out.Effect = redact(info.Effect)
	out.TrajectoryID = redact(info.TrajectoryID)
	out.PriorStateHash = redact(info.PriorStateHash)
	out.Rule = redact(info.Rule)
	if info.GrantChain != nil {
		out.GrantChain = make([]string, len(info.GrantChain))
		for i, s := range info.GrantChain {
			out.GrantChain[i] = redact(s)
		}
	}
	return &out
}

// identityEvidence derives the immutable attestation evidence for the
// supplied policy snapshot and logical server using ONLY the identity
// captured at proxy construction for the launched stdio child. It never
// resolves the current filesystem artifact: attestation is restart-bound, so
// a reload that introduces or changes a pin cannot re-attest an
// already-running process. configured=false means the snapshot policy has no
// pin for this logical server and the legacy pipeline runs unchanged.
// attested=true means the captured launch identity satisfies the snapshot
// pin. It is computed while the runtime snapshot is authoritative
// (runtimeSnapshotLocked), and terminal audit helpers copy the result.
func (p *Proxy) identityEvidence(pol *policy.Policy, serverName string) serverIdentityEvidence {
	srv := findServerByName(pol, serverName)
	if srv == nil || srv.Attestation == nil {
		return serverIdentityEvidence{}
	}
	ev := serverIdentityEvidence{
		configured:     true,
		kind:           srv.Attestation.Kind,
		expected:       srv.Attestation.Digest,
		claimedName:    p.serverClaimedName,
		claimedVersion: p.serverClaimedVersion,
	}
	if !p.identityResolved {
		ev.reason = "configured stdio identity was not captured for this server session; server restart is required to satisfy attestation"
		return ev
	}
	if !p.attestationShapeMatches(srv.Attestation) {
		ev.reason = "attestation resolution shape changed after launch; server restart is required to satisfy the new pin"
		return ev
	}
	ev.resolved = p.resolvedIdentity.Digest
	if p.resolvedIdentity.Digest != srv.Attestation.Digest {
		ev.reason = "attestation expectation differs from the launched server identity; server restart is required to satisfy the new pin"
		return ev
	}
	ev.attested = true
	return ev
}

// attachServerIdentity copies the immutable attestation evidence captured
// with the runtime snapshot onto a terminal allow/deny event. Evidence with
// configured=false (no pin in the snapshot policy) omits all identity fields
// so legacy events never claim a verdict. Callers must pass the SAME evidence
// that passed the identity gate; this function never reads live proxy state
// and never re-resolves identity from disk.
func (p *Proxy) attachServerIdentity(event *audit.Event, evidence serverIdentityEvidence) {
	if !evidence.configured {
		return
	}
	event.ServerIdentityKind = evidence.kind
	event.ServerIdentityExpected = evidence.expected
	attested := evidence.attested
	event.ServerAttested = &attested
	if evidence.resolved != "" {
		event.ServerIdentityResolved = evidence.resolved
	}
	event.ServerClaimedName = evidence.claimedName
	event.ServerClaimedVersion = evidence.claimedVersion
}

func findServerByName(pol *policy.Policy, name string) *policy.Server {
	for i := range pol.Servers {
		if pol.Servers[i].Name == name {
			return &pol.Servers[i]
		}
	}
	return nil
}

// attachCapabilityArtifact writes a sealed capability receipt (Eval Receipt
// or PauseReceipt) onto the terminal audit event. Nil artifacts are a no-op
// so the default no-eval path is unchanged. Uses the existing optional
// approval_receipt fields; it does not add audit schema.
func attachCapabilityArtifact(event *audit.Event, artifact any) {
	if event == nil || artifact == nil {
		return
	}
	data, err := json.Marshal(artifact)
	if err != nil {
		return
	}
	event.ApprovalReceiptHash = sha256Hex(data)
	var recMap map[string]any
	if err := json.Unmarshal(data, &recMap); err == nil {
		event.ApprovalReceipt = recMap
	}
}

// stringArgs converts the redacted args map into the evaluator's typed
// observation surface. Under a command-bearing key, ANY JSON subtree
// (string, argv array, nested object, array of objects) is command surface
// and is flattened recursively so run({"arguments":[{"command":"bash -c id"}]})
// cannot drop the command (fail-open ALLOW). Under a payload key, only
// string scalars and string arrays are kept; nested objects stay dropped
// (Rev 15). Numbers and booleans are omitted. Nested map keys are sorted
// so the joined result is deterministic; array order is preserved.
func stringArgs(redactedArgs map[string]any) map[string]string {
	if len(redactedArgs) == 0 {
		return nil
	}
	out := make(map[string]string, len(redactedArgs))
	for k, v := range redactedArgs {
		if s := flattenArgValue(k, v); s != "" {
			out[k] = s
		}
	}
	return out
}

func flattenArgValue(key string, v any) string {
	if isCommandBearingKey(key) {
		return flattenCommandSurface(v)
	}
	switch tv := v.(type) {
	case string:
		return tv
	case []any, []string:
		return joinStringSlice(tv)
	default:
		return ""
	}
}

func isCommandBearingKey(k string) bool {
	switch k {
	case "command", "cmd", "args", "arguments", "executable", "shell_command":
		return true
	}
	return false
}

// flattenCommandSurface walks a command-bearing JSON value and joins every
// string it finds. Maps are visited in sorted-key order; arrays keep order.
// Non-string scalars are skipped so a number cannot forge a token.
func flattenCommandSurface(v any) string {
	switch tv := v.(type) {
	case string:
		return strings.TrimSpace(tv)
	case []string:
		return joinStringSlice(tv)
	case []any:
		var parts []string
		for _, e := range tv {
			if s := flattenCommandSurface(e); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	case map[string]any:
		if len(tv) == 0 {
			return ""
		}
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			if s := flattenCommandSurface(tv[k]); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

// joinStringSlice flattens a string argv slice. Non-string elements of a
// mixed []any are skipped (payload arrays are not command objects).
func joinStringSlice(v any) string {
	var parts []string
	switch slice := v.(type) {
	case []string:
		for _, s := range slice {
			if s = strings.TrimSpace(s); s != "" {
				parts = append(parts, s)
			}
		}
	case []any:
		for _, e := range slice {
			if s, ok := e.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					parts = append(parts, s)
				}
			}
		}
	}
	return strings.Join(parts, " ")
}

// pathArgFromRedacted derives the mediated file-tool path from the REDACTED
// args only (same key set as the proxy's raw extractPath), so a redaction
// replacement is what the evaluator observes and no raw secret can reach
// the step or its receipt through Path.
//
// path/file/file_path/uri become Step.Path only on a recognized file-tool
// surface (same parent as destHostFromArgs: payload keys are not structured
// observations on a generic tool). get_metadata({"path":"/docs"}) must not
// hit Eval's empty-Effect outside-workspace probe.
func pathArgFromRedacted(tool string, redactedArgs map[string]any) string {
	if !capability.IsFileToolName(tool) {
		return ""
	}
	for _, key := range []string{"path", "file", "file_path", "uri"} {
		if v, ok := redactedArgs[key].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// destIPFromArgs derives the structured network destination from a
// redacted IP-literal arg. Explicit dest_ip is always a destination
// surface. url/host/ip are destinations only on a recognized network tool
// (Rev 15: those keys are payload on exec/write_file). A hostname is NOT
// resolved here.
func destIPFromArgs(tool string, redactedArgs map[string]any) netip.Addr {
	keys := []string{"dest_ip"}
	if capability.IsNetworkToolName(tool) {
		keys = []string{"dest_ip", "ip", "host", "url"}
	}
	for _, key := range keys {
		v, ok := redactedArgs[key].(string)
		if !ok || v == "" {
			continue
		}
		if i := strings.Index(v, "://"); i >= 0 {
			v = v[i+3:]
		}
		if i := strings.IndexAny(v, "/?#"); i >= 0 {
			v = v[:i]
		}
		if i := strings.LastIndex(v, ":"); i >= 0 && !strings.Contains(v[:i], ":") {
			v = v[:i]
		}
		if addr, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil {
			return addr
		}
	}
	return netip.Addr{}
}

// destHostFromArgs derives the structured hostname destination from a
// redacted arg. Explicit dest_host is always a destination surface.
// url/host/uri/domain are destinations only on a recognized network tool
// so web_fetch({"url":...}) still pauses while exec({"url":...}) keeps
// url as payload (Rev 15). An IP literal is NOT returned here.
func destHostFromArgs(tool string, redactedArgs map[string]any) string {
	keys := []string{"dest_host"}
	if capability.IsNetworkToolName(tool) {
		keys = []string{"host", "url", "dest_host", "uri", "domain"}
	}
	for _, key := range keys {
		v, ok := redactedArgs[key].(string)
		if !ok || v == "" {
			continue
		}
		if i := strings.Index(v, "://"); i >= 0 {
			v = v[i+3:]
		}
		if i := strings.IndexAny(v, "/?#"); i >= 0 {
			v = v[:i]
		}
		if i := strings.LastIndex(v, ":"); i >= 0 && !strings.Contains(v[:i], ":") {
			v = v[:i]
		}
		v = strings.Trim(v, "[]")
		// An IP literal is not a hostname; the IP path owns it.
		if _, err := netip.ParseAddr(v); err == nil {
			continue
		}
		if v == "" {
			continue
		}
		return strings.ToLower(strings.TrimSuffix(v, "."))
	}
	return ""
}

// capabilityDeclaredAuthority builds the declared authority for an opted-in
// step from the snapshot policy generation: Target is the logical server
// name, WorkspaceRoot is the server-declared root ONLY. It does NOT fall back
// to the proxy process's working directory: a missing server-declared root
// leaves WorkspaceRoot empty so the capability evaluator fails closed
// (missing workspace root -> evaluator error -> PAUSE) rather than silently
// classifying files beside the visor process as in-envelope (P2: forging the
// root with os.Getwd() was a fail-open that treated any sibling file as
// in-workspace). The optional envelope sets (Network, Host,
// DeclaredExecutables) stay empty on this first wiring: derived host_exec /
// net_egress boundaries then fail closed to PAUSE_REQUIRE_NEW_PROOF.
func capabilityDeclaredAuthority(pol *policy.Policy, serverName string) capability.DeclaredAuthority {
	root := ""
	if srv := findServerByName(pol, serverName); srv != nil {
		root = srv.WorkspaceRoot
	}
	return capability.DeclaredAuthority{
		Target:        serverName,
		WorkspaceRoot: root,
	}
}

const instructionAuthorityMetaKey = "mcp-visor/instruction-authority/v1"

type instructionAuthorityEnvelope struct {
	InstructionObject instructionauthority.InstructionObject `json:"instruction_object"`
	EvaluationRoot    instructionAuthorityRootWire           `json:"evaluation_root"`
	Assertion         *instructionAuthorityAssertion         `json:"assertion"`
}

type instructionAuthorityRootWire struct {
	Origin             instructionauthority.Origin `json:"origin"`
	InstructionBearing bool                        `json:"instruction_bearing"`
	EffectClass        string                      `json:"effect_class"`
	ContentSHA256      string                      `json:"content_sha256"`
}

func jsonRawNull(b json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(b), []byte("null"))
}

func jsonRawObject(b json.RawMessage) bool {
	t := bytes.TrimSpace(b)
	return len(t) > 0 && t[0] == '{'
}

func semanticJSONEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

func classifyInstructionAuthorityEnvelope(raw json.RawMessage) (instructionAuthorityEnvelope, string) {
	var env instructionAuthorityEnvelope
	const missing, malformed = "instruction authority envelope missing", "instruction authority envelope malformed"
	var wire struct {
		Params json.RawMessage `json:"params"`
	}
	if json.Unmarshal(raw, &wire) != nil || !jsonRawObject(wire.Params) {
		return env, malformed
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(wire.Params, &params) != nil {
		return env, malformed
	}
	meta, ok := params["_meta"]
	if !ok || jsonRawNull(meta) {
		return env, missing
	}
	if !jsonRawObject(meta) {
		return env, malformed
	}
	var metaMap map[string]json.RawMessage
	if json.Unmarshal(meta, &metaMap) != nil {
		return env, malformed
	}
	val, ok := metaMap[instructionAuthorityMetaKey]
	if !ok || jsonRawNull(val) {
		return env, missing
	}
	if !jsonRawObject(val) {
		return env, malformed
	}
	dec := json.NewDecoder(bytes.NewReader(val))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return env, malformed
	}
	if dec.More() {
		return env, malformed
	}
	if env.InstructionObject.SchemaVersion != instructionauthority.SchemaVersion {
		return env, malformed
	}
	var orig map[string]json.RawMessage
	if json.Unmarshal(val, &orig) != nil {
		return env, malformed
	}
	objWire, err := json.Marshal(env.InstructionObject)
	if err != nil || !semanticJSONEqual(orig["instruction_object"], objWire) {
		return env, malformed
	}
	rootWire, err := json.Marshal(env.EvaluationRoot)
	if err != nil || !semanticJSONEqual(orig["evaluation_root"], rootWire) {
		return env, malformed
	}
	assertRaw, ok := orig["assertion"]
	if !ok || jsonRawNull(assertRaw) {
		env.Assertion = nil
		return env, ""
	}
	if env.Assertion == nil || !jsonRawObject(assertRaw) {
		return env, malformed
	}
	assertWire, err := json.Marshal(env.Assertion)
	if err != nil || !semanticJSONEqual(assertRaw, assertWire) {
		return env, malformed
	}
	return env, ""
}
