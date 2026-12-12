# MCP Visor harness

Contract, invariants, suite check, and a **small supervised workflow tool**.

```bash
harness/check.sh
go test ./internal/workflow/ ./cmd/visor-workflow/
go run ./cmd/visor-workflow validate -task harness/tasks/template.json
```

| Path | Role |
|------|------|
| `project-contract.md` | Non-negotiables |
| `invariants.md` | Security properties → tests |
| `loop.md` | Supervised development loop |
| `check.sh` | gofmt check + vet + full tests + suite evidence |
| `tasks/*.json` | Task contracts for `visor-workflow` |
| `../cmd/visor-workflow` | validate / scope / run / verify / report |
| `../internal/workflow` | Implementation + tests |

Local workflow evidence: `evidence/workflow/<task_id>/` (gitignored, editable, not tamper-proof).

### Observer controls

Run `bash harness/probes/relay-before-deny.sh` to check that the observer detects a denied call sent to the backend in a scratch build. Set `H52_PROBE_REPS` to 1–100 (default 5).

Run `bash harness/probes/durable-allow-before-relay.sh` to compare the positive scenario with an intentionally early relay in a scratch build. The injected delay is 1000–10000 ms (`H52_PROBE_COMMIT_DELAY_MS`, default 4000). The check flags receipt more than 250 ms before the post-sync marker. It cannot rule out smaller timing differences or establish durability on other storage systems.
