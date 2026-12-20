# Controlled autonomy — proposed implementation

Human oversight, not mandatory specialist intervention. Preserve L1/L2 and final guardrails. Existing review-required mode and per-case authorization remain the default until validation.

## Incident brief
Expose verdict, evidence references, uncertainty, affected assets, business impact, recommended bounded actions, verification and rollback instructions in plain language. Distinguish observed facts from model inference. Never execute free-form model output.

## Response policy
Introduce opt-in policy authorization separate from model decisions. Only high/critical corroborated incidents, after the configured response deadline and absent administrator acknowledgement, may qualify. Require fresh independent evidence, typed allowlisted action, explicit scope, protected assets, rate limits, emergency stop, verified native enforcement and expiry. Unknown or missing inputs deny execution. Initially restrict to existing temporary peer block executor; never infer administrator absence from missing telemetry. Preserve manual review for ambiguous cases. Rollback removes the block but cannot undo interrupted sessions or downstream effects.

## Rollout
1. Report schema and IT usability tests.
2. Pure policy evaluator and simulation-only integration; default deny.
3. Replay false positives, stale evidence, protected assets, restart, concurrency, duplicate execution, stop and rollback tests.
4. Explicit customer opt-in and isolated native validation before enabling any live policy-driven action. No production activation in this phase.

Pilot measures missed threats, false containment, administrator task completion and time, and rollback verification. Existing public benchmark is not evidence of autonomous response safety.
