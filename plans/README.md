# `plans/`

Implementation plans for features in flight or queued. Each file is the
record of decisions for a single feature; once the feature ships the
plan moves to [`implemented/`](implemented/) with post-facto notes,
and the plan stays as the canonical answer to
"why was this built this way?".

Distinct from [`docs/`](../docs/), which is the user-/operator-facing
documentation of features that **already exist**.

## In-flight

| Plan | What it covers |
| --- | --- |
| [upstream-pull-through.md](upstream-pull-through.md) | JIT pull-through for every format. Foundation, PyPI, RubyGems and Go shipped; seven formats, private upstreams and the OCI plan remain. |
| [pull-through-gaps-go.md](pull-through-gaps-go.md), [-python](pull-through-gaps-python.md), [-ruby](pull-through-gaps-ruby.md) | Remaining gaps in the three shipped pull-through adapters. |
| [feeds-replace-tenants.md](feeds-replace-tenants.md) | Drop multi-tenancy: one organization, many single-format feeds; feed groups; per-feed upstreams; npm-style package ownership and visibility within a feed. Includes the 2026-12-17 scoping Q&A. |

## Brainstorms / backlogs

Loose notes that aren't yet a concrete plan but inform what to build
next. Promote one to a real `plans/<name>.md` once it's ready to be
scoped.

| Doc | What it covers |
| --- | --- |
| [supply-chain-security-brainstorm.md](supply-chain-security-brainstorm.md) | Broader survey of supply-chain controls beyond the engine that already shipped — cooldowns, provenance, OSV, typosquat detection, tier promotion, etc. The shipped engine is the first slice of this list. |

## Implemented

| Plan | Shipped | Post-facto notes |
| --- | --- | --- |
| [supply-chain-policy-engine.md](implemented/supply-chain-policy-engine.md) | 2026-05-27 | Engine + audit log + cooldown + license allowlist + admin endpoints. 8 step-aligned commits. See the file's "Post-implementation notes" section. |
| [web-console.md](implemented/web-console.md) + [implementation plan](implemented/web-console-implementation-plan.md) | 2026-05-29/30 | PRs 0a–8. Rules dry-run preview and the §11 v2 list remain open; tenant pages superseded by the feeds plan. |
| [rubygems-pull-through.md](implemented/rubygems-pull-through.md) | 2026-05-31 | `ad8a7e6` + canary `9ea76fa`. Remaining gaps in `pull-through-gaps-ruby.md`. |
| [created-via-package-ownership.md](implemented/created-via-package-ownership.md) | 2026-05-31 | `packages.created_via` per-package marker; PyPI handler gates merge + 409s upload-against-pull-through; console badge + admin flip form; 14 new tests across 4 PRs. |
