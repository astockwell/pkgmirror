# Feeds replace tenants

**Status:** planned 2026-12-17. Not started. Tracked in
gh-agenticy (private tracker), label `astockwell:pkgmirror`, epic
"replace multi-tenancy with single-format feeds".

**One-line:** Drop the multi-tenant model. A pkgmirror instance
belongs to one organization, which creates any number of **feeds**.
Each feed serves exactly one package format. Feeds can be public,
private, or mixed: within one feed, packages have npm-style owners
and their own visibility.

## Why

The current design treats each tenant as an isolated namespace that
hosts one feed per format under `/api/packages/<tenant>/<format>/`.
[`docs/multi-tenant.md`](../docs/multi-tenant.md) names two target
shapes: many teams in one company, and SaaS for unrelated
organizations. In practice most companies want the first shape
without the tenant ceremony:

- several feeds **for the same format** (dev / staging / prod Python
  feeds, different upstreams, subsidiaries with different supply-chain
  requirements), which the current `UNIQUE(tenant_id, type, name)` +
  `tenant_upstreams PRIMARY KEY (tenant_id, format)` shape prevents
  without creating a tenant per feed;
- **public and private packages on one feed URL**, as
  registry.npmjs.org does, which per-tenant visibility cannot express
  (astockwell/pkgmirror#4);
- one central admin team rather than per-tenant administration.

A subsidiary that needs its own feeds is handled by a naming scheme
plus feed groups and access grants, not by a tenant boundary.

## Scoping Q&A (2026-12-17)

Recorded verbatim (answers) so the reasoning survives the
conversation it came from.

1. **Is anyone running pkgmirror today with data worth keeping, or can
   the schema and URLs change without a migration?**
   > It's pre-pre-release, so we can change anything we want with no
   > concerns for compatibility or migrations. No data/feeds are
   > currently in use.
2. **Is hosting unrelated organizations (SaaS) ever a goal?**
   > Maybe, but not in the near future.
3. **Is a feed always a single format, or could one feed serve several
   formats (like a tenant does today)?**
   > What do you mean by "format" here? Like 1 feed serving both npm
   > packages and ruby gems? I don't think that would be a good design?

   Clarified: yes, that was the question; agreed that a feed is
   **one format**.
4. **What drives multiple feeds for the same format?**
   > Having test feeds for testing (eg dev/staging/prod python feeds)
   > is one use case. Different upstreams is another. Different
   > subsidiaries with different supply chain control requirements is
   > another. I am NOT thinking about promotion between feeds.
   > However, having a feed be able to declare its "upstream/source
   > feed" is likely a needed feature (this may already be implemented).
5. **Does "mixed" mean per-package visibility within one feed, or a
   virtual feed combining several feeds?**
   > Yes: a feed where the feed's "base url" is consistent, but
   > multiple parties can publish both private and public packages.
   > I'm thinking of a registry.npmjs.org style model here. The ability
   > to multiplex/combine more than 1 upstream feed is interesting, but
   > that seems like it would have some serious access questions.
   > Worth exploring tho.
6. **Permission model, and where do groups come from?**
   > I think, to support public and private packages on the same feed,
   > they'd need to be more granular than read/write/admin? I'd lean on
   > the npm model as prior art here. SSO and OIDC can be on the road
   > map, but local users + groups can be the current MVP scope.
7. **Token scope: one feed, several, or everything the user can reach?**
   > Potentially any of these
8. **Policy rule scope?**
   > Feeds, feed groups, or org wide
9. **Delegated (per-subsidiary) admin, or one central admin?**
   > One central admin for now
10. **Signing keys (Alpine / Debian / RPM): one org key or one per feed?**
    > One key per feed seems safer/smarter?
11. **Share blobs across feeds? Quarantine scope?**
    > Yep from a storage perspective we should dedupe. Quarantines (as
    > well as controls/policies) should be the same as 8 above
12. **Per-feed quotas or rate limits?**
    > No

## Decisions

- **No tenants.** One organization per instance, implicit (no `orgs`
  table). Avoid choices that would block adding one later: "admin" is
  a role granted to users or groups, not a hard-coded global flag, and
  feed names live in a single namespace that could later be prefixed.
- **Feed = one format.** The format is fixed at creation and decides
  the URL shape, parser, index generator and permitted upstream kinds.
- **No compatibility work.** Rewrite the schema cleanly as a fresh v1,
  not a migration chain on top of the tenant schema; existing URLs
  change freely.
- **Users, groups and tokens are org-level.** Local users + local groups
  for the MVP; SSO/OIDC later. A token is scoped to one feed, a set of
  feeds, or everything its user can reach, plus permission scopes.
- **Feed groups** exist as a scoping level between a feed and the org.
- **Policy rules and quarantine** attach at feed, feed group or org
  scope and cascade most-specific-first (today's cascade gains one
  level).
- **One signing key per feed** for signed-index formats (same mechanism
  as today's per-tenant key).
- **Storage stays content-addressed and deduplicated** across all feeds.
- **No quotas or rate limits per feed** beyond what exists for upstream
  protection.
- **No promotion between feeds.**
- **Virtual / combined feeds are deferred** to a design-only step.

## Target model

| Concept | Shape |
| --- | --- |
| Feed | `name` (unique, URL-safe), `format`, anonymous-read default, optional feed group, optional upstream, per-feed signing key where the format signs indices. |
| Feed group | Named set of feeds; scope for policy, quarantine and grants. |
| User / group | Org-level, local. Groups hold users. |
| Grant | (user or group) × (feed or feed group or org) × role. |
| Token | Belongs to a user; scope = feed set or "all"; permission scopes. |
| Package | Belongs to a feed; owners (users/groups); visibility public or restricted (step 4). |
| Namespace reservation | Name prefix/pattern in a feed owned by a group (step 4). |

URLs: `/api/packages/<feed>/…` with the format implied by the feed.
OCI keeps the feed inside the image name (`/v2/<feed>/<image>/…`)
because the protocol has one `/v2/` root per host.

## Work, in order

### 1. Feeds replace tenants

Mostly mechanical: today's per-tenant scoping becomes per-feed
scoping (`tenant_id` → `feed_id` in package uniqueness, cache keys,
singleflight keys, rate-limiter keys, audit rows, signing keys).

- Fresh schema: `feeds`, `feed_groups`, `users`, `groups`,
  `group_members`, `grants`, `tokens`; `packages` keyed by
  `(feed_id, lower_name)`; per-feed upstream config replaces
  `tenant_upstreams`.
- Routing: `/api/packages/:feed/…` resolves the feed and dispatches to
  that feed's format handler; a request to the wrong format's path
  shape is a 404. OCI resolves the feed from the image name.
- Auth: org-level users, groups, tokens; feed-level roles to start
  with (read, publish, admin). The finer package-level model is step 4.
- Console + `/admin` API: feed CRUD, feed groups, users, groups,
  grants, tokens.
- Docs: replace `docs/multi-tenant.md` with a feeds document; rewrite
  `docs/auth.md`, `docs/storage.md`, the README, and every format's
  client-config examples.
- Touches every format handler (`internal/packages/*`), `internal/auth`,
  `internal/tenants` (removed), `internal/tokens`, `internal/users`,
  `internal/upstreamstore`, `internal/console`, `internal/admin`,
  `internal/db`, blackbox + integration stacks.

### 2. Feed groups + scoped policy and quarantine

- Policy rules attach to feed, feed group or org; the cascade is
  version-glob > package > feed > feed group > org within each
  evaluator; strictest decision across evaluators (unchanged).
- Quarantine decisions follow the same scope: a feed-scoped quarantine
  hides the version only in that feed; a group- or org-scoped one hides
  it in every feed in scope. Blobs stay shared regardless.
- Audit queries filter by feed and feed group.

### 3. Feed upstreams

Partly exists: each (tenant, format) has an `upstream_url` (default
from [`internal/upstream/defaults.go`](../internal/upstream/defaults.go),
overridable, host must be allowlisted). Another pkgmirror feed can
already be used as an upstream over HTTP.

- Native "upstream is feed X" (same format), resolved in-process with
  no HTTP round-trip; cycle detection.
- Upstream authentication for private upstreams (gap X5: columns
  exist in `tenant_upstreams`, code doesn't use them).
- Decide how policy applies along a chain (evaluate in every feed it
  passes through, or only in the feed serving the client).

### 4. Package ownership, visibility and namespaces (npm model)

The real design work; absorbs the investigation for
astockwell/pkgmirror#4.

- **Layered permissions.** Feed level: read, create new package
  names, admin. Package level: owners/maintainers who may publish,
  readers if restricted. Group grants on packages (npm teams).
- **Name claims.** npm: first-come for unscoped names, `@scope/`
  owned by an org. Most formats have no scopes (PyPI, RubyGems, Go;
  Maven partly via `groupId`), so the general mechanism is
  **namespace reservations**: name prefixes/patterns owned by a group.
  These also defend against dependency confusion and work alongside
  the existing `created_via` seal.
- **Restricted packages return 404** to callers without access (no
  existence leak) and are filtered out of every index, search and
  global listing per caller. On-demand index generation makes this
  possible; per-caller filtering rules out cross-caller index caching.
- **Biggest unknown: client credential behaviour.** Clients that only
  send credentials after a 401 challenge never authenticate against
  a feed that hides restricted packages behind 404. Survey every
  format before committing; the answer decides whether mixed feeds
  work for a format at all or only with pre-configured credentials.
- Implement npm first (the reference model), then roll out per format
  based on the survey.

### 5. Virtual feeds (design only)

One URL combining several feeds and/or upstreams. Open questions:
- access: what a reader of the virtual feed sees from a member feed
  they cannot read;
- resolution order when a name exists in several members (dependency
  confusion again);
- policy and audit attribution;
- per-format index merging.

Write up as its own plan after step 4 exists, since it builds on the
ownership model.

## Out of scope

Promotion between feeds; per-feed quotas; delegated (per-subsidiary)
administration; SSO/OIDC (roadmap); multi-organization SaaS.

## Related tracker work

- Publication-time epic and the cooldown trust model: policy scopes
  change from tenant to feed / feed group / org (step 2).
- Pull-through gaps: X1 `cache_only` and X5 upstream auth land in the
  per-feed upstream config (steps 1 and 3).
- Athens evaluation (astockwell/pkgmirror#2): unaffected, but an
  Athens-backed design would need per-feed scoping.
