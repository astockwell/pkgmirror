# Plan: Web console for pkgmirror

**Status:** shipped 2026-05-29 / 2026-05-30 as the PR sequence in
[`web-console-implementation-plan.md`](web-console-implementation-plan.md):
PRs 0a–2c (auth `CredentialKind`, route-scoped middleware, schema v4,
password + proxy-header auth; commits older than the recent history),
PR 3 dashboard (`47ffa9a`), PR 4 tenants (`2502b30`), PR 5 packages +
quarantine (`489a891`), PR 6 audit + CSV export (`97b403c`), PR 7 rules
editor (`3828585`), PR 8 tokens + profile (`5860b76`), middleware chain
tests (`e119c1f`). Moved to `implemented/` on 2026-12-17.

Post-implementation notes
-------------------------

- **Deferred and still open:** rules dry-run preview (deferred in
  PR 7). Raw package/version delete, deferred in PR 5, shipped later
  (`bb770b8`).
- **§11 v2 list:** audit export shipped in PR 6. Still open: OIDC login,
  read-only browsing for non-admins, WebAuthn/passkeys, bulk
  operations, a production deployment plan, scoped HTMX, more UI
  components, a search palette.
- **Superseded in part:** the tenant pages and per-tenant membership
  model are replaced by
  [`feeds-replace-tenants.md`](../feeds-replace-tenants.md), which also
  covers read-only browsing through per-feed grants and puts SSO/OIDC
  on the roadmap.
- Follow-ups are tracked in the private gh-agenticy tracker
  (label `astockwell:pkgmirror`).

--- ORIGINAL PLAN BELOW ---

**Status:** ready — all open questions resolved. The remaining
work is implementation per the recipe in §9.

**Author:** assessment captured during a planning conversation;
not yet reviewed.

**Adjacent docs:** the supply-chain policy engine
([docs/supply-chain.md](../../docs/supply-chain.md)) and the existing
`/admin` REST endpoints define most of what the console will need to
expose; this plan is about the *delivery shape*, not what data the
console shows.

**Companion document:**
[plans/web-console-implementation-plan.md](web-console-implementation-plan.md)
is the file-by-file implementer's runbook — phased PR sequence,
file-level overviews, logging conventions, error-handling
conventions, flash messaging, form handling, middleware order,
testing conventions. Read this architecture plan first, that one
when actually writing the code.

---

## 1. What this plan covers

A browser-driven administrative console for pkgmirror operators:

- Overview / dashboard (per-tenant package counts, recent ingest,
  policy decisions, audit volume)
- Tenant management (CRUD, visibility, member list)
- Package browser (list, search, inspect a version, see policy
  decisions, quarantine / promote)
- Rules editor (cascading rules, dry-run a rule against past
  ingests)
- Audit log query (filter, paginate, export)
- Token management (mint, revoke, see last-used)
- User settings (own profile, own tokens)

Excludes: end-user package install instructions — those stay in
[README.md](../../README.md). The console is for **operators** of a
pkgmirror deployment, not consumers of the registries.

---

## 2. Recommendation

**Single binary.** Console handlers compile into the same
`pkgmirror` process as the registry, gated by a feature flag
(`PKGMIRROR_CONSOLE_ENABLED`, default `true`) so the console
can be stripped out cleanly.

Concretely:

- Console handlers live in `internal/console/`
- HTML templates in `templates/console/`
- Static assets (CSS/JS/favicon) in `internal/console/static/`,
  served at `/console/static/...` (namespaced under the
  console group so the routing stays clean)
- Mounted at `/console/...`
- `cmd/pkgmirror/main.go` reads the flag and wires the console
  group only when enabled

Production deployment topology (Postgres, horizontal scaling,
ingress shape, etc.) is **out of scope** for this plan. SQLite
is the local-development / PoC backend; this plan assumes
that backend. Moving to Postgres and figuring out how to
actually deploy at scale lives in a separate plan that we'll
write when that decision is on the table.

---

## 3. Why a single binary

### 3.1. SQLite is local-dev / PoC scope

We are explicitly **not** deploying pkgmirror in a
load-balanced or high-availability configuration backed by
SQLite, and this plan does not try to enable that. SQLite is
the storage layer for `make run` on a laptop and for the
docker-compose / single-VM PoC topology that everything in
this repo is currently aimed at.

A real production deployment is a future, separate decision
that would also bring Postgres along with it. When that
happens, the deployment topology (how many processes, how
ingress is split, what handles what) gets re-designed end to
end. We're not pre-deciding any of it here.

What that scope decision buys us *now*: we don't have to
design for multiple writable processes against a single
storage file, we don't have to design for cross-process
session state, and we don't have to invent a sidecar
protocol so a console pod can ask a registry pod to do
things. The whole "console talks to registry over HTTP"
failure-mode space goes away.

### 3.2. The scale isn't there yet

A pkgmirror instance handling a corporate dev org's traffic
peaks at tens of req/s. HTML rendering for an admin console is
single-digit RPS at most — operators are humans, and there are
~N of them, not N×1000. One Go process with gin handles both
without sweating; there's no real "the console is starving the
registry" pressure to design for.

### 3.3. Forgejo / Gitea pattern as evidence

Both are single binaries serving HTTP UI + Git protocol + REST
API + webhook delivery in-process, with feature flags to disable
subsystems. Their only split (`forgejo runner`) happened when
the workload was **fundamentally different** — long-running CI
execution that needed sandboxing from the web server.

We're already cribbing their package format implementations; the
deployment shape is more of the same.

---

## 4. Structure and conventions

Informed by reviewing `copilot-api/cmd/admin` (excellent
page-package convention) and `go_gin_starter` (good DSO +
central-routes idea; dropped its flat `ctr_*.go` pattern and
2-level template-dir limit). What follows is the directory
layout, route shape, template loading, styling, and the
conventions that codify how the console package grows.

### 4.1. Package layout

```
internal/console/
  console.go              # Console struct (the DSO) + New() + Register(r)
  middleware/
    session.go            # cookie session via gin-contrib/sessions
    csrf.go               # cookie-and-form-field CSRF
    requireauth.go        # gates that read identity
    requiretenant.go      # data-plane scope + role check
    requireadmin.go       # control-plane system-admin check
  pages/                  # one Go package per page-area
    home/         { home.go ; home.tmpl ; home_test.go }
    auth/         { login.go ; login.tmpl ; logout.go }
    tenants/      { list.go list.tmpl ; detail.go detail.tmpl ; members.go members.tmpl }
    packages/     { list.go list.tmpl ; version.go version.tmpl ; delete.go }
    rules/        { list.go list.tmpl ; edit.go edit.tmpl ; dryrun.go }
    audit/        { query.go query.tmpl ; detail.go detail.tmpl }
    tokens/       { list.go ; mint.go ; revoke.go }
    profile/      { view.go ; password.go }
  layouts/
    base.tmpl             # html shell: head, nav, content slot, footer
    auth.tmpl             # login/logout chrome (no nav)
  partials/
    flash.tmpl
    pagination.tmpl
    breadcrumb.tmpl
    tenantswitcher.tmpl
    ui/                   # in-house component primitives (button, card, table, form-field, alert)
      button.tmpl
      card.tmpl
      table.tmpl
      formfield.tmpl
      alert.tmpl
  static/
    css/
      input.css           # Tailwind source (imports + @theme tokens lifted from copilot-api)
      console.css         # BUILD OUTPUT, committed, embedded
    js/
      console.js          # vanilla JS sprinkles
    favicon.ico
  tailwind.config.js      # points at pages/, partials/, layouts/ for class extraction
  embed.go                # //go:embed pages layouts partials static
```

The console handlers use the same `internal/models/`,
`internal/policy/`, `internal/audit/`, `internal/tenants/`
packages the registry uses. **No HTTP between layers** — just
function calls.

Key property: **one Go package per page-area, files flat
within.** This caps the "flatness explosion" at a single page's
worth of files (typically 3–8) rather than letting `ctr_*.go`
fill the package root indefinitely.

### 4.2. The `Console` struct is the DSO

Direct port of go_gin_starter's `DataSourceOrchestration`, with
typed-field access instead of `c.MustGet("dso").(*DSO)`. Each
handler closes over `*Console`:

```go
type Console struct {
    Service    *pkgsvc.Service
    Models     *models.Store
    Tenants    *tenants.Store
    Users      *users.Store
    Tokens     *tokens.Store
    Sessions   *session.Store
    Audit      audit.Logger
    Engine     policy.Engine
    Rules      *policy.RuleStore
    Templates  *template.Template
    Middleware *middleware.Middleware
    Logger     *slog.Logger
    Config     *config.ConsoleConfig
}
```

Wins over `MustGet`: compile-time check that deps exist;
refactor-safe in any IDE; the struct is the singular "what does
a console handler need?" answer (one-line change to add a new
dep).

### 4.3. Routes: hybrid (central groups, leaves near handlers)

Two-tier discoverability — keeps go_gin_starter's
routes-in-one-place clarity for the *tree shape*, but moves leaf
declarations next to the handlers they bind.

**Level 1 — central wiring (`internal/console/console.go`):**
the entire route tree, including middleware chains and which
page package owns each subtree.

```go
func (c *Console) Register(r *gin.Engine) {
    g := r.Group("/console", c.middleware.RequireAuth())
    home.Register(c, g)
    profile.Register(c, g.Group("/profile"))
    tokens.Register(c, g.Group("/tokens"))

    admin := g.Group("/admin", c.middleware.RequireSystemAdmin())
    tenants.Register(c, admin.Group("/tenants"))
    rules.RegisterSystem(c, admin.Group("/rules"))
    audit.RegisterSystem(c, admin.Group("/audit"))

    t := g.Group("/t/:tenant", c.middleware.RequireTenantMember())
    packages.Register(c, t.Group("/packages"))
    rules.RegisterTenant(c, t.Group("/rules"))
    audit.RegisterTenant(c, t.Group("/audit"))
}
```

Reading this answers every "what's at `/console/foo`?"
question at the group + middleware level.

**Level 2 — leaf routes near their handlers (`pages/<area>/<area>.go`):**

```go
// internal/console/pages/tenants/tenants.go
func Register(c *console.Console, g *gin.RouterGroup) {
    g.GET("",           list(c))
    g.GET("/:id",       detail(c))
    g.GET("/:id/edit",  editForm(c))
    g.POST("/:id",      update(c))
    g.POST("",          create(c))
}
```

5–10 routes per page area, sitting next to the handlers they
bind. Renaming, splitting, or adding a route happens in one
file alongside the related logic; the central wiring file
stays stable as page-areas grow.

### 4.4. Per-handler typed `Data` structs

Define a small `Data` struct next to each handler. No
anonymous structs (fixes go_gin_starter's rename-refactor
pain, where a renamed handler field silently breaks the
template):

```go
// internal/console/pages/tenants/list.go
type listData struct {
    Tenants []*tenants.Tenant
    Filter  string
    Total   int
}

func list(c *console.Console) gin.HandlerFunc {
    return func(gc *gin.Context) {
        ts, _ := c.Tenants.List(gc.Request.Context())
        c.Render(gc, "pages/tenants/list", listData{Tenants: ts})
    }
}
```

Less boilerplate than templ; renames follow through to
templates via the IDE's "find symbol references" rather than
silently breaking at runtime.

### 4.5. Template loading: recursive `embed.FS` walk

Sidesteps go_gin_starter's 2-level limit (which was an artifact
of its `ParseGlob` wiring, not a constraint of `html/template`).
One-time wiring in `Console.New`:

```go
//go:embed pages layouts partials
var embeddedTemplates embed.FS

func loadTemplates(funcs template.FuncMap, overrideDir string) (*template.Template, error) {
    var fsys fs.FS = embeddedTemplates
    if overrideDir != "" {
        fsys = os.DirFS(overrideDir)  // hot-reload during dev
    }
    root := template.New("").Funcs(funcs)
    return root, fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, _ error) error {
        if d.IsDir() || !strings.HasSuffix(p, ".tmpl") {
            return nil
        }
        b, err := fs.ReadFile(fsys, p)
        if err != nil { return err }
        name := strings.TrimSuffix(p, ".tmpl")  // e.g. "pages/tenants/list"
        _, err = root.New(name).Parse(string(b))
        return err
    })
}
```

Templates are named by path: the layout is `layouts/base`,
partials are `partials/flash` and `partials/ui/button`, page
templates are `pages/tenants/list`. Handlers call
`c.Render(gc, "pages/tenants/list", data)`, which wraps the
named page in the base layout.

### 4.6. Control plane vs data plane in URLs + middleware

The architectural answer to "siloed, multi-tenant, control/data
plane":

| Plane | URL prefix | Middleware | What's there |
| --- | --- | --- | --- |
| **Cross-cutting** | `/console/` | `RequireAuth` | Home, profile, own tokens, login, logout |
| **Control plane** | `/console/admin/...` | `RequireAuth + RequireSystemAdmin` | Tenant CRUD, user CRUD, system rules, system audit, global settings |
| **Data plane** | `/console/t/:tenant/...` | `RequireAuth + RequireTenantMember(:tenant)` (read) or `RequireTenantAdmin(:tenant)` (write) | Per-tenant packages, members, rules, audit, tokens |

Mirrors the existing API surface for visual + cognitive parity:

- `/admin/...` → `/console/admin/...`
- `/api/packages/:tenant/...` → `/console/t/:tenant/packages/...`

System admins see both planes; tenant-only users see only their
tenants under `/console/t/...`. The home page lists tenants the
user has access to (the siloed view). The tenant switcher in the
layout is a partial that renders `Identity.Memberships`.

### 4.7. Three distinct middleware chains

In declining order of public-facing risk:

| Chain | Auth | CSRF | Used by |
| --- | --- | --- | --- |
| Registry | PAT (Bearer / Basic / `X-NuGet-ApiKey`) | ✗ (stateless) | `/api/packages/...` |
| Admin API | PAT (must be admin) | ✗ (stateless) | `/admin/...` |
| Console | Session cookie + role gate | ✓ | `/console/...` |

A request arriving at the registry routes with a session cookie
but no Bearer/Basic header reads as anonymous — by design. The
chains don't blur.

### 4.8. UI partials: extract on repeat-three, not upfront

Following copilot-api's `components/ui/<widget>/` directory
shape but not their full inventory:

- Start with ~5 partials in `partials/ui/`: button, card,
  table, form-field, alert
- Add a partial only when a usage pattern repeats 3+ times
- Resist building the full templui-equivalent inventory (sheet,
  popover, tooltip, collapsible, …) until those patterns
  actually appear

Each partial is a small `html/template`:

```html
{{/* partials/ui/button.tmpl */}}
{{ define "ui/button" }}
<button type="{{ .Type | default "button" }}"
        class="px-4 py-2 rounded-md {{ if eq .Variant "primary" }}bg-primary text-primary-foreground{{ else }}bg-secondary{{ end }} hover:opacity-90"
        {{ with .Disabled }}disabled{{ end }}>
  {{ .Label }}
</button>
{{ end }}
```

Used from page templates via
`{{ template "ui/button" (dict "variant" "primary" "label" "Save" "type" "submit") }}`.

### 4.9. Zero JS by default; per-page slotted scripts

Layout has a `{{ block "page-js" . }}{{ end }}` near `</body>`.
Page templates that need interactivity define it inline:

```html
{{ define "page-js" }}
<script>
  // filter-as-you-type for the audit log
  const filter = document.getElementById('audit-filter');
  // ...
</script>
{{ end }}
```

When a page needs something nontrivial (e.g. the rules dry-run
preview), ship a small `.js` file under `static/js/` and
`<script src="...">` it from the page template. No global
bundle, no JS dependency tree.

### 4.10. Tests: per-package, against a real `Console` + `httptest.NewServer`

Same shape as the existing format grey-box tests. One fixture
builder in `internal/console/testutil/` for the common
"fresh Console + fresh DB + logged-in admin session" setup.
Each page package's `_test.go` covers: 200 happy path, 401
anon, 403 wrong tenant / wrong role, 404 missing, CSRF reject
on POST without token.

### 4.11. Embed everything; env-var override for dev

```go
//go:embed pages layouts partials static
var embedded embed.FS
```

Single binary in prod, no on-disk template tree needed. Dev
override:

- `PKGMIRROR_CONSOLE_DEV_DIR=internal/console` reads templates
  and static assets from disk so edits show on refresh without
  rebuild

---

## 5. Auth is the genuinely-new piece

Today's [internal/auth/](../../internal/auth/) is PAT-only (Bearer
/ Basic / `X-NuGet-ApiKey` fallthrough). Right model for CLI
clients, **wrong model for a browser console** — operators
shouldn't type `pkm_*` tokens into HTML forms.

The console supports **two auth modes**, selected per deployment
via `PKGMIRROR_CONSOLE_AUTH_MODE`:

| Mode | When to use | What pkgmirror does |
| --- | --- | --- |
| **`proxy-header`** | Production behind a corporate auth proxy | Trusts a request header set by the upstream proxy; resolves it to an `Identity` |
| **`password`** | Laptop dev, small/standalone deployments | Built-in username + password login with argon2id, session cookies, rate-limited |

Both modes feed the same `Identity` type and the same
`RequireRead` / `RequireWrite` helpers; the choice is which
`Authenticator` impl the console's middleware chain mounts at
boot. Registry routes (`/api/packages/...`,
`/admin/...`) keep using `TokenAuthenticator` regardless
of console mode.

### 5.1. Mode A: trust-upstream-proxy-header (recommended for production)

The canonical "deploy a web app behind an SSO proxy" pattern
(known variously as **trusted header authentication**,
**forward auth**, or **reverse proxy authentication**). The
proxy terminates SSO; the app reads the resulting identity from
an agreed-upon HTTP header.

Reference table of mainstream proxies and the headers they emit:

| Proxy | Username header | Email/groups header | Signature |
| --- | --- | --- | --- |
| **oauth2-proxy** | `X-Forwarded-User` | `X-Forwarded-Email`, `X-Forwarded-Groups` | none by default |
| **Authelia** | `Remote-User` | `Remote-Email`, `Remote-Groups`, `Remote-Name` | none by default |
| **AWS ALB OIDC** | `x-amzn-oidc-identity` | `x-amzn-oidc-data` | signed JWT |
| **Cloudflare Access** | `Cf-Access-Authenticated-User-Email` | `Cf-Access-Jwt-Assertion` | signed JWT |
| **Tailscale Serve / Funnel** | `Tailscale-User-Login` | `Tailscale-User-Name` | network-layer (Tailnet only) |
| **Pomerium** | `X-Pomerium-Authenticated-User-Email` | `X-Pomerium-Jwt-Assertion` | signed JWT |
| **Vouch Proxy** | `X-Vouch-User` | `X-Vouch-IdP-Claims-*` | none by default |
| **Google IAP** | `X-Goog-Authenticated-User-Email` | `X-Goog-IAP-JWT-Assertion` | signed JWT |
| **Nginx `auth_request`** | configurable | configurable | configurable |

Vendor-neutral config:

```sh
PKGMIRROR_CONSOLE_AUTH_MODE=proxy-header
PKGMIRROR_CONSOLE_AUTH_USER_HEADER=X-Forwarded-User      # default
PKGMIRROR_CONSOLE_AUTH_EMAIL_HEADER=X-Forwarded-Email    # default; optional
PKGMIRROR_CONSOLE_AUTH_GROUPS_HEADER=X-Forwarded-Groups  # default; optional
PKGMIRROR_CONSOLE_TRUSTED_PROXIES=10.0.0.0/8,172.16.0.0/12  # REQUIRED safety knob
```

The `TRUSTED_PROXIES` allowlist is **load-bearing**. Without
it, any internet request setting `X-Forwarded-User: admin`
logs in as admin. The middleware order is:

1. Check `r.RemoteAddr` against the allowlist (or the last hop
   of `X-Forwarded-For` if behind an L7 LB — documented per
   deployment)
2. If the source isn't trusted, ignore the auth headers
   entirely (treat as anonymous)
3. Only after the IP check, read the configured user header
   and resolve the identity from `internal/users/`

Operator responsibility, documented loudly in the README: the
upstream proxy MUST strip these headers from inbound requests
before forwarding. Every proxy in the table above does this by
default, but it's the deployment's job to verify.

**Signed-header verification (Cloudflare Access, AWS ALB, Google
IAP) is deferred to v2** — inherently provider-specific, and
the trusted-IP-plus-plain-header combo covers the 90% case.

Identity resolution: when a request arrives with a trusted
`X-Forwarded-User: alice@example.com`, the console looks up
`alice@example.com` in `internal/users/` and constructs an
`Identity`. **Users are created on-the-fly** the first time a
new user is seen — the proxy is the source of truth, the
local `users` table is a cache. (System-admin role still has
to be granted explicitly by an existing admin; the first
proxy-authenticated user is *not* automatically an admin.)

If `groups` are present and a configured group claim matches a
role (e.g. `pkgmirror-admins`), the role gets applied
automatically. Otherwise the user logs in as a regular
member of the tenants they're already in.

### 5.2. Mode B: built-in username/password (laptop dev + tiny deployments)

Useful when there's no proxy in front — single-binary on a
laptop, a personal homelab, a quick demo. **Not recommended for
production** unless the deployment is genuinely behind a network
that does its own AuthN (a VPN, a Tailnet).

- Username + password against the `users` table
- argon2id hashing with standard parameters
- Rate-limited login route (sliding window, e.g. 10
  attempts/minute/IP)
- Session via gorilla/sessions `CookieStore` (see §5.4)

Schema migration (only needed if mode=password; the migration
is idempotent and applies regardless, but the columns are
nullable so token-only deployments never need to populate them):

```sql
ALTER TABLE users ADD COLUMN password_hash TEXT;     -- argon2id, nullable
ALTER TABLE users ADD COLUMN password_set_unix INT;  -- timestamp of last set
```

First login attempt for a tokenless user (e.g. created via
`PKGMIRROR_ADMIN_TOKEN` bootstrap) prompts "set a password
first" rather than rejecting.

OIDC and WebAuthn / passkeys remain **v2** items (§11) for
both modes.

### 5.3. Implementation shape

`internal/auth/` grows one new impl per mode:

```go
// Mode A
type ProxyHeaderAuthenticator struct {
    UserHeader      string
    EmailHeader     string
    GroupsHeader    string
    TrustedProxies  []net.IPNet
    Users           *users.Store
    Tenants         *tenants.Store
}

func (a *ProxyHeaderAuthenticator) Authenticate(ctx context.Context, r *http.Request) (*Identity, error) {
    if !a.isTrustedSource(r) {
        return nil, nil  // anonymous; headers ignored
    }
    user := r.Header.Get(a.UserHeader)
    if user == "" {
        return nil, nil  // anonymous
    }
    u, _ := a.Users.GetOrCreate(ctx, user, r.Header.Get(a.EmailHeader))
    mem, _ := a.Tenants.Memberships(ctx, u.ID)
    return &Identity{User: u, Memberships: mem}, nil  // Token field left nil
}

// Mode B
type SessionAuthenticator struct {
    Sessions sessions.Store  // gorilla/sessions CookieStore
    Users    *users.Store
    Tenants  *tenants.Store
}

func (a *SessionAuthenticator) Authenticate(ctx context.Context, r *http.Request) (*Identity, error) {
    sess, _ := a.Sessions.Get(r, "pkgmirror_session")
    uid, ok := sess.Values["user_id"].(int64)
    if !ok { return nil, nil }
    u, _ := a.Users.GetByID(ctx, uid)
    mem, _ := a.Tenants.Memberships(ctx, u.ID)
    return &Identity{User: u, Memberships: mem}, nil
}
```

The shared `Identity` type and `RequireRead` / `RequireWrite`
helpers don't change.

A request arriving at the registry routes (which still use
`TokenAuthenticator`) with a session cookie but no Bearer/Basic
header reads as anonymous — by design. The chains don't blur.

### 5.4. Sessions: gorilla/sessions `CookieStore` (no SQLite session table)

The stateless-cookie approach. Session data lives in the cookie
itself, encrypted + signed via gorilla/securecookie. **No
server-side session store needed** — zero schema additions for
sessions, zero DB I/O per request, natural for K8s rolling
restart with no session affinity.

Wire via gin-contrib/sessions (same library go_gin_starter uses):

```go
import (
    "github.com/gin-contrib/sessions"
    "github.com/gin-contrib/sessions/cookie"
)

store := cookie.NewStore(
    []byte(c.Config.SessionAuthKey),  // 64 bytes
    []byte(c.Config.SessionEncKey),   // 32 bytes
)
store.Options(sessions.Options{
    Path:     "/console",
    MaxAge:   int(c.Config.SessionTTL.Seconds()),
    Secure:   c.Config.UsingTLS,
    HttpOnly: true,
    SameSite: http.SameSiteLaxMode,
})

g := r.Group("/console", sessions.Sessions("pkgmirror_session", store))
```

Trade-offs to accept (both fine for our scale):

- Session data capped at ~4 KB (cookie size limit). We only need
  `{user_id, expires_at, csrf_seed}` — ample room.
- Session invalidation by-id is hard; you wait for the cookie to
  expire or rotate the signing key (logs everyone out). When the
  operator population grows to hundreds + needs fast remote
  logout, swap `CookieStore` for `RedisStore` or a SQLite-backed
  `*sql.DB` store — one-line change, same API.

A `make gen-keys` Makefile target prints fresh 64+32 byte
random values for the operator to drop into env.

Note on gorilla maintenance: the project was un-archived in 2023
by a new maintainer team; gorilla/sessions, gorilla/securecookie,
and gorilla/csrf are all on actively-maintained mainline as of
2024+. Safe to depend on.

### 5.5. CSRF: gorilla/csrf

The canonical Go CSRF library. Works with any `http.Handler`;
wraps cleanly into gin via `gin.WrapH` (or a small adapter
middleware).

Applies to **both** auth modes — the proxy-header mode is not
immune to CSRF since a state-changing form submitted from a
malicious page would still carry the user's session/proxy
cookie.

```go
import "github.com/gorilla/csrf"

csrfMW := csrf.Protect(
    []byte(c.Config.CSRFKey),
    csrf.Secure(c.Config.UsingTLS),
    csrf.HttpOnly(true),
    csrf.SameSite(csrf.SameSiteLaxMode),
    csrf.Path("/console"),
)
```

Templates access the pre-rendered hidden input via
`{{ .Base.CSRFField }}`, which the console populates in
`baseData()` via `csrf.TemplateField(gc.Request)`:

```html
<form method="post" action="/console/admin/tenants">
    {{ .Base.CSRFField }}
    <!-- ... -->
</form>
```

We deliberately do **not** ship a `{{ csrfField }}` template
func — template funcs have no way to receive the request, and
gorilla/csrf's token nonce lives there. The `BaseData.CSRFField`
path is the one true way.

Missing or stale token returns 403 with a friendly page (CSRF
failure handler configured via `csrf.ErrorHandler`).

### 5.6. Pairing with single-binary deployment (§6)

The proxy-header auth mode pairs naturally with the
single-binary recommendation: stick pkgmirror behind
oauth2-proxy / Authelia / Cloudflare Access / your-corporate-
proxy-of-choice, set two env vars, done. The auth complexity
belongs in the proxy ecosystem where it's already solved well;
the app stays small.

---

## 6. Deployment topology

Out of scope for this plan.

The single-binary, single-process model is what `make run`
gives you on a laptop and what a docker-compose / single-VM
PoC deployment looks like — console + registry + admin REST
on one listener, served behind whatever TLS terminator and
auth proxy the operator already has. That's the entire
deployment story this plan commits to.

Moving pkgmirror to a load-balanced / HA / horizontally-
scaled topology is a future decision that arrives together
with the Postgres migration, and the topology design will be
written then — not pre-baked here. Until that decision is
actively on the table, the console assumes the same single-
process model the rest of the app already assumes.

---

## 7. Templating + styling

### 7.1. Templating: `html/template` (no templ, no HTMX)

- Server-rendered via the existing gin `html/template`
  integration
- **No templ.** Would force a codegen step; we author templates
  as files for IDE-native edit + reload
- **No HTMX for now.** Full page reloads per action. Revisit in
  §11 if any specific form gets tedious

Templates are loaded recursively from `embed.FS` (see §4.5);
named by relative path (`pages/tenants/list`, `layouts/base`,
`partials/flash`, `partials/ui/button`).

### 7.2. Styling: Tailwind via standalone CLI + copilot-api's theme tokens

To reach copilot-api's look and feel **without templui** (which
would require templ):

- **Tailwind via the standalone CLI** — single Go-friendly
  binary (~25 MB), no Node toolchain. Watch mode in dev,
  one-shot for prod builds.
- **CSS theme tokens lifted from copilot-api** (the `--color-*`
  custom properties, the `--radius-*` scale, the dark-mode
  setup). These are a port of [shadcn/ui](https://ui.shadcn.com)'s
  tokens; MIT-compatible.
- **In-house partials** for repeated patterns (see §4.8),
  styled with Tailwind classes inline.

The output CSS lives at
`internal/console/static/css/console.css`, embedded via
`embed.FS`, and **committed to the repo** so:

- Prod builds don't need Tailwind installed (just `go build`)
- The unit-test CI job doesn't need Tailwind (only the dedicated
  `make build-css` step does)
- Reviewers see CSS diffs in PRs

**Trade-off accepted:** the CSS file in git churns when
templates change. Bounded surface area = bounded churn;
acceptable for an admin console.

### 7.3. Build pipeline

Makefile additions (~4 lines):

```makefile
TAILWIND ?= $(BIN_DIR)/tailwindcss

build-css: ## Compile Tailwind into internal/console/static/css/console.css
	$(TAILWIND) -i internal/console/static/css/input.css \
	            -o internal/console/static/css/console.css \
	            --minify

watch-css: ## Like build-css but watches for template changes
	$(TAILWIND) -i internal/console/static/css/input.css \
	            -o internal/console/static/css/console.css \
	            --watch
```

`tools/tailwindcss/install.sh` fetches the standalone binary
one-time per contributor; vendored to `$(BIN_DIR)/tailwindcss`
so it lives alongside our existing `dedup-package` tool.

### 7.4. The visual match — what we get vs what we skip

Lifting copilot-api's CSS theme variables + Tailwind defaults
buys us:

- Same color palette + dark mode
- Same spacing rhythm (Tailwind's default scale)
- Same typography (`font-sans` system stack)
- Same border-radius vocabulary
- Same sidebar+content app-shell shape (we rebuild their
  `AppSidebar` as a layout partial, not as a templ component)

What we **don't** get for free (defer to v2):

- Their search command palette (`SearchScript` + `search.js`)
- Their lazy-loaded HTMX sections (full pages instead)
- The full inventory of interactive components (sheet,
  popover, tooltip, collapsible) — we use native HTML
  `<details>` + minimal JS for what's needed, add a partial
  when a pattern repeats

The trade is **~80% of the visual polish for ~5% of the
toolchain commitment.**

### 7.5. Alternatives weighed

- **html/template + HTMX.** Was the prior recommendation;
  flipped because user prefers no JS framework dependency for
  v1. Tracked as a possible v2 item in §11 if a form gets
  tedious.
- **html/template only, no Tailwind.** Hand-rolled CSS would
  work but matching copilot-api's look would mean
  reimplementing their token system manually. Tailwind costs
  the same effort and lets us copy the tokens verbatim.
- **SPA (React, Svelte).** Still overkill. CRUD admin UIs
  don't justify the toolchain.
- **templ + templui (copilot-api's stack).** Would give us the
  look most quickly but requires codegen; user said no.

### 7.6. Static asset story

- `internal/console/static/` for everything served at
  `/console/static/...` (namespaced under the console group so
  routing stays clean across the future split topology)
- Bundled via `embed.FS` so deployments are single-artifact
- Cache-bust via a build-time content hash baked into the URL
  (e.g. `/console/static/css/console.css?v=<sha256>`)

---

## 8. Splitting into a second binary

Out of scope for this plan, for the same reason §6 is: any
"split the console out of the registry process" story is
entangled with multi-replica deployment, which is entangled
with the Postgres migration. None of those are happening in
the MVP and we're not pre-deciding them here.

The `PKGMIRROR_CONSOLE_ENABLED` flag means a future split
remains *possible* without anything in the MVP code blocking
it — the console package is self-contained and the flag
strips it from the binary cleanly. But the actual split is
not tracked as a follow-up task on this plan; it's part of
the future production-deployment plan.

---

## 9. Effort estimate

The auth and session work is the biggest swing of the bat; the
templates are mechanical once auth is solid.

| # | Step | Estimate |
| --- | --- | --- |
| 1 | `internal/console/session/` — gorilla/sessions CookieStore wiring + flash type gob registration | 1 hour |
| 2 | `SessionAuthenticator` + login route + logout + password set/reset + argon2id schema | 4 hours |
| 3 | CSRF middleware | 1 hour |
| 4 | `internal/console/handler.go` + layout template + base CSS | 2 hours |
| 5 | Dashboard page (read-only) | 1 hour |
| 6 | Tenant browser (list + detail) | 2 hours |
| 7 | Package browser (list + version + file detail) | 3 hours |
| 8 | Audit query page | 2 hours |
| 9 | Rules editor (with the dry-run hook from the existing rules engine) | 4 hours |
| 10 | Token management page (mint + revoke + last-used) | 2 hours |
| 11 | Tests: grey-box for session + CSRF + at least one page; e2e via `chromedp` is a stretch | 4 hours |
| 12 | Docs: README usage, DECISIONS entry capturing the §10 answers | 1 hour |

Total: ~4 days for a usable MVP. The schema migration and
session bits are load-bearing — don't skimp on them.

**See also:**
[plans/web-console-implementation-plan.md](web-console-implementation-plan.md)
recuts these 12 steps as **eight PR-sized vertical slices** (each
independently shippable + stress-loop-green) and walks file by
file through what lands in each.

---

## 10. Decisions log

All seven of the originally-open questions are resolved. They're
listed here as a one-stop reference so the DECISIONS.md entry
(§13) can be written without re-deriving the rationale.

- **Templating decided:** `html/template`, no templ, no HTMX (§7.1)
- **Styling decided:** Tailwind via standalone CLI + copilot-api
  theme tokens (§7.2)
- **Login mechanism decided:** dual-mode — `proxy-header`
  (recommended for production) + `password` (laptop dev),
  configurable via `PKGMIRROR_CONSOLE_AUTH_MODE`. OIDC remains a
  v2 item. (§5.1 + §5.2)
- **CSRF decided:** gorilla/csrf (§5.5)
- **Session store decided:** gorilla/sessions `CookieStore`
  (no SQLite session table needed). Stateless-cookie approach;
  swap for Redis/SQLite-backed store when operator count grows.
  (§5.4)
- **Listener layout decided:** same listener with route-group
  separation. One binary, one `http.Server`, one Service, one
  Ingress. Splitting the console onto its own listener is out
  of scope (§6, §8) — it's entangled with the Postgres
  migration and the future production-deployment plan, and
  doesn't need to be decided now. (§4.3)
- **Console scope decided:** admin-only for MVP. End-user-facing
  pages (per-tenant package browse without admin login) are a
  v2 item (§11.2). Limits the v1 scope and the threat model.

---

## 11. v2 / follow-up roadmap

Items intentionally deferred from the MVP:

1. **OIDC login** — per-deployment IdP config; group → role
   mapping from claims. The most-requested missing thing for any
   internal-corporate deployment.
2. **End-user / read-only tenant browse** — non-admin users
   browsing what's in a tenant they have read access to. Limits
   scope of v1.
3. **WebAuthn / passkeys** — once OIDC is in, native passkey
   support is a small additional layer.
4. **Audit log export** (CSV / JSON streaming, with date-range
   filter).
5. **Bulk operations** — quarantine all versions of a package
   matching a glob, promote all-versions, etc. (rules engine
   covers this via patterns today; UI surfacing is the gap.)
6. **Production deployment plan** — picking a real database
   (Postgres is the obvious candidate), deciding how to deploy
   at scale (multi-replica registry, separate console deployment
   if warranted, ingress shape, rate-limit policy, etc.). This
   is its own plan written when the decision is on the table;
   nothing in this MVP commits to any particular shape.
7. **HTMX (re-introduce, scoped)** — if any specific form is
   meaningfully worse with full-page reloads (rules editor with
   live dry-run preview is the most likely candidate), add HTMX
   for that page only. Don't blanket-introduce.
8. **Full templui-equivalent component inventory** — sheet,
   popover, tooltip, collapsible, etc. Grow `partials/ui/` to
   match copilot-api's depth only if usage justifies it.
9. **Search command palette** — copilot-api's `SearchScript` +
   `search.js`. Cmd-K "go to anything" navigation. Nice-to-have
   once we have >20 page types.

---

## 12. Risks and unknowns

- **Password storage is a new responsibility.** argon2id with
  proper parameters is straightforward, but it adds a real
  attack surface (login brute-force, credential stuffing). Need
  to add rate limiting on `/console/login` from day 1.
- **CSRF is easy to get wrong.** Home-growing is fine but the
  test surface needs to actually probe the failure modes
  (missing token, stale token, cross-tenant token reuse).
- **The "console disabled, registry only" mode** must continue
  to serve the existing `/admin/...` REST routes — those are
  the PAT-authenticated programmatic interface and they're not
  going away when we add a UI. Keep them as a parallel surface,
  not a console-internal API.
- **Tailwind CSS file churns in git.** Every template change
  that adds or removes a class produces a CSS diff. Bounded by
  the admin console's modest surface area but worth naming.
  Mitigation: a CI job (or commit hook) that rebuilds CSS and
  fails the PR if the committed file is stale.
- **Visual match to copilot-api is approximate, not pixel-for-
  pixel.** Their app uses templ-driven components (which we
  can't reuse) and lazy-loaded HTMX sections (which we chose
  not to). The CSS tokens transfer cleanly; component-level
  behavior may diverge in small ways. Don't promise users
  byte-identical visuals.
- **embed.FS doesn't update on file save during development.**
  The env-var override (§4.11, Q6) is what makes hot iteration
  possible; needs to be wired before the first page lands.

---

## 13. Acceptance criteria for "MVP shipped"

- `PKGMIRROR_CONSOLE_ENABLED=true` (default) wires the
  `/console` and `/static` route groups; `false` strips them
  cleanly with no leftover routes
- **Auth mode A (`proxy-header`):** a request from a
  `PKGMIRROR_CONSOLE_TRUSTED_PROXIES`-matching source with the
  configured user header set resolves to that user's `Identity`
  and renders the home page; the same request from a non-trusted
  source treats as anonymous regardless of header presence
- **Auth mode B (`password`):** `/console/login` accepts
  username + password; argon2id hashing; on success the
  gorilla/sessions cookie is set with `HttpOnly` + `SameSite=Lax`;
  login rate limit fires after 10 attempts/min/IP
- `/console/dashboard` renders without errors for a freshly-
  authenticated admin against a fresh `make run`-style instance
  in both auth modes
- Tenant browser, package browser, audit page, rules editor,
  and token management page all read-render-and-edit per their
  scope
- CSRF token (gorilla/csrf) enforced on every state-changing
  form in both auth modes; missing/stale token returns 403
  with a friendly page
- Session expires after the configured TTL
  (`PKGMIRROR_SESSION_TTL`, default 24h); a request with an
  expired cookie redirects to login (mode B) or re-reads from
  proxy header (mode A)
- Schema migration adds `password_hash` + `password_set_unix`
  columns idempotently; mode A deployments never touch them
- `make build-css` produces `internal/console/static/css/console.css`
  byte-identically on a clean checkout; the committed file
  matches
- `PKGMIRROR_CONSOLE_DEV_DIR=internal/console` overrides the
  embed and serves edits-without-rebuild for both `.tmpl` and
  static assets
- `make gen-keys` prints fresh random session-auth + session-enc
  + CSRF keys for the operator to drop into env
- Visual match to copilot-api: same color palette, sidebar+content
  app shell, dark mode toggle. Pixel-fidelity not required
- Stress loop (`go test ./... -count=1` × 10) green
- README has a "Using the console" section with screenshots,
  the `PKGMIRROR_CONSOLE_ENABLED` flag, the
  `PKGMIRROR_CONSOLE_AUTH_MODE` flag and per-mode setup
  (including proxy-header examples for oauth2-proxy + Cloudflare
  Access + AWS ALB), and the `make build-css` /
  `make watch-css` workflow documented
- DECISIONS.md entry capturing all seven §10 decisions + the
  auth tri-mode + the schema migration + the Tailwind + the
  page-package convention
- [docs/auth.md](../../docs/auth.md) updated to document the
  three middleware chains (Registry / Admin API / Console) and
  the two console-side auth modes
