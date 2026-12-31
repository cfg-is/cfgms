# ADR-021: Identity Assurance Levels and Step-Up Authentication

**Status:** Accepted

**Date:** 2026-07-16

**Deciders:** Founder, Architecture

**Related:** Epic #6075 (Amendment 10 — software authenticators for dedicated agent accounts). [014](014-cfg-sessions-and-credential-unlock.md) (`cfg` admin sessions — Bearer-token principals gain an assurance level here; its `IdleTimeout`/`AbsoluteTimeout` remain and cover the walked-away case). [018](018-web-session-semantics.md) (web-session semantics — the cookie session this ADR levels). [006](006-module-packaging-and-distribution.md) (module approval is the highest-blast-radius action gated by this ADR). Auth-tier policy epic #1419 (`authTier` / `tier3Permissions` — **superseded by this ADR**, see Migration). Epic #2713 (web UI management — surfaced the gap this ADR closes). Epic #2051 (SaaS cluster — **closed without covering sessions**; `pkg/session/contract.go:95` still defers the durable store to it, incorrectly — see Sequencing). Epic #2735 / story #2736 (durable session store — **this ADR's epic is blocked on it**). Epic #2737 (implements this ADR). Stories #2728, #2732 (module approval REST + UI — **held pending this ADR**). `features/rbac/jit` (unwired JIT access — complementary, not superseded; see Context).

---

## Context

### The current model collapses three authentication strengths into one bit

`Principal.IsAdmin` (`features/controller/api/middleware.go:54-59`) is a single
boolean, and three very different authentication paths all set it to `true`
(`middleware.go:50-53`):

| Path | Credential | Real strength |
|---|---|---|
| mTLS admin cert | Possession of a private key, often file- or HSM-backed | Strong; not phishable |
| `cfg`-CLI Bearer session (ADR-014) | Opaque token from a credential login | Medium; bearer token |
| Web session cookie (ADR-018) | Opaque token in an `HttpOnly` cookie | Medium; phishable at the login step |

Only API-key principals are always `IsAdmin == false`.

The sole authorization gate above ordinary permissions is
`requireTier(TierMTLSOnly)`, whose entire check is:

```go
if principal == nil || !principal.IsAdmin {  // auth_tiers.go:51-58
```

Because a web-session Principal is constructed with `IsAdmin: true`
**unconditionally** (`middleware.go:370-375`), **a browser session passes every
Tier-3 gate**. `server.go:570-573` states this outright: "no tier-3 wrapper needed
because session-token principals also have IsAdmin==true."

### Three consequences, all bad

1. **The name and comment lie.** `auth_tiers.go:17` documents `TierMTLSOnly` as
   "mTLS admin cert required; API-key callers rejected even with matching
   permissions." The second clause is true. **The first is false.** The gate's
   real and only effect is *excluding API-key callers* — which is a meaningful
   boundary, but not the one the name advertises. This is not a cosmetic defect: a
   comment that misstates an auth gate's semantics in a security-critical file is
   worse than no comment, because it is believed. During the decomposition of epic
   #2713 it caused two independent reviewers to reach the wrong conclusion about
   what a story could do, and two stories were briefly scoped to a crippled design
   on the strength of it.

2. **A phished session has the full privileged surface.** CLAUDE.md's threat model
   states that "admin accounts may be phished or taken over for short periods,"
   and that rarely-touched settings should "bound the blast radius of admin or
   controller compromise." Today nothing does. A stolen `__Host-cfgms_session` cookie
   confers module-bundle approval — arbitrary code on every managed endpoint —
   indistinguishable from an admin holding a hardware-backed cert. The one gate
   that appears to bound this does not.

3. **It is load-bearing on an unwritten assumption.** `requireTier` is safe today
   *only* because every web account is an admin account
   (`handlers_web_accounts.go` calls them "Web-admin account provisioning
   endpoints"). The day a non-admin web account type is added, **every Tier-3
   endpoint silently opens to it** — no code change, no failing test, no review
   signal.

### Nothing exists to build on

Verified against `develop` (2026-07-16):

- **No continuous authentication or authorization work exists.** No continuous
  access evaluation, no device posture, no device binding, no re-auth or step-up
  machinery. (The `risk_score` fields in `pkg/dna/drift` are
  **configuration**-drift scoring — unrelated to identity.)
- **No WebAuthn / FIDO / passkey anywhere**, including `go.mod`. Net-new.
- **Sessions carry no device or network context.** `pkg/session.Session`
  (`contract.go:31-39`) holds only ID, ConnectionName, PrincipalID, TenantID,
  IssuedAt, LastActivity, AbsoluteExpiresAt. `RemoteAddr` and `User-Agent` are
  logged (`handlers_web_session.go:138,152,223,287`) but never stored — so there is
  nothing today against which "has this device or location changed?" could be
  evaluated.
- The one device-ish binding that does exist is `Principal.CertFingerprint`
  (`middleware.go:62`), and only for mTLS principals.
- ADR-014 already provides `IdleTimeout: 15m`, `AbsoluteTimeout: 8h`
  (`pkg/session/contract.go:53`) — the "admin walked away" case is covered.

**One adjacent system existed, was unwired, and has since been deleted.**
`features/rbac/jit` was a complete, tested Just-In-Time access implementation —
time-bounded grants (`JITAccessGrant`), approval workflows, an approver registry,
notifications, audit integration, an optional durable `business.SessionStore`
backing, and a `WorkflowProvider` hook documented as supporting "risk-based"
policy. It had **zero production callers**: only its own tests imported the
package.

JIT was **complementary to this ADR, not overlapping**, and the distinction
mattered:

| | Question answered |
|---|---|
| **JIT access** (formerly `features/rbac/jit`) | "You do not normally hold this permission — may you borrow it, for a while, with approval?" |
| **Assurance** (this ADR) | "You hold this permission — are you really you, on the same device, and did you mean to do this?" |

They would have composed (a JIT grant could itself carry an assurance
requirement), but neither subsumed the other, and this ADR does **not** depend on
JIT. This ADR left the wire/keep/delete decision to a future story; that story
was Issue #4328, which recorded a capability map on Issue #4330 — for the
request-and-approve workflow, staged approval, and grant lifecycle behavior worth
keeping — and then deleted `features/rbac/jit`, `features/rbac/delegation.go`,
and the conditional-permission path as unreachable. Any temporary-elevation work
that follows from the capability map extends the live tenant-crossing grant path
(`features/controller/api/handlers_tenant_crossing.go`), not a revived or
reinvented sibling package.

### What is actually needed

The distinction that matters is not *transport* (mTLS vs cookie) — it is **how
strongly the human at the other end was authenticated, whether that device is still
demonstrably the same one, and whether a human deliberately authorized this
particular action**. Some actions (listing stewards) are fine behind any
authenticated session. Others (approving a module bundle that will execute
fleet-wide) should require phishing-resistant proof and a deliberate human gesture.

Note that these are three separate properties, and the design below keeps them
separate rather than collapsing them into a clock:

| Property | Answered by | Not answered by |
|---|---|---|
| How strongly was this principal authenticated? | Authenticator type (level) | Elapsed time |
| Is this still the same principal on the same device? | Cryptographic device proof | IP/User-Agent signals (spoofable by a cookie thief on the same network); elapsed time |
| Did a human deliberately authorize *this action*? | A user-presence gesture | Continuity; elapsed time |

---

## Decision

### 1. `Principal` carries an assurance level, not an admin bit

Replace `Principal.IsAdmin` with an **assurance level** plus the timestamp of the
authentication that established it:

```go
type AssuranceLevel int

const (
    AssuranceMachine  AssuranceLevel = 0 // Non-interactive credential (API key)
    AssuranceBasic    AssuranceLevel = 1 // Human, password-authenticated (phishable)
    AssuranceStrong   AssuranceLevel = 2 // Human, phishing-resistant + device-bound
)

type Principal struct {
    // ...
    Assurance    AssuranceLevel
    LastProvenAt time.Time // when the device key last proved this Assurance (silently or by gesture)
}
```

| Level | Established by |
|---|---|
| `AssuranceMachine` | API key |
| `AssuranceBasic` | Username/password → web session cookie (ADR-018) or `cfg` Bearer session (ADR-014) |
| `AssuranceStrong` | WebAuthn platform passkey; FIDO2 roaming hardware token; **or** mTLS client certificate |

**TOTP does not reach `AssuranceStrong`.** It is not phishing-resistant — a
real-time phishing proxy relays the code. TOTP may be added later as a factor that
strengthens `AssuranceBasic` against credential stuffing, but it must never satisfy
a `AssuranceStrong` requirement.

**mTLS client certificates are `AssuranceStrong`.** The certificate remains the
`cfg`/automation path to privileged actions. Browser mTLS is *permitted* but not
the intended browser path — client-certificate selection UX in browsers is poor;
WebAuthn is the browser-native answer.

### 2. Sensitive actions declare a minimum level; a few also demand human presence

`tier3Permissions` (`auth_tiers.go:20-42`) is already a registry of permissions
that "require something stronger." It is **generalized**, not replaced by a
parallel system:

```go
// Was: tier3Permissions map[string]struct{}
// Now: the minimum assurance — and, for a narrow catastrophic set, a demand for
// a fresh human-presence gesture — required to exercise each permission.
var permissionAssurance = map[string]Requirement{
    "module:approve":       {Min: AssuranceStrong, RequireUserPresence: true},
    "module:reject":        {Min: AssuranceStrong, RequireUserPresence: true},
    "publisher-trust:add":  {Min: AssuranceStrong, RequireUserPresence: true},
    "web-account:create":   {Min: AssuranceStrong},
    "web-account:delete":   {Min: AssuranceStrong},
    "steward:decommission": {Min: AssuranceStrong},
    // ... every current tier3Permissions entry maps here
}
// Anything absent from this map requires only its ordinary permission grant.
```

**There is deliberately no blanket `MaxAge` timer.** An earlier draft required
`AssuranceStrong` re-established within 15 minutes, on the `sudo` analogy. That is
rejected for three reasons:

1. **It duplicates an existing control.** ADR-014 already ships `IdleTimeout: 15m`
   and `AbsoluteTimeout: 8h` (`pkg/session/contract.go:53`). The "admin walked
   away" case is already covered; a freshness timer adds nothing there.
2. **It taxes exactly the wrong behavior.** A fixed timer only ever interrupts
   *continuous legitimate work* — re-authenticating every 15 minutes during an
   incident is how a control teaches people to resent and route around it.
3. **It does not stop the attack it appears to stop.** Malware or a hijacked
   browser on the admin's own machine is inside every timer window the admin is
   inside. A clock does not distinguish the human from the malware sharing the
   session.

**Assurance is maintained by continuity, not by a clock** (Decision 3), and the
small set of catastrophic actions is gated on **human presence**, not on age
(Decision 4). These are different properties and the distinction is load-bearing:
continuity answers *"is this the same principal on the same device?"*; presence
answers *"did a human deliberately authorize this specific action?"* No amount of
continuity establishes the second.

**Reads stay out.** The existing registry contains **zero** list/read entries
across all eight resources it covers — reads are categorically outside the
elevated surface by design, and `GET /rbac/roles` / `GET /api-keys` are
permission-gated only. That property is preserved: `permissionAssurance` gates
mutations, never reads.

### 3. Assurance is maintained by silent device proof, not by a timer

`AssuranceStrong` persists for the life of the session **as long as device
continuity holds**. Continuity is established by **cryptographic proof, not by
signals**: a silent WebAuthn assertion (`userVerification: "discouraged"`) against
the credential that established the session. The private key never leaves the
authenticator's TPM/Secure Enclave, so a successful assertion proves *this
request comes from the device that authenticated* — and it does so with **no user
gesture, no modal, nothing the operator sees**.

The controller re-proves silently when continuity is in doubt: on a network-context
change (Decision 5), after a long gap in activity, or on a configurable interval.
`LastProvenAt` records the last successful proof. A failed or impossible assertion
downgrades the session to `AssuranceBasic`.

**Why proof and not signals.** Source IP and `User-Agent` are the intuitive
"is it the same device?" check and they are **not sufficient**. A session cookie is
a bearer token: an attacker who steals it and replays from the same network with a
copied `User-Agent` is *indistinguishable by signals*. Signals are corroboration;
only the key is proof. (This is also why the model needs net-new session state —
see Consequences: `pkg/session.Session` records no device or network context today,
and `RemoteAddr` is only ever logged.)

**Why no blanket timer** — see Decision 2. Silent re-proof gives the property a
timer was reaching for (this is still the same authenticated device) without the
property a timer actually delivers (interrupting whoever is working right now).

### 4. Catastrophic actions require a fresh human-presence gesture

A narrow set of permissions carries `RequireUserPresence: true`. These demand a
WebAuthn assertion with `userVerification: "required"` — an actual touch of the
key — taken **for that specific action**, regardless of session continuity.

This is not a stricter version of continuity; it answers a **different question**.
Continuity establishes *this is the same principal on the same device*. Presence
establishes *a human is here and deliberately authorized this*. The gap between
them is exactly the attack that continuity cannot see: **malware or a hijacked
browser on the admin's own machine** has the same device, same location, same
session, and perfect continuity. A timer would not have caught it either — the
malware operates inside the admin's own window. Only a gesture the malware cannot
produce distinguishes them.

The set is deliberately tiny — actions whose blast radius justifies interrupting a
human every single time:

- `module:approve` / `module:reject` — an approved bundle is code that executes on
  every managed endpoint. This is the largest blast radius in the system (ADR-006).
- `publisher-trust:add` — grants an entire publisher standing authority.
- `registration:approve-by-cidr` — one call admits every pending steward whose source
  IP falls in a range, and RFC1918 ranges collide across tenants, so the match set is
  a trust-boundary decision rather than a convenience filter. The read-only preview
  (`GET /registration/approve-by-cidr/preview`) is *not* presence-gated, so the
  gesture is spent once, on a match set the operator has already inspected.

Everything else in `permissionAssurance` is gated on level alone. **Growing this
set is a founder decision, not a reviewer's judgement call** — every addition
spends operator patience, and a control that fires too often gets designed around.

The resulting operator experience: *work all day, never re-authenticate; touch your
key when you approve a module bundle.*

### 5. Network context is a signal that downgrades, never a hard lock

A change in the session's source IP **downgrades the session's effective assurance
to `AssuranceBasic` and clears `LastProvenAt`**, so the next sensitive action
triggers a silent re-proof (Decision 3) — or a step-up (Decision 6) if silent proof
fails. The session is not killed.

Hard-locking a session to its initial IP is explicitly rejected: it breaks on
mobile roaming, corporate NAT egress rotation, CGNAT, and VPN reconnect —
generating lockouts during legitimate work — while an attacker behind the same
egress is unaffected. The device-bound key is what actually defeats cookie replay
from another machine; IP is corroboration, not proof.

This shape is deliberately extensible: `Assurance` is **computed and
re-evaluatable**, so additional zero-trust signals (device posture, EDR health,
impossible travel) can feed the same downgrade path later without redesign. A
broader continuous-evaluation pipeline is **not** in v1 (see Non-Goals) — but
Decision 3's silent re-proof is itself the first increment of one, and the
mechanism the rest would hang off.

### 6. Insufficient assurance returns a step-up challenge, not a refusal

When silent proof cannot satisfy the requirement — no credential on this device,
assertion failed, or the action demands presence (Decision 4) — the caller does
**not** get an opaque 403. The endpoint returns a challenge the client can satisfy
and retry:

```
HTTP 401 Unauthorized
WWW-Authenticate: CFGMS-StepUp realm="cfgms", required="strong", presence="required"
{ "error": "step_up_required", "required_assurance": "strong", "user_presence": true }
```

- **Web UI:** presents a WebAuthn re-authentication modal; on success the session's
  `Assurance`/`LastProvenAt` are raised server-side and the action is retried.
- **`cfg` CLI:** prompts for the security key, or fails with an actionable message
  naming the required level when non-interactive.
- **API-key callers:** cannot step up — `AssuranceMachine` is terminal. They
  receive a plain 403. **Automation cannot self-elevate to approve a module
  bundle**; this preserves the one real boundary the current Tier-3 gate provides.

Step-up is chosen over hard refusal deliberately. Hard refusal pushes admins to
start every session at the highest level and keep it open all day — which
maximizes the lifetime of the most valuable credential and defeats the purpose.

---

## Non-Goals

- **No OIDC / SSO / federation.** Consistent with ADR-018. WebAuthn here is local
  to the controller — a credential registered against a CFGMS account, not an
  external IdP.
- **No continuous access evaluation in v1.** Assurance is computed at
  authentication, on silent re-proof, on step-up, and on the IP-change downgrade.
  A broader signal pipeline (device posture, EDR health, impossible travel) is a
  later increment the model is shaped to accept — Decision 3's silent re-proof is
  the first increment of it and the mechanism the rest hangs off.
- **No TOTP as a high-trust factor** (see Decision 1).
- **No hard IP locking** (see Decision 5).
- **No blanket re-authentication timer** (see Decision 2).
- **No new credential storage backend.** WebAuthn credentials are public keys —
  they extend the existing web-account record; they do not need secret storage.
- **No protection against a host-compromised controller substituting what the
  operator sees or acts on.** Every mechanism in this ADR — WebAuthn verification,
  assurance-level computation, the `RequireUserPresence` gesture, session state —
  executes on the controller. A controller compromised at the host level can serve
  the operator arbitrary content (e.g. a benign-looking module description while
  approving a different bundle) and the operator's step-up gesture or presence
  touch will not detect the substitution; it authenticates *that a human acted*,
  not *that the human saw the truth*. This is an accepted non-goal of the
  assurance model, not a gap introduced by it — no browser-side control can verify
  the honesty of the server rendering its UI. **The audit trail is not a
  compensating control for this scenario.** `pkg/audit`'s chain (ADR-004) is
  tamper-evident only against an actor who does not hold its HMAC key; the key is
  loaded from the controller's own secrets store, so a host-compromised controller
  holds it and can rewrite its own audit history into a chain that verifies (see
  ADR-004's [Adversary Bound](004-audit-chain-integrity.md#adversary-bound-issue-3727),
  Issue #3727). Where this ADR or any other names "the audit trail" as backstopping
  a compromised-controller scenario, read that claim as bounded by ADR-004: it
  detects storage-layer tampering by an actor without the key, not tampering by the
  controller itself.

---

## Consequences

### Positive

- A phished cookie no longer confers fleet-wide code execution. The dominant
  browser risk (ADR-018 names XSS token exfiltration as exactly this) is bounded:
  a stolen session is `AssuranceBasic` and cannot approve a module bundle without
  a device-bound key the attacker does not hold.
- The gate stops lying. `permissionAssurance` enforces what its name says.
- The unwritten "every web account is an admin account" assumption stops being
  load-bearing. A future non-admin web account type is a level, not a silent
  privilege grant.
- Automation is bounded by construction: `AssuranceMachine` is terminal and cannot
  step up.
- **Malware on the admin's own machine is bounded too** — the case no timer and no
  continuity check reaches. `RequireUserPresence` demands a gesture the malware
  cannot produce, for exactly the actions where that matters.
- **The control fires rarely.** Silent re-proof means an operator working
  continuously is never interrupted; the only prompt is a key touch when approving
  a module bundle. A control that fires rarely is a control that survives contact
  with operators instead of being designed around.

### Negative / costs

- **Breaking change, taken deliberately.** `Principal.IsAdmin`, `authTier`,
  `requireTier`, and `tier3Permissions` all change or disappear. Per the pre-GA
  policy this is a hard replacement — no shim, no dual-gate transition, no
  deprecation window.
  Note (2026-11-25): the pre-release clean-break rule (no migration path for a breaking change) was the rule in force when this decision was made. It was retired on 2026-11-17. The current rule is [`develop` stays deployable](../../product/vision.md#principles).
- **Sessions gain device-continuity state that does not exist today.**
  `pkg/session.Session` (`contract.go:31-39`) records only ID, ConnectionName,
  PrincipalID, TenantID, IssuedAt, LastActivity, AbsoluteExpiresAt — **no device
  identity and no network context.** `RemoteAddr` and `User-Agent` are only ever
  logged (`handlers_web_session.go:138,152,223,287`), never stored. Decisions 3 and
  5 require binding a session to the credential that established it and recording
  network context to detect change. This is net-new state on a struct that is
  currently in-memory only (the store drops on controller restart; a durable/shared
  store is deferred to #2051) — a shared store makes this state a cross-node
  concern.
- Every current Tier-3 route's tests change shape (403 → 401 + challenge).
- The web UI gains a re-authentication modal and a retry path — real work in every
  story that touches a mutating admin surface.
- `cfg` gains a step-up prompt and a non-interactive failure mode that must be
  scriptable (an operator running `cfg` in CI needs a comprehensible error, not a
  hang).
- WebAuthn registration/recovery becomes a first-class flow: an admin who loses
  their only authenticator must have a recovery path that is not itself a
  downgrade attack. **This is the hardest problem in this ADR and must be designed,
  not discovered.**

### Migration

`authTier` (0–3) and `tier3Permissions` are **superseded**. Every existing
`requireTier(TierMTLSOnly)` route becomes an entry in `permissionAssurance`
requiring `AssuranceStrong`. The `TierMTLSOnly` constant, its misleading comment,
and the `requireTier` middleware are deleted rather than deprecated.

The startup scan referenced in `auth_tiers.go:20-22` ("S4's startup scan reports
keys holding any of them") is preserved in intent: it becomes a scan reporting API
keys granted permissions that `permissionAssurance` marks as requiring a level
above `AssuranceMachine` — such grants are unsatisfiable and should be surfaced as
configuration errors at boot.

---

## 7. Bootstrap and recovery ride the existing mTLS cert root of trust

> **Amended 2026-07-24 — see [Amendment 1](#amendment-1-2026-07-24-browser-passkey-self-enrollment-for-accounts-without-a-phishing-resistant-authenticator).** The absolute in this section — *"the browser never sees credential enrollment"* — was too strong and made CFGMS not fully web-manageable: a web-only, password-only admin could never obtain a first passkey and so could never reach `AssuranceStrong` from a browser. Amendment 1 permits **first-passkey self-enrollment from the browser for an account that holds no phishing-resistant authenticator** (an *upgrade*, with nothing to downgrade), while keeping this section's anti-downgrade rule intact for every account that already has one, and keeping the **cert path** as the recovery route for a *lost* sole authenticator.

An admin obtains their first strong authenticator — and replaces a lost one — by
**registering a passkey via `cfg`, authenticated with their mTLS admin cert.**

This is the one design constraint the whole model rests on, because **every obvious
recovery path is a downgrade attack**: if a phishable credential (password + email)
can mint a phishing-resistant one, then phishing the password still yields
everything and the model is decorative. The cert path avoids that by construction:

- The cert is already `AssuranceStrong` — re-enrolling from it is not a downgrade.
- The cert is already the root of trust: it is how `cfg` authenticates and it
  already satisfies every current Tier-3 gate. **This adds no exposure** — whoever
  holds the cert file is already omnipotent today. The ADR names the existing root
  of trust rather than inventing a second one.
- **The browser never sees a client certificate.** The cert stays in the CLI where
  it already lives, so this does not reintroduce the browser client-cert selection
  UX that Decision 1 rejects.

Bootstrap and recovery are therefore the same flow: `cfg`, cert, register passkey.
A fresh controller's first admin has a cert by definition — that is how the
controller is administered.

**Consequence to accept deliberately:** the admin cert file becomes the credential
that can mint browser authenticators. It should be protected accordingly (HSM/OS
keystore where available). This is a restatement of today's reality, not a new risk.

## 8. Automation is terminal at `AssuranceMachine` — no exception mechanism

No automated or non-interactive flow legitimately needs a permission in
`permissionAssurance`. API-key principals therefore **cannot step up, and no
elevation escape hatch is provided**. A CI pipeline cannot approve a module bundle,
add a trusted publisher, provision an account, or decommission a steward.

This is stated as a decision rather than left implicit so that a future
implementer who hits the wall treats it as the design working, not a gap to route
around. If an automated flow ever genuinely needs one of these, that requires a new
ADR — a scoped, audited machine-elevation grant — not a weakened gate.

> **Superseded in part by [ADR-036](036-scoped-automation-grants-and-pre-approved-content.md) (2026-10-23).** ADR-036 defines that scoped, audited machine-elevation grant: an automation grant, configured once by an admin with a presence tap, that can read and run pre-approved scripts and workflows within one tenant per run. It never reaches a permission that requires presence. Everything else in this section stands.

---

## Sequencing: blocked on a durable session store

Decisions 3 and 5 add **device-continuity and network-context state to
`pkg/session.Session`**, which records neither today (`contract.go:31-39`). That
state must not be built on the current `MemStore`.

**This ADR's epic is blocked on a durable/shared session store for `pkg/session`
covering both managers** (`sessionManager` for `cfg`, `webSessionManager` for the
browser — `server.go:126,128`). Rationale: continuity state on a per-node in-memory
store means a node failover looks like a device change and **downgrades every
session at once**; and building the state twice — once on `MemStore`, once on the
durable store — is waste we can see coming.

**That work was orphaned and is now scheduled.** `pkg/session/contract.go:95` defers
it to "the SaaS cluster story (#2051)", but **#2051 is CLOSED and its scope never
included sessions** — its success criteria cover DNA/fleet, config, and audit
durable state only. The deferral pointer is stale and points at an epic that never
owned the work.

It now has an owner: **epic #2735** (durable controller session store), story
**#2736** — which also corrects the stale comment. **This ADR's epic (#2737) is a
hard dependent of #2736** and must not begin implementation until it merges.

Note this is distinct from `pkg/storage/interfaces/business.SessionStore` (durable,
with `database` and `sqlite` providers), which is a different type for a different
purpose — used by `cmd/cfg/cmd/session_token.go` (and, until Issue #4328 deleted
it, by the unwired `features/rbac/jit`).
Whether the `pkg/session` durable store reuses it or defines its own is an
implementation question for that story.

---

## Remaining tunables (founder-set)

These do not block decomposition and are config, not design:

1. **The `RequireUserPresence` set** — `module:approve`, `module:reject`,
   `publisher-trust:add`. Every addition spends operator patience, and a control
   that fires too often gets designed around; the set should stay small enough that
   a key touch always feels proportionate to what it authorizes. **Growing it is a
   founder decision, not a reviewer's judgement call.**
2. **Silent re-proof cadence** — re-prove on network-context change, after an
   activity gap, and otherwise on a ~5-minute interval. Unlike a step-up timer this
   is invisible to the operator, so it can be aggressive at no UX cost. When silent
   proof is impossible (no credential available on this device), fall back to
   `AssuranceBasic` and step up on the next sensitive action.

---

## Per-tenant tightening of `permissionAssurance` (Issue #2845)

The `permissionAssurance` map in `features/controller/api` is a global registry —
the same floor applies to every tenant. Operators may need stricter floors for
specific tenants (e.g. a managed tenant with elevated security requirements).

**Storage substrate (Issue #2845):** `business.AssurancePolicyStore`, defined in
`pkg/storage/interfaces/business`, stores a set of `AssurancePolicyOverride`
entries per tenant. Each entry carries a `PermissionID`, an optional `MinOverride`
(`*int`, mirroring `session.AssuranceLevel` values: 0=Machine, 1=Basic, 2=Strong),
and a `RequireUserPresence` flag. The store is wired for the `database`
(PostgreSQL) and `sqlite` providers only — the `git`/SOPS config-storage path is
untouched, matching the precedent set by `RefreshPolicyStore`.

`SetPolicy` replaces the tenant's **entire** override set in one call (full-replace
/ PUT semantics). `GetPolicy` returns `{TenantID: id, Overrides: nil}` without
error when no record exists — absence and "no override" are equivalent.

**Resolution (Issue #2839):** `requirePermission` calls
`s.resolveAssuranceRequirement(ctx, tenantID, permissionID)`, which composes
the global `permissionAssurance` floor with any per-tenant overrides declared
along the root→leaf path to the requesting tenant:

- `Min` takes the **maximum** across [global floor, each ancestor, the tenant itself].
- `RequireUserPresence` is true if true anywhere in that chain (OR, never cleared by a
  descendant).
- When `assurancePolicyStore` or `tenantStore` is nil, or `tenantID` is empty, the
  resolver returns the global floor unchanged — preserving today's exact behaviour for
  bare `Server` instances (e.g. unit tests that do not wire a store).
- Store errors cause a Warn log and fall back to the global floor — a storage hiccup
  must never turn a permitted action into a fleet-wide outage.

**Admin endpoint (Issue #2839):**

- `GET /api/v1/tenants/{tenant_path}/assurance-policy` — reads the stored override set
  for a tenant. Gated by `requirePermission("assurance-policy", "get")`. `assurance-policy:get`
  is intentionally absent from `permissionAssurance` so reads stay unrestricted at the
  assurance layer (matching `refresh:get-policy`'s absence from that map).
- `PUT /api/v1/tenants/{tenant_path}/assurance-policy` — replaces the full override set
  (full-replace / PUT semantics). Gated by `requirePermission("assurance-policy", "set")`.
  `assurance-policy:set` IS in `permissionAssurance` at `Min: AssuranceStrong` — a
  strongly-authenticated admin is required to raise a tenant's own posture.

**Tighten-only enforcement (Issue #2839):** `handleSetAssurancePolicy` validates each
requested `MinOverride` against the ancestor-resolved requirement (global floor + ancestor
path, excluding the tenant being written) **before** calling `SetPolicy`. A `MinOverride`
below the ancestor-resolved `Min` is rejected with 400. `RequireUserPresence` needs no
such check — because resolution ORs it across the whole chain including ancestors, a
leaf tenant structurally cannot lower it by omitting or setting it false.

**Note on `scanAPIKeysForPrivilegedAccess`:** The startup scan reads `permissionAssurance`
directly (global-only). Overrides only ever tighten, so the global-floor scan remains a
correct (if conservative) lower bound on which API keys are unreachable. Tenant overrides
do not affect this scan — they cannot make a key reachable that is already blocked.

---

## Amendment 1 (2026-07-24): Browser passkey self-enrollment for accounts without a phishing-resistant authenticator

**Status:** Accepted · **Deciders:** Founder, Architecture · **Amends:** §7

### Why §7 was too strong

§7 rested on one absolute — *"the browser never sees credential enrollment; the
first passkey is enrolled via `cfg` with the mTLS admin cert."* That constraint
made CFGMS **not fully web-manageable**, which every RMM must be. Its concrete
failure: a **web-only account created with a password and no MFA** (the normal way
an MSP onboards a new operator) can *never* obtain a first passkey, because
enrollment requires a cert it does not have. It therefore can never reach
`AssuranceStrong` and can never perform any privileged action from the browser —
including the very act (`+ New account`) that would let it grow the team. The
account is permanently stuck at `AssuranceBasic`. This is the root cause of the
web-session Strong-assurance gap.

The founder's decision: **§7's prohibition was a mistake.** CFGMS must let a
no-MFA account self-enroll a passkey from the browser, under minimal-standing-
privilege, strong-auth-at-time-of-use, and zero-trust.

### The resolution: passkey-only human accounts, forced enrollment via a single-use magic link

§7's anti-downgrade argument is **correct and retained**: a phishable credential must
never mint or recover a phishing-resistant one *for an account that already has strong
auth*. The gap §7 over-corrected was **bootstrap** — it made the browser incapable of
producing a *first* passkey at all, so a web-only account was stuck at `AssuranceBasic`
forever.

The fix (founder-decided 2026-07-24) removes the phishable factor entirely rather than
managing it: **human accounts are passkey-only — they have no password at all.**

- **Passkey-only, mandatory, and multiple.** A human account holds **one or more
  passkeys** and no password. Multiple passkeys are **supported and encouraged for
  anti-lockout** — a second passkey on another device (phone + laptop + hardware key) is
  the primary self-recovery path, not an admin ticket. There is no password to phish, so
  the entire "phished password → Strong" surface these amendments worried about **does
  not exist** for human accounts.
- **Forced first-passkey enrollment via a single-use magic link.** Provisioning mints a
  **single-use, TTL-bounded enrollment magic link**, delivered either **shown once in the
  admin UI** for out-of-band handoff **or emailed** to the new user. Redeeming it forces
  first-passkey registration and consumes the link. A no-passkey account can do **exactly
  one thing** — redeem its link and register a first passkey; every other request is
  refused. A link stolen before the legitimate redemption is useless once redeemed, and
  expires on TTL regardless. The residual exposure is the narrow admin→human handoff
  window of a single-use, short-TTL link — the same irreducible onboarding-secret window
  every system has — not a durable phishable password.
- **QA and bootstrap use the mTLS admin cert**, in the browser as well as in `cfg`. The
  privileged bootstrap path depends on no shared secret at all; a fresh deployment is
  administered from a cert (§7).

A *first* passkey is still an **upgrade** (there is nothing to downgrade from); the
upgrade happens under a forced, single-use magic-link ceremony rather than an open-ended
"password ⇒ passkey" endpoint.

### Decision

1. **Passkey-only, mandatory, multiple.** Human accounts have no password. Each holds one
   or more passkeys; login is a WebAuthn passkey assertion. Registering **additional
   backup passkeys is expected** (anti-lockout). An account with zero passkeys is confined
   to a single permitted action — first-passkey enrollment — and every other request is
   refused. Enrollment is self-scoped to the account the redeemed link identifies, never
   an arbitrary target, and its "zero existing authenticators" precondition is enforced
   **server-side at the finish step** (compare-and-swap on credential-count == 0), never
   inferred from the client.

2. **First-passkey enrollment rides a single-use magic link.** Account provisioning mints
   a single-use, TTL-bounded enrollment link, delivered **shown-once in the admin UI or
   by email**. Redeeming forces first-passkey registration and invalidates the link; a
   reused or expired link is rejected.

3. **Adding or removing a passkey is gated at `AssuranceStrong`.** Once an account holds
   ≥1 passkey, registering an **additional (backup) passkey** — the routine anti-lockout
   action — or removing one requires step-up with an existing passkey (Amendment 2). No
   magic link is involved after the first passkey. A stolen session with no passkey can
   never add one to an enrolled account.

4. **Recovery is self-service while any passkey survives.** With multiple passkeys,
   losing one device is self-service: assert a surviving passkey, register a replacement.
   Only when **all** passkeys are lost does recovery need the **cert path (§7)** or an
   **admin-mediated reset** — an operator at `AssuranceStrong` re-provisions the account
   to the zero-authenticator state and issues a **fresh** single-use magic link,
   invalidating any residual credentials. There is no password path, ever.

5. **Enrollment grants no standing privilege.** A passkey is a *credential*, not an
   entitlement. Privileged actions still require step-up to `AssuranceStrong` at time of
   use (Decision 6 / Amendment 2). Enrolling makes future elevation *possible*; it does
   not elevate the current session.

### Consequences

- A new operator redeems a single-use magic link, registers a first passkey, registers a
  backup passkey, and manages the fleet from the browser — CFGMS is fully web-manageable
  with **no password anywhere** in the human-account model.
- The phishable-factor attack surface for human accounts is **removed, not bounded**:
  there is no password to phish, so a phished-credential → Strong path does not exist. The
  only onboarding residual is the single-use, short-TTL magic-link handoff window.
- Losing a device is self-service (a surviving backup passkey), not an admin ticket —
  which is why multiple passkeys are mandatory to encourage, not merely allowed.
- QA / bootstrap administers a fresh controller entirely from the mTLS cert (§7), browser
  included.
- Implementations MUST enforce rules 1–4 server-side: the zero-authenticator confinement,
  the finish-step CAS precondition, single-use + TTL on the magic link, and the
  Strong-gate on adding/removing passkeys are all controller-side, never client-inferred.

**Consequence to design separately (not in this amendment):** passkey-only human accounts
means the **password web-login path retires** — login becomes a passkey assertion, and a
login-time assertion (`userVerification: "required"`) is itself phishing-resistant and may
establish `AssuranceStrong` directly (subject to Decision 3 continuity), collapsing much of
the Basic→Strong step-up need for humans to the *lost-continuity re-proof* case. That login
redesign is a related but separate change; it is flagged here and tracked as its own story,
not specified in this amendment.

### Scope

This amendment is implemented alongside the web-session step-up handler (Epic #2931):
first-passkey magic-link enrollment (this amendment) + backup-passkey management
(Strong-gated) + the elevation ceremony (Amendment 2). Together they make human accounts
passkey-only and fully web-manageable.

**Implementation reference — enrollment link mint (Issue #2974):** The admin-UI side of
Decision 2 ("shown-once in the admin UI") is implemented in Story #2974. It gates the
`+ New account` button behind `AssuranceStrong` step-up via the `apiFetch` interceptor,
mints a 160-bit (20-byte) single-use enrollment token on account creation, stores only
the SHA-256 hex digest in the account record (never the raw token), shows the raw token
exactly once in the admin UI for out-of-band clipboard handoff, and provides a revoke
endpoint for outstanding unredeemed links. The token TTL defaults to 72 hours and is
configurable via `registration.enrollment_link_ttl` (`RegistrationConfig.GetEnrollmentLinkTTL`,
Issue #2966) rather than a hardcoded constant. Email delivery (also mentioned in Decision 2)
is explicitly deferred to a future notification-provider epic (CLAUDE.md central-provider
rule). The raw token is never logged or audited; audit records carry the
`delivery_method` field (`"ui-shown"`) and whether a link was minted.

Two invariants enforce Decisions 3 and 4 on that mint path:

- **A link is minted only against the zero-authenticator state.** `POST
  /api/v1/web/accounts` refuses to issue a token for an account that already holds a
  registered credential — Decision 3's "no magic link is involved after the first
  passkey" — and returns the account record with no `enrollment_magic_link`. The
  admin-mediated reset of Decision 4 is the request field `reset_credentials`: it
  discards every registered passkey ("invalidating any residual credentials") and only
  then issues a fresh link.
- **Provisioning is tenant-scoped.** Create, list and revoke all confine the caller to
  its own tenant subtree, so a tenant-scoped web admin cannot obtain an enrollment
  bearer token for another tenant's account or grant itself a root-scoped one.

**Implementation reference — enrollment link redemption (Issue #2966):** The browser
side of Decision 2 ("redemption via magic link") and Decisions 5–6 (confinement and
CAS) is implemented in Story #2966.

- **Redemption endpoints** — `POST /api/v1/web/passkey/enroll/begin` and `.../finish`
  are registered on the base router (no `authenticationMiddleware`; the token is the
  credential) with the `authDefense` middleware for DoS protection. They take the raw
  token in the `X-Enrollment-Token` header; account resolution is fully token-driven
  (`getWebAccountByEnrollmentToken`). No caller-supplied username or path variable is
  consulted — eliminating cross-account credential injection.
- **Single-use gate** — `passkeyEnrollSessions.LoadAndDelete(tokenHash)` makes the
  in-flight ceremony atomically consume the session; a second concurrent finish call
  sees no session and gets `NO_ACTIVE_ENROLLMENT`.
- **CAS precondition at finish** — after WebAuthn verification succeeds, the handler
  reloads the account from the durable store (`loadWebAccountFromStore`) and rejects
  the request with `ALREADY_ENROLLED` if any credential is already present, enforcing
  the zero-authenticator precondition under concurrent access.
- **Token consumed on success** — `EnrollmentLinkRevoked = true` is persisted
  immediately; subsequent begin calls with the same token get `TOKEN_INVALID`.
- **Confinement middleware** — `enrollmentConfinementMiddleware` is added to the `/api/v1`
  subrouter (runs after authentication, before `requirePermission`). It blocks every
  request from a cookie-authenticated session whose `AuthenticatorCount` is ≤ 0 with
  `403 ENROLLMENT_REQUIRED`. mTLS admin and API-key principals are never blocked
  (their `cookieAuth` context key is false).
- **`webauthn:register` (add-to-existing) stays at `AssuranceStrong`.** *Superseded by
  [Amendment 13](#amendment-13-2026-11-21-credential-creation-permission-widening-and-break-glass-need-a-per-action-presence-tap-issue-6408):
  add-to-existing now also needs a per-action presence tap.* The enrollment
  redemption routes have no entry in `permissionAssurance`; they are fully public.

Revocation is fail-closed: the durable record is written before the in-memory cache is
updated, so a store failure leaves a still-revocable outstanding link rather than a
cache that claims revoked while the persisted link stays live.

---

## Amendment 2 (2026-07-24): Web-session Basic→Strong elevation via WebAuthn assertion

**Status:** Accepted · **Deciders:** Founder, Architecture · **Extends:** Decisions 3 and 6 · **Implements the addendum Epic #2931 required before decomposition**

The assurance model (Decisions 1–6) defined the *levels* and the step-up *challenge*,
but the specific ceremony that raises an **existing** password-authenticated web session
from `AssuranceBasic` to `AssuranceStrong` was left as "future" (named verbatim at
`handlers_webauthn.go:233-237`, unbuilt). Without it, no browser session can reach Strong
and every `Min: AssuranceStrong` action 401s with `WWW-Authenticate: CFGMS-StepUp`. This
amendment specifies that ceremony and its threat model.

### The ceremony

1. A `Min: AssuranceBasic` session encounters a `Min: AssuranceStrong` action and receives the
   step-up challenge (Decision 6). The client calls a **step-up assertion endpoint**, itself
   callable at `AssuranceBasic`.
2. The controller issues a **single-use, server-generated challenge bound to the current
   session**. The browser produces a **WebAuthn assertion** (`userVerification: "required"`)
   signed by a credential **already registered to the account** (via `cfg`/cert per §7, or via
   browser self-enroll per Amendment 1).
3. The controller verifies: challenge match, RP ID + **origin binding**, signature against the
   registered public key, and a **monotonically advancing signature counter** (clone/replay
   detection).
4. On success the controller **elevates the existing session in place** — sets
   `Principal.Assurance = AssuranceStrong` on the *same* session. **No new session is minted**,
   preserving session continuity and the CSRF binding. The original request is retried by the
   client's step-up interceptor.

### Threat model and bounds

- **Elevation is not permanent.** The Strong state is subject to the same continuity and
  downgrade rules as Decision 3: silent device proof maintains it; a network-context change
  (Decision 5), a long activity gap, or the configurable interval triggers re-proof, and a
  failed/impossible proof downgrades to `AssuranceBasic` (requiring a fresh assertion). Step-up
  buys an **elevation window**, not a standing Strong session.
- **Replay / clone.** The challenge is single-use and session-bound; the counter must advance.
  A stolen cookie replayed from the same network still cannot elevate — it holds no private key
  (the reasoning in Decision 3 applies identically).
- **Phishing resistance.** WebAuthn origin binding makes the assertion unphishable: it is valid
  only for the controller's RP ID. A phished password yields at most `AssuranceBasic`.
- **Orthogonal to presence tokens (Decision 4 / #2784).** Elevation raises the *session's
  assurance level*; it does **not** substitute for the per-action human-presence gesture that
  the `RequireUserPresence` catastrophic actions demand. An elevated Strong session still mints
  a presence token for each of those permissions. Elevation and presence are distinct layers.
- **Composes with Amendment 1.** A freshly self-enrolled passkey is immediately usable as the
  assertion credential here — that is how a no-MFA account completes password → self-enroll →
  assert → Strong in a single browser sitting, with no cert.

### Scope note

This supersedes Epic #2931's original "Out of scope: browser never sees credential enrollment"
line — browser first-passkey enrollment is now in scope via Amendment 1. Epic #2931 therefore
decomposes into the elevation assertion handler (this amendment), the browser self-enrollment
backend + UI (Amendment 1), the step-up modal + `apiFetch` interceptor, and the held write-action
wiring (W1–W5) that becomes reachable once elevation works.

### Cross-reference: reused for operator-payload signing (Issue #3695)

The ceremony shape above — single-use server-generated challenge, WebAuthn assertion with
origin binding, signature-counter clone detection — is reused verbatim by
`POST /api/v1/operator-payload/sign/begin|finish` (`features/controller/api/handlers_operator_payload_sign.go`),
with one substitution: the challenge is not an opaque server-generated value but
`sha256(operatorpayload.CanonicalBytes(envelope))` — the hash of the exact command/target
envelope the operator is authorizing. The authenticator therefore signs the envelope itself,
not an unrelated proof-of-presence value, so a successful assertion is simultaneously the
step-up ceremony's replay/clone protection *and* a binding signature over the payload. This is
a distinct operation from elevation: it does not raise a session's assurance level, and it is
only reachable by a caller who already holds `AssuranceStrong` (`operator-payload:sign`,
`Min: AssuranceStrong`, Issue #3687). See `docs/architecture/operating-model.md` for the
residual-risk comparison against the mTLS payload-signing path (Issue #3693/#3692).

---

## Amendment 3 (2026-08-13): Self-service passkey management UI, IDOR fix, and server-side anti-lockout guard

**Status:** Accepted · **Deciders:** Founder, Architecture · **Amends:** §7 (annotation) and Amendment 1 Decision 3/4 (implementation)

### Context

Amendment 1 established that human accounts are passkey-only, that adding/removing a passkey is gated at `AssuranceStrong`, and that losing all passkeys requires the cert path (§7) or an admin-mediated reset. Three gaps remained unimplemented:

1. **IDOR vulnerability in credential management endpoints.** `GET /webauthn/credentials` and `POST /webauthn/revoke/{credential_id}` resolved the target account from the URL path parameter `{username}` rather than from the authenticated session — any cookie-auth user could enumerate or revoke another user's passkeys by changing the path.
2. **No server-side anti-lockout guard.** The server permitted cookie-auth principals to remove their last passkey, which would produce an unrecoverable browser account (no cert fallback for human web accounts — see annotation to §7 below). The spec comment in the earlier implementation claimed "the guard lives in the CLI", which was incorrect for the browser-session context.
3. **No self-service passkeys UI.** There was no browser page where a logged-in user could list, add, and remove their own passkeys.

### Decisions

1. **IDOR fix — session-scoped account resolution.** All passkey management endpoints (`list`, `register/begin`, `register/finish`, `revoke`) resolve the target account from the authenticated session (principal UUID from `principalContextKey`), not from the URL path parameter. For cookie-auth sessions: the target account is `getWebAccountByID(ctx, principal.ID)` — a UUID lookup that is not attacker-controlled. The path parameter `{username}` is validated only to confirm it matches the session account; a mismatch returns `403 FORBIDDEN`. mTLS/API-key admin paths are unchanged — they retain the admin-scoped path-parameter lookup, which is correct (admins may manage other accounts).

2. **Server-side anti-lockout guard for cookie-auth principals (Amendment 1 Decision 4 implementation).** `POST /webauthn/revoke/{credential_id}` now enforces: if the caller is cookie-authenticated (`cookieAuthContextKey=true`) and removing the credential would leave the account with zero passkeys, the request is rejected with `409 Conflict` / `LAST_CREDENTIAL`. mTLS/API-key callers are exempt — they retain the cert-based recovery path described in §7. The error message instructs the user to add a backup passkey first, or request an admin reset.

3. **Atomic CAS for the last-credential check.** The last-credential check and the credential removal are a single compare-and-swap: `credentialMu.Lock()` → fresh durable-store reload (`loadWebAccountFromStore`) → check remaining count → persist → unlock. This prevents two concurrent revokes from each observing the pre-removal count, both passing the guard, and both persisting zero credentials.

4. **Self-service passkeys page.** A "My Passkeys" view accessible at `/passkeys` (linked from the user menu) lets a cookie-auth principal list their registered passkeys, add a backup passkey (WebAuthn `navigator.credentials.create()` gated by step-up), and remove a passkey (step-up gated, blocked by the anti-lockout guard if it would be the last).

5. **Audit events.** `web_account.passkey_added` and `web_account.passkey_revoked` audit events are emitted on successful add and remove respectively, matching the pattern of the existing `web_account.passkey_enrolled` event.

6. **A web session lives only while its passkeys exist (Issue #5166).** `authenticationMiddleware` resolves the account on every cookie-authenticated request and requires both the session's login credential (`Session.LoginCredentialID`, fixed by the first elevation and never changed by a later step-up) and its last proving credential (`Session.CredentialID`) to be present on the account. If either is empty or no longer on the account, or the account is missing, the session is revoked and the request answered `401 SESSION_REVOKED`, the same response a disabled account gets, so the caller cannot tell a revoked passkey from a revoked session. An account lookup error answers `503` without revoking. Revoking a passkey therefore ends every web session it logged in or stepped up, on every node. Revocation is final: the account records each revoked credential ID (`RevokedCredentialIDs`, kept across `reset_credentials`) and registration refuses a revoked ID with `409 CREDENTIAL_REVOKED`, so re-registering the same authenticator cannot revive sessions its revocation ended. The same revocation ends CLI sessions approved with that passkey (Issue #5199): `handleApproveCliLoginRequest` reads the approving web session and mints the CLI session with `IssueBound`, recording that session's `LoginCredentialID` and `CredentialID`; the Bearer branch of `authenticationMiddleware` refuses a `cli-login` session (revoking it and answering `401 SESSION_REVOKED`) when either recorded credential is no longer on the account, or the account is missing. A legacy `cli-login` session with no recorded credential is refused and revoked the same way, because revoking a passkey is how a phished account is contained and accepting an unbound session until expiry would keep the compromise live; users re-run CLI login once. CLI login approval now requires a passkey web session: an approval made by any other principal (for example an admin-certificate principal) or from a session with no recorded login credential is refused with `403`. Sessions created through `POST /api/v1/sessions` use other connection names and keep their existing behaviour.

### Annotation to §7 — human web accounts have no mTLS cert fallback

§7 states "the cert path" as the recovery route for a lost sole authenticator. This is accurate for mTLS-authenticated principals (CLI operators, service accounts). It is **not applicable to human web accounts** (Amendment 1): human web accounts are passkey-only and have no associated mTLS client certificate. A human who loses all passkeys cannot recover via cert — they require an admin-mediated account reset (Decision 4 of Amendment 1: "an operator at `AssuranceStrong` re-provisions the account to the zero-authenticator state and issues a fresh single-use magic link"). The server-side anti-lockout guard (Decision 2 above) enforces this: it prevents the browser-self-service path from reaching zero credentials, leaving the emergency reset path as the only way out of a total lockout.

**Implementation reference (Issue #2992):** IDOR fix via `resolveWebAccountForCredentials` helper; anti-lockout guard + CAS under `credentialMu` in `handleWebAuthnRevokeCredential`; self-service passkeys page at `web/src/passkeys/PasskeysView.tsx`; audit helpers `emitPasskeyAddedAudit` / `emitPasskeyRevokedAudit` in `features/controller/api/handlers_webauthn.go`.

## Amendment 4 (2026-08-28): Relying party is configuration, has no default, and wiring it exposed a CLI-relay regression

**Status:** Accepted · **Deciders:** Founder, Architecture · **Amends:** none (closes a wiring gap; documents a consequence)

### Context

`NewWebAuthnFromConfig` and `SetWebAuthn` (`features/controller/api/handlers_webauthn.go`) — the
constructor and installer for the WebAuthn relying party every handler in this ADR depends on —
had no caller in the controller binary. Every shipped controller answered
`/api/v1/web/passkey/login/begin`, `/api/v1/web/passkey/login/finish`, and
`/api/v1/webauthn/presence/begin|finish` with `503 WEBAUTHN_NOT_CONFIGURED`, unconditionally. All
of §3 (silent device proof) and §4 (human-presence gesture) of this ADR, and Amendments 1–3 built
on top of them, were unreachable from a browser. Issue #3713 closes this: `cmd/controller/main.go`
now builds the relying party from a new `webauthn:` controller-configuration block
(`features/controller/config.WebAuthnConfig`: `rp_id`, `rp_display_name`, `rp_origins`) and installs
it via `SetWebAuthn` before the API server starts.

**There is no default.** An absent or empty `rp_id` leaves every passkey endpoint at 503, exactly
as before this issue — the same behavior a pre-#3713 controller always had. A plausible-looking
fallback identifier (e.g. `localhost`) would let a phishing-resistant authenticator complete a
ceremony against an identifier the operator never chose, which is worse than refusing the request.
`ValidateWebAuthn` (`features/controller/config/config.go`) and `NewWebAuthnFromConfig` both refuse,
loudly, at startup: `rp_id` set with no `rp_origins`, or any `rp_origins` entry that is not `https://`.
There is no local-development bypass for either check.

### The regression this wiring causes, and the fix it does not accept

Two existing `cfg` CLI commands run a WebAuthn ceremony from a page served at
`http://127.0.0.1:<random-port>`: the presence relay in `cmd/cfg/cmd/stepup.go` (used by the
non-interactive step-up flow) and the registration relay in `cmd/cfg/cmd/webauthn.go` (`cfg webauthn
register`). A browser enforces that the relying-party identifier is the calling origin's effective
domain (or a registrable suffix of it) before it will run `navigator.credentials.create()` /
`.get()` at all — an IP-literal origin like `http://127.0.0.1` can only satisfy an RPID of exactly
`127.0.0.1`, never a real domain. Before this issue, this was invisible: both relays hit the
begin endpoint first, which always answered 503 before the browser ever ran the ceremony. **Once a
production `rp_id` is configured, that masking disappears** — the begin call now succeeds, the
browser opens the ceremony at the loopback origin, and the browser itself refuses it with a
same-origin/RPID mismatch. Both commands break for real, for every deployment that configures
`webauthn:` to make browser login work.

**Adding `http://127.0.0.1` (or `http://localhost`) to `rp_origins` was considered and rejected.**
`rp_origins` is the relying party's permitted-origin list for every WebAuthn ceremony the controller
ever runs — login, step-up, and passkey registration — not a per-command allowlist. Admitting a
loopback origin would make a plaintext, unauthenticated-by-TLS origin a permanently valid target for
any of them, for every deployment that ever needs the CLI relay to work — the exact class of
weakening Epic #3711's adversarial review already rejected once for the browser-enrolment surface.
No loopback or non-HTTPS origin was added as part of #3713, and `ValidateWebAuthn` /
`NewWebAuthnFromConfig` reject one unconditionally if it ever is.

**Disposition: accepted as a known regression, not fixed by #3713.** The correct fix is for the
loopback relay to run the ceremony under an origin that actually matches the controller's `rp_id` —
e.g. the CLI opens a controller-served relay page (`https://<rp_id>/cli-relay/...`) that
`fetch()`s the result back to the local CLI process, rather than serving the ceremony page from the
CLI itself. That is CLI-relay redirect work, not a config-wiring fix, and is out of scope for #3713
(which is explicitly barred from touching any part of Epic #3711's browser-authenticated-CLI-enrolment
work). It is tracked as a follow-up story under Epic #3711.

### Consequences

- Positive: browser passkey login and passkey step-up (§3, §4, Amendments 1–3) become reachable for
  the first time in a production deployment that sets `webauthn:` in `controller.cfg`.
- Positive: an unconfigured or misconfigured relying party still fails safe — 503 when unset, a
  loud startup error when `rp_id` is set without HTTPS origins.
- Negative (accepted): `cfg stepup`'s presence relay and `cfg webauthn register` stop completing
  their browser ceremony as soon as an operator sets a production `rp_id`. Both commands print the
  relay URL and wait for the browser POST as before; the browser itself refuses the ceremony with a
  same-origin/RPID mismatch, so the operator sees a stuck "waiting for browser ceremony" prompt that
  eventually times out. `cfg webauthn list` / `cfg webauthn revoke` (no ceremony, pure REST calls)
  and the mTLS admin-bundle bootstrap path are unaffected. The admin can still recover via the mTLS
  cert path (§7) or `cfg registration approve` while the follow-up relay-redirect fix lands.
  Issue #3728 replaced the stuck "waiting for browser ceremony" prompt and its eventual timeout
  with an immediate, actionable fail-fast error, and deleted the dead relay implementation the
  paragraph above describes.

**Implementation reference (Issue #3713):** `features/controller/config.WebAuthnConfig` +
`Config.ValidateWebAuthn`; tightened `NewWebAuthnFromConfig` validation in
`features/controller/api/handlers_webauthn.go`; startup wiring in `cmd/controller/main.go`
(`buildWebAuthnRelyingParty`, called between `server.New` and `runControllerServer`).

---

## Amendment 5 (2026-08-28): Bootstrap credential confinement (Epic #3711)

**Status:** Accepted · **Deciders:** Founder, Architecture · **Extends:** §7 and Decision 4

### Context

Epic #3711 replaces the file-transfer bundle as the ordinary way to obtain a
`cfg` credential with `cfg login` — a browser passkey assertion that mints a
session token and never hands the operator a private key the controller ever
held. `controller bootstrap-admin` remains, because a fresh controller has no
account yet for anyone to log in against: the chicken-and-egg has to break
somewhere. This amendment records what confines the credential that step
produces, so its continued existence is a documented, bounded decision rather
than an unexamined exception.

### The bootstrap credential is controller-custody by construction

`IssueAdminBundle` (`features/controller/initialization/admin_bundle.go`)
generates the certificate's keypair itself and writes both halves into the
bundle file — the controller holds the private key at the moment of issuance.
Every other credential this epic introduces is CSR-based: the requesting party
generates its own keypair and the controller only ever sees the public half
(Epic #3711 D2). The bootstrap bundle is the one credential in the system for
which that is not true, and it is confined precisely because of it.

### What the confinement covers

The bundle's certificate carries `AdminMarkerOID` (`pkg/cert/admin_marker.go`)
and — for a `--root-scoped` bundle — also `RootScopeMarkerOID`. It never
carries `PayloadSigningMarkerOID` (`pkg/cert/payload_signing_marker.go`):
`IssueAdminBundle`'s `TemplateModifier` composes only the admin marker and,
conditionally, the root-scope marker, on every path (Epic #3711 D4). Signer
verification positively requires the payload-signing marker at both sites
(Story #3696): `verifyOperatorCert` (`features/steward/commands/execute_script.go`)
for steward-side script execution and the operator-signature check in
`features/controller/api/handlers_runs.go` for controller-side ad-hoc runs both
call `cert.HasPayloadSigningMarker` and reject a signer that lacks it. The
marker is issued only through `features/controller/api/handlers_signing_credential.go`.
A steward therefore refuses to execute a payload whose signer lacks the marker,
and the bootstrap credential — however it is obtained, copied, or misused —
cannot reach code execution on a managed endpoint. That is the confinement Epic
#3711 D4 names: *"a credential whose private key the controller has held cannot
reach an endpoint."* The bundle's absence of the payload-signing marker (locked
by `TestIssueAdminBundle_NeverCarriesPayloadSigningMarker`) is the precondition
the verification sites enforce.

The same certificate also cannot approve a credential enrolment or renew
itself. Both are catastrophic, credential-granting actions and, like
`module:approve`, require a fresh per-action WebAuthn presence assertion
(Decision 4) — obtainable only for a principal that resolves to a provisioned
account holding registered credentials (`handlePresenceBegin`,
`features/controller/api/handlers_webauthn.go`). `IssueAdminBundle` never
creates an account binding for the certificate it issues, so every request
authenticated with a bootstrap bundle resolves through
`extractAdminPrincipal`'s "no binding found" bootstrap fallback
(`features/controller/api/middleware.go`): an implicit-admin principal keyed
by the certificate's `CommonName`, not by any account. `ImplicitAdmin`
satisfies every *permission* check by construction, but the presence ceremony
resolves the principal to an account by that same `CommonName` and finds
none, so no presence token can ever be minted for it. What blocks the
bootstrap credential here is the presence requirement itself, not an absent
permission string — the principal holds every permission and is refused
anyway.

### What the confinement does not cover

The bootstrap credential still administers the controller: every permission
that does not carry `RequireUserPresence` is available to it, unconditionally,
for as long as the certificate is valid or until it is revoked. At
controller-management actions it is exactly as powerful as any other unscoped
mTLS admin certificate. The confinement is specifically about endpoint
execution and about the narrow set of actions this ADR gates on human
presence — not about the controller's own administration surface.

### Interface substitution remains an accepted non-goal

The controller serves the same browser interface used for both `cfg login`
and enrolment approval, so a compromised controller can present one thing to
an operator and have them authorise another — Epic #3711 D10, inherited
unchanged from Epic #3571 D2. This amendment does not close that gap.
Cryptographic forgery is in scope for the assurance model as a whole; a
controller that lies about what it is showing a human is not. The
compensating control is the server-side blast-radius bound described above —
which, once Story #3696 lands, will mean an admin-marked certificate, however
obtained, cannot sign a payload a steward will run, and which today does not
hold at all (see the [GAP] above).

The audit trail is not a second compensating control here. Every
bootstrap-fallback authentication is logged (`emitBootstrapFallbackAudit`,
`features/controller/api/middleware.go`), but per this ADR's own
[Non-Goals](#non-goals) — established by ADR-004's
[Adversary Bound](004-audit-chain-integrity.md#adversary-bound-issue-3727)
(Issue #3727, closed) — the audit trail is not a compensating control for a
host-compromised controller: `pkg/audit`'s chain is tamper-evident only
against an actor who does not hold its HMAC key, and a host-compromised
controller holds that key and can rewrite its own history into a chain that
still verifies. `emitBootstrapFallbackAudit` writes a structured log line
under the same controller's custody, not an independent witness, so it is
bounded the same way. The gap this amendment does not close is therefore
uncompensated, not weakly compensated.

### Restatement (ADR-032): the CSR-only claim is now system-wide

"Every other credential this epic introduces is CSR-based" was scoped to Epic
#3711 when this amendment was written. As of #3780 (steward registration) and
#3781 (registration refresh) — both amended into the trust hierarchy by
ADR-032 — steward registration and registration-refresh join the CSR-only
rule too: the steward generates its own keypair locally in both flows and
submits only a CSR, and neither the initial `RegistrationResponse` nor the
`RefreshCompleteResponse` carries a `client_key` field on the wire. The claim
in the paragraph above is therefore true system-wide, not just for Epic
#3711's credentials. The admin bootstrap bundle (`IssueAdminBundle`) remains
the sole exception this amendment confines — that has not changed.

## Amendment 6 (2026-08-28): Credential marker authority is bounded by the approver's own authority (Epic #3711 Story #3718)

**Status:** Accepted · **Deciders:** Founder, Architecture · **Extends:** Amendment 5

Approving a pending credential-request enrolment (`POST
/api/v1/credential-requests/{id}/approve`,
`features/controller/api/handlers_credential_requests_approve.go`) decides which
certificate markers (`AdminMarkerOID`, `PayloadSigningMarkerOID`, `RootScopeMarkerOID` —
Epic #3711 D3) the eventual credential will carry. The rule this amendment records: **an
approver can only ever mint a credential weaker than or equal to their own.**

- Granting `AdminMarkerOID` requires the approver to already be a platform administrator
  (`Principal.ImplicitAdmin`) — the same three construction sites named in Amendment 3's
  `hasPermission` doc comment.
- Granting `PayloadSigningMarkerOID` requires the approver to hold
  `signing-credential:request` at `AssuranceStrong` — the same gate
  `handleRequestSigningCredential` (#3693) enforces on itself when minting one's own.
- Granting `RootScopeMarkerOID` requires the approver's own request to have been
  authenticated by a certified, non-revoked root-scope-marked certificate:
  `Principal.RootScoped && Principal.CertSerial != ""`. This is deliberately narrower than
  the first two: a root-scope-account session or web-cookie principal can carry
  `RootScoped: true` (or, for an `ImplicitAdmin` principal, satisfy any permission-string
  check by construction) without ever presenting the certificate this ADR treats as the
  root of trust for that scope. `CertSerial` is set in exactly two places, both inside
  `extractAdminPrincipal`, both after its revocation check — see that function's doc
  comment and Amendment 5.

**Why this makes self-approval safe.** Because the rule is "weaker than or equal to," an
administrator approving their own pending request — the ordinary shape of enrolling a
second device — grants themselves nothing they did not already hold. The approve endpoint
records `self_approved` on the audit event precisely so this is visible, not something a
reviewer has to infer.

**Why the gate cannot be a bare permission-string check for `RootScopeMarkerOID`.**
`hasPermission` returns true for any `ImplicitAdmin` principal by construction (Amendment
3); an ordinary admin-marked mTLS certificate with no root-scope marker of its own is
`ImplicitAdmin: true`. A permission check alone would let any platform administrator mint a
root-scope-marked credential regardless of their own scope — exactly the escalation this
rule exists to prevent. `Principal.RootScoped` alone is equally insufficient: it is always
false for every browser-authenticated caller today, so the check would look correct while
being unexercised, and would silently reopen the day a passkey session is amended to carry
it. Reading the raw presented certificate (`r.TLS.PeerCertificates[0]`) directly instead of
the derived principal is a revocation bypass: the server accepts a client certificate the
TLS handshake did not require (`tls.VerifyClientCertIfGiven`, no `VerifyPeerCertificate`
callback), and revocation is checked in exactly one place — `extractAdminPrincipal` — which
a direct read of the raw certificate skips entirely.

**Note (2026-10-21, Issue #5302): the statement above about browser callers is stale, and
the rule now also admits a web session.** The middleware has since derived `RootScoped`
from the account record and an AssuranceStrong assertion (`rootScopeFromAssertion`) on both
the web-cookie and Bearer paths, so `Principal.RootScoped` is not false for every
browser-authenticated caller. `principalHasCertifiedRootScope` now passes for a
certificate-authenticated principal (`CertSerial` set) **or** a session principal that is
`RootScoped`, `AccountBound` and at `Assurance >= AssuranceStrong`: a root-scope account
holder who signed in with a passkey. Every approval additionally needs a fresh per-action
passkey tap bound to the exact request (`credential-request:approve` requires user
presence), so a web-only root administrator, who may not have `cfg` installed, can grant the
marker. `ImplicitAdmin` stays insufficient: it also covers unbound CLI sessions and platform
administrators who are not root-scoped, and the escalation this rule prevents is a
non-root-scoped administrator minting a root-scoped credential. The root scope must come
from the approver's own account and a phishing-resistant assertion. API-key, relay and
unbound principals, and Basic sessions, still fail. Signing-CA rotate, revoke and elect
remain bundle-only (#4665).

**Implementation reference (Issue #3718):** the three gates are named predicates —
`principalMayAdministerController`, `principalMayGrantPayloadSigningMarker`, and
`principalHasCertifiedRootScope` — each with a single call site in
`resolveGrantedMarkers`. A structural test
(`TestCertSerial_OnlySetByExtractAdminPrincipal`) asserts no other code path in the package
sets `CertSerial` on a `Principal`, so the root-scope gate's assumption cannot rot silently.

---

## Amendment 7 (2026-09-26): The CLI presence relay resolves Amendment 4's accepted regression

**Status:** Accepted · **Deciders:** Founder, Architecture · **Resolves:** Amendment 4's
accepted regression · **Extends:** Decision 4

### Context

Amendment 4 accepted, as a known regression, that `cfg`'s presence and registration
relays (`cmd/cfg/cmd/stepup.go`, `cmd/cfg/cmd/webauthn.go`) stop completing their
browser ceremony the moment a deployment configures a production `rp_id`: a ceremony
served from a CLI-local loopback origin (`http://127.0.0.1:<port>`) can never satisfy a
relying party configured for the controller's own domain, and no configuration change
closes that gap — the browser itself refuses the ceremony. Issue #3728 turned the
resulting stuck prompt into an immediate, actionable `errPresenceCeremonyUnsupported`
failure, but left `cfg module approve` — and every other `RequireUserPresence`-gated
command — with **no working CLI path at all** against a controller that enforces
presence. Amendment 4 named the correct fix without building it: "the CLI opens a
controller-served relay page ... rather than serving the ceremony page from the CLI
itself." Issue #4287 builds it, for the presence surface (`cfg module approve` is the
first command it unblocks); the identical regression in `cfg webauthn register`'s own
loopback relay is out of scope here and may reuse this mechanism later.

### Decision

`cfg` never runs a WebAuthn ceremony itself and never serves a page. Instead it lodges
a presence request, opens a page the controller serves at its own configured
`rp_origins`, and collects the resulting token over its own already-authenticated
connection — the identical lodge/collect shape `cfg login` (#3722, Epic #3711) already
shipped for browser-authenticated CLI login, reused rather than re-invented:

1. **Lodge** — `POST /api/v1/cli-presence/lodge`
   (`features/controller/api/handlers_cli_presence.go`), authenticated by the same
   credential that received the `401` step-up challenge. The body names the exact
   pending action, and nothing else: HTTP method, path, a SHA-256 of the request body,
   and the permission the challenge carried (added to the `CFGMS-StepUp`
   `WWW-Authenticate` header alongside `required`/`presence`, so the CLI's generic
   step-up handler learns it without any command-specific plumbing). Method and path
   are validated at lodge time — a closed HTTP-method set, and a bounded
   printable-ASCII absolute path — because both are persisted and both are rendered as
   consent text.

   > Note (2026-12-07): a query string in the lodged path must also parse as a standard form query (no `;` separator, no bad percent-escape), because a handler drops every query pair that does not parse, so the consent text would name a parameter that has no effect on the request; such a lodge is refused with `INVALID_ACTION`, and `POST /api/v1/webauthn/presence/begin` refuses the same target with `INVALID_REQUEST` (Issue #6704).

2. **Relay page** — the controller serves `/cli/presence?request_id=<id>`
   (`web/src/pages/CliPresence.tsx`) under its own `rp_origins`. The page reads the
   lodged request's bound action and user code (`GET /api/v1/cli-presence/{id}`) and
   renders the binding itself — permission, method, path, body digest — as the consent
   text, requires an explicit "codes match" confirmation before it will run anything, then
   drives the existing presence ceremony
   (`POST /api/v1/webauthn/presence/begin|finish`, `userVerification: "required"`)
   with `cli_presence_request_id` attached to the `finish` call.
3. **Collect** — `cfg` polls `POST /api/v1/cli-presence/{id}/collect` for the
   single-use token and retries the original request with `X-Presence-Token`.

**Decision 1 — action binding.** `handlePresenceFinish`, when given
`cli_presence_request_id`, copies that lodged request's method/path/body-hash/
permission verbatim onto the minted `presenceTokenRecord` — never from anything the
browser page itself supplies. `requirePermission` then rejects the token outright if
the method, path, body hash, or permission of the request actually being retried
doesn't match all four. This closes the gap Decision 4's principal-only binding left
open: malware on the admin's own machine — the same threat model Decision 4 exists to
defeat — could otherwise swap a different pending action into the same gesture,
because a presence token proved only *who*, never *what for*. The binding's
trustworthiness rests on where the four values come from: the CLI's own authenticated
lodge call, a channel the browser never touches and cannot rewrite, not a value the
relay page passes to `finish` on its own authority.

> Note (2026-12-06): the bound path and the request path are compared in their escaped (percent-encoded) form, because a decoded comparison cannot tell `/a%2Fb` from `/a/b` (Issue #6635).

The binding is only as good as what the admin is shown, so **the consent display is the
binding and nothing else.** The lodge API accepts no human-readable description field,
and `GET /api/v1/cli-presence/{id}` returns no such field to render. The reason is the
same adversary: malware holding the CLI credential authors every byte of the lodge body,
so free-form display text would let it bind `POST
/api/v1/modules/approvals/<evil>/approve` while describing a benign approval. The
controller's own trusted origin would then render the lie, the user code would genuinely
match the terminal (it is the same request), and the gesture would authorize the evil
action — reopening, before the gesture, exactly the substitution this binding closes
after it. `CliPresence.tsx` therefore renders permission, method, path and body digest —
the four values `requirePermission` compares — and there is no other description of the
action anywhere in the flow. The CLI prints the same permission/method/path rendering to
the terminal from its own local values, so the admin compares two independent renderings
of one binding rather than trusting either side's prose.

The ordinary browser step-up flow (`StepUpModal.tsx`, Story #2786) carries the
identical binding (Issue #5142). The malware-swap gap applies to it equally: an
unbound token authorizes any `RequireUserPresence` action for the same principal
within its TTL. `StepUpModal.tsx` knows the exact method, path, body and permission of
the mutation it is about to retry, and names them in the `presence/begin` body
(`method`, `path`, `body_hash`, `permission_id`). `handlePresenceBegin` stores them with
the pending ceremony session (cluster-shared like the rest of that session), and
`handlePresenceFinish` copies them onto the minted `presenceTokenRecord`. A ceremony
begun without a binding, and not completing a CLI presence request, mints no token.
`requirePermission` refuses a token with an empty binding for every
`RequireUserPresence` permission — no code path mints or accepts an unbound presence
token. Both flows are therefore bound; the only difference is where the binding comes
from (the CLI's authenticated lodge call, or the browser's own begin request).

**Decision 2 — automation stays out.** `handleLodgeCliPresenceRequest` rejects an
`AssuranceMachine` (API-key) principal outright (`403 MACHINE_PRINCIPAL_CANNOT_LODGE`).
This is not a new floor: Decision 4's presence gate already excludes machine
principals structurally — `requirePermission`'s assurance check sends `AssuranceMachine`
straight to a plain `403` before the presence branch is ever reached (no step-up
challenge is issued for it to act on). The lodge-time check makes the same exclusion
explicit and immediate at the one new entry point this relay adds, rather than relying
solely on the pre-existing downstream gate.

**Decision 3 — same account on both sides.** The record identifies the account that
lodged the request (`LodgedByPrincipalID`). `handlePresenceFinish` rejects a
`cli_presence_request_id` whose lodging account differs from the browser session
completing the ceremony (`403 REQUEST_ACCOUNT_MISMATCH`), and collect applies the
identical check in the other direction (a collect attempt by an account that didn't
lodge the request). Neither the CLI's own authenticated channel nor the browser's
passkey-authenticated session is sufficient alone; the relay requires both ends to
resolve to the same principal.

### Decision 4's permission set has grown past what its own text names

Decision 4 above enumerates four permissions by name:
`module:approve`/`module:reject`/`publisher-trust:add`/`registration:approve-by-cidr`.
`permissionAssurance` (`features/controller/api/assurance.go`) now carries
`RequireUserPresence: true` on **ten**: those four, plus `tenant:approve-delete`
(#3182), `osquery:execute` (#3569), `signing-credential:request` (#3693),
`credential-request:approve` (#3718), and `hyperv-profile:create`/`:delete` (#3785).
Each addition individually cited Decision 4's own founder-decision framing
("growing this set is a founder decision, not a reviewer's judgement call") in its own
story, but Decision 4's text was never updated to match. This relay is generic over
every one of the ten — the lodge handler validates the named permission against the
live registry, not a hardcoded list — so all ten gain a working CLI path from this
story, not just `module:approve`. Recorded here as the authoritative count; Decision
4's own text is not amended further by this story.

**Why a loopback listener remains rejected, restated.** Amendment 4 already rejected
adding a loopback or non-HTTPS origin to `rp_origins`; this amendment does not revisit
that. No code in `cmd/cfg` opens a listener of any kind for this relay — the browser
navigates directly to the controller's own origin, and the CLI only ever polls an
already-established HTTPS connection it initiated itself.

**Implementation reference (Issue #4287):**
`features/controller/api/handlers_cli_presence.go` (lodge/read/collect),
`features/controller/api/routes_cli_presence.go`, the action-binding fields on
`presenceTokenRecord` (`features/controller/api/webauthn_types.go`) and their mint site
in `handlePresenceFinish` (`features/controller/api/handlers_webauthn.go`), the binding
check in `requirePermission` (`features/controller/api/middleware.go`),
`cmd/cfg/cmd/stepup.go` (`runPresenceBrowserFlow` replaces
`errPresenceCeremonyUnsupported`), and `web/src/pages/CliPresence.tsx`.

**Incidental fix carried by this story:** `handlePresenceBegin`/`handlePresenceFinish`
resolved the acting account via `getAccount(ctx, principal.ID)` — a username-keyed
lookup — while `principal.ID` is the account's internal ID for every bound principal
(mTLS cert binding, cfg-CLI session, web-session cookie). This 404'd every real
presence ceremony run by a bound account in production; it went unnoticed because
existing unit tests fabricated `Principal{ID: username}` directly rather than routing
through a real bound account. Both handlers now resolve via `getAccountByID`, the same
lookup the session/cookie authentication branches already use
(`features/controller/api/middleware.go`). Discovered by this story's own end-to-end
integration test (`test/integration/controller/module_routes_test.go`), which is the
first test in the repository to drive a real WebAuthn presence ceremony against a real,
certificate-bound account over real HTTP.

## Amendment 8 (2026-10-21): Presence-gated permissions require the cfg relay unless they opt in (Issue #5272)

> **Superseded by Amendment 9 (2026-10-21):** the relay-required decision below was reversed; it is kept as history.

### Context

A WebAuthn prompt shows the site and the account, not the action. In the browser step-up flow the web page names the action at `presence/begin`, so a compromised page (XSS, a malicious extension, a changed web bundle) can show the admin one action and bind the token to another. The cfg presence relay (Amendment 7) does not have this weakness: `cfg` lodges the exact request, prints it in the admin's terminal, and `handlePresenceFinish` copies the binding from the lodged record, not from the page.

### Decision

Founder decision, option 1A: a presence-gated permission is *relay required* by default. A permission accepts a browser-minted presence token only if its static `permissionAssurance` entry sets `BrowserPresenceAllowed: true`; only `module:reject` does. Assurance-policy overrides cannot set it, so a permission that becomes presence-gated through an override is relay required.

- The presence token records the flow that minted it (relay or browser), and carries it across controller nodes. `requirePermission` refuses a browser-minted token for a permission without the opt-in with `401 presence_relay_required`; the challenge keeps `presence="required"` and adds `relay="required"`. The token is consumed.
- Only a cfg Bearer session or an mTLS admin certificate can lodge a relay request. `Principal` carries an explicit authentication channel, and the zero value is refused, so a web-cookie page cannot lodge its own request and confirm it on the relay page it also controls (`WEB_SESSION_CANNOT_LODGE`).
- A relay request ID attaches only to the ceremony that named it at `presence/begin`; a missing, extra or different ID at finish is refused with `REQUEST_CEREMONY_MISMATCH`.
- The web console does not start a WebAuthn ceremony for a relay-required challenge; it tells the admin to run the action with `cfg`. `cfg tenant approve-delete` keeps tenant deletion approval possible.

### Threat covered, and what is out of reach

Covered: a page that lies about the action cannot obtain an approval for a relay-required permission.

Out of reach: actions without a presence requirement (`terminal:create`, `steward:execute-scripts`, `script:admin` and installer writes carry none, so a page cannot misbind a tap for them; whether they should is a separate decision), and a compromised `cfg` host, whose terminal the admin is trusting to show the real action.

## Amendment 9 (2026-10-21): In-browser per-action passkey tap restored; the cfg relay is an equal alternative (Issue #5297)

### Context

Amendment 8 made ten presence-gated permissions relay-only (`tenant:approve-delete`, `tenant:crossing-approve-break-glass`, `module:approve`, `publisher-trust:add`, `registration:approve-by-cidr`, `osquery:execute`, `signing-credential:request`, `credential-request:approve`, `hyperv-profile:create`, `hyperv-profile:delete`). A web-only admin who has no `cfg` installed could then not run any of them.

### Decision

Founder decision, 2026-10-21, superseding Amendment 8's relay-required decision: the web admin experience must be self-contained, so the `cfg` relay is not required for any action. A high-risk action requires a fresh, per-action passkey tap in the browser; the `cfg` relay stays as an equal alternative path for CLI users.

- `Requirement.BrowserPresenceAllowed`, the token's relay-minted flag, the `presence_relay_required` refusal and the `relay="required"` challenge parameter are removed. The web console runs the in-browser WebAuthn ceremony for every presence challenge.
- Accepted residual risk: a compromised page (XSS, a malicious extension, a changed web bundle) can show the admin one action and bind the tap to another, because a WebAuthn prompt shows the site and the account, not the action. The founder accepts this risk for the browser path.

### Rules kept from Amendment 8

- Only a cfg Bearer session or an mTLS admin certificate can lodge a relay request; a web-cookie session is refused with `WEB_SESSION_CANNOT_LODGE`.
- A relay request ID attaches only to the ceremony that named it at `presence/begin`; a missing, extra or different ID at finish is refused with `REQUEST_CEREMONY_MISMATCH`.
- The server-side, single-use, short-lived action binding (method, canonical path with query, body hash, permission) is enforced for every presence token, and `cfg tenant approve-delete` remains available.

### Note (2026-10-21): Scoped API keys keep installer and upgrade automation; `AllowMachine` (Issue #5298)

Founder decision Q1 (a): human sessions need a per-action passkey tap for installer writes, steward binary publish, rollout start and upgrade dispatch, while scoped API keys keep working for installer upload, upgrade dispatch and config push. `Requirement.AllowMachine` records this in code: when true, an `AssuranceMachine` principal holding the permission skips both the `Min` and presence checks in `requirePermission`; human principals keep the full floor. It is set only in `permissionAssurance`, never by assurance-policy overrides, and `scanAPIKeysForPrivilegedAccess` does not report such permissions. Halt and rollback are `PresenceExemptRoutes` of `installer:dispatch:steward` and need no tap.

## Amendment 10 (2026-11-11): Software authenticators for dedicated agent accounts (Epic #6075)

### Context

An agent operations session has no TTY and no browser, but it must drive the whole product on a test cell: passkey enrollment and login, creating tenants and users, signing and running commands as a tenant user, publishing workflows and approving modules. §8 and ADR-036 give automation no path to any permission that requires presence, and this amendment does not change that. API-key principals stay terminal at `AssuranceMachine`.

> Note (2026-12-01): for which accounts can complete a presence tap on this date (root-scope accounts and the root agent account), see [Amendment 11](#amendment-11-2026-11-13-a-software-authenticator-on-a-dedicated-root-scope-agent-account-issue-6225), Context, and Decisions 4 and 5 for the root agent account. Since 2026-12-21, a tenant account with a passkey taps in its own tenant: see [Amendment 15](#amendment-15-2026-12-21-a-tenant-account-with-a-passkey-gives-a-presence-tap-epic-6576).

The agent instead holds an account of its own with a passkey, like a human administrator. The passkey is a software WebAuthn authenticator that `cfg` runs. Every assurance, presence and tenant-crossing rule applies to that account exactly as it applies to a human.

> Note (2026-12-01): for which accounts can complete a presence tap on this date (root-scope accounts and the root agent account), see [Amendment 11](#amendment-11-2026-11-13-a-software-authenticator-on-a-dedicated-root-scope-agent-account-issue-6225), Context, and Decisions 4 and 5 for the root agent account. Since 2026-12-21, a tenant account with a passkey taps in its own tenant: see [Amendment 15](#amendment-15-2026-12-21-a-tenant-account-with-a-passkey-gives-a-presence-tap-epic-6576).

### What a software authenticator proves

A software authenticator reports user verification (UV) without a human gesture. For an account that uses one, a presence token proves that the holder of a non-exportable authenticator key approved the exact bound action. It does not prove that a human was present. This is a deliberate, opt-in narrowing of what presence means, and it is limited to the accounts below.

The controller requests no attestation (go-webauthn default conveyance `none`). So the AAGUID that an authenticator reports is a claim, not a verified fact. Anyone who already holds enrollment rights for an account can register any software authenticator today. The policy below cannot prevent that. It governs the authenticator that CFGMS ships, it makes software-authenticator use visible, and it does not make the AAGUID a security boundary. Verified attestation is a separate decision.

### Decision

Founder decisions D1–D3 on epic #6075 (2026-11-10).

1. **Dedicated agent accounts only (D1).** `cfg authenticator` creates a software authenticator for one dedicated agent account. The authenticator uses a P-256 key. Where the platform key provider offers a non-exportable key, the key is created there. Otherwise it is held in OS-native secret storage. It is never stored in cleartext. Its responses carry UV=1, BE=0 and the distinct CFGMS AAGUID. `cfg` always emits that AAGUID and offers no option to change it, so the authenticator CFGMS ships is always visible as software.
2. **Two switches, both required, default off.** The controller accepts the CFGMS software AAGUID for an account only when both of these are true:
   - The account's tenant is listed in `webauthn.allow_software_authenticators.tenants` in `controller.cfg`. The match is exact: a listed tenant does not cover its child tenants, so each tenant is listed on its own. This is a rarely-touched setting on the controller host, so a phished tenant admin cannot enable it through the API (tenant metadata is API-writable and is not used for this).
   - The account carries the per-account software-authenticator flag. Setting or clearing the flag needs a fresh presence tap and writes an audit record.

   The controller never honours the tenant list for an account that can reach the whole fleet: an account with an empty `TenantID`, or an account whose `TenantID` is the root tenant. If the root tenant ID cannot be resolved, the controller refuses. *Superseded in part by [Amendment 11](#amendment-11-2026-11-13-a-software-authenticator-on-a-dedicated-root-scope-agent-account-issue-6225): a root-scope account is now judged by a separate setting and stricter conditions.* The controller checks the setting at registration and again at every use: passkey login, step-up elevation, presence, every WebAuthn operator-proof verification (run-command dispatch, workflow publish and stored-publication re-verification) and live session revalidation. So turning either switch off makes existing software credentials, and sessions they minted, inert at the next request without deleting them.
3. **Recorded and audited.** The controller stores the AAGUID and the attestation format of every credential at registration. A credential with the CFGMS software AAGUID is flagged on the account and in every audit record of its registration and use.
4. **No crossing carve-out (D2).** The first account in a client tenant is created by root break-glass, which stays loud and audited. That account then enrolls the agent authenticator through the public enrollment link. After that, the tenant-scoped agent account works in its own tenant and needs no crossing.
   Note (2026-12-17): amended by [Amendment 14](#amendment-14-2026-12-06-an-agents-authenticator-enrolls-by-an-approved-public-key-with-no-enrollment-link-epic-6825): an agent account enrolls its software authenticator by an approved public key, not through the enrollment link.
5. **Credential store skew is an error (D3).** A credential store written by a different `cfg` format version gives a clear versioned-header error. There is no fallback and no migration (consistent with #5200 and #6074).

### Key storage selection on Linux and macOS (Issue #6419)

Founder decision (2026-11-21): where the platform key provider offers no non-exportable key, Decision 1's OS-native secret storage is implemented, and headless Linux keeps working through a named opt-in.

With no `--key-provider`, `cfg authenticator create` on Linux and macOS selects, in order:

1. **TPM (Linux).** A usable TPM 2.0 holds the key, as `--key-provider tpm` does. The key is non-exportable. The endorsement key certificate is not required on this path; it is needed only for the attestation a root agent account requires, and `--key-provider tpm` keeps requiring it.
2. **OS keychain.** The `oskeychain` provider: the login Keychain on macOS, the Secret Service on Linux when a session bus exposes an unlocked collection. The record has protection `keychain` and holds the keychain item name (derived from the credential ID), never key bytes. The Linux kernel session keyring is excluded (the provider's `native_only` option), because it is lost at logout and reboot.
3. **Neither.** `create` refuses, creates nothing, and names the ways forward: enable a TPM or virtual TPM, run a Secret Service, or pass `--key-provider store`.

`--key-provider store` is the encrypted file store, chosen only by name. It works on every platform, including headless Linux, and on Linux and macOS `create` warns on stderr that code running as the same user can recover the key. `list` labels it as the file store and its protection value stays `store`. A root agent account still needs `--key-provider tpm` (Amendment 11), so the file store serves tenant agent accounts only. Windows is unchanged.

There is no record migration. The record version stays 1: a record written before this change keeps working as a `store` record, and an older `cfg` refuses a `keychain` record with its existing unknown-protection error (it can delete only the record, not the keychain item). No fallback is added for record versions (Decision 5).

Honest limits: only the TPM path stops code running as the agent's user from extracting the key. A macOS Keychain item written through the `security` command and a Linux Secret Service item do not stop another process of the same user from reading it while the keychain is unlocked; they take the key out of a file whose decryption inputs sit beside it. No path stops a process running as the same user from asking for a signature.

### Consequences

- An agent session can test continuously deployed cells end to end without any gate being weakened for automation in general.
- **Accepted residual risk:** whoever controls the agent host can use the authenticator key for every presence-gated action that the agent account holds, within its tenant. These bounds limit the risk: the account never reaches the whole fleet (*superseded in part by Amendment 11, which permits a limited root-scope agent account*), the tenant switch lives in `controller.cfg` and the account switch needs a presence tap, every use is audited and flagged, and disabling the account, deleting the credential or turning either switch off revokes it at the next request.
  Note (2026-12-01): for which accounts can complete a presence tap on this date (root-scope accounts and the root agent account), see [Amendment 11](#amendment-11-2026-11-13-a-software-authenticator-on-a-dedicated-root-scope-agent-account-issue-6225), Context, and Decisions 4 and 5 for the root agent account. Since 2026-12-21, a tenant account with a passkey taps in its own tenant: see [Amendment 15](#amendment-15-2026-12-21-a-tenant-account-with-a-passkey-gives-a-presence-tap-epic-6576).
- §8 stands. An agent account is a passkey account at the assurance level its authenticator earns. It is not a machine principal, and it gains no machine exception.

## Amendment 11 (2026-11-13): A software authenticator on a dedicated root-scope agent account (Issue #6225)

### Context

Epic #6075 aims at an agent that drives the product end to end under the same rules as a human, including presence-gated requests and module approval. Amendment 10 refused every root-scope account. A tenant-scoped account cannot hold `webauthn:assert-presence` or `webauthn:elevate`: both are in `permissionAssurance` but not in `knownPermissions`, so no account `Permissions` slice can hold them, and a principal reaches them only through `ImplicitAdmin`. Story #6151 (PR #6223) showed that the presence-gated request and module-approve steps cannot be shown with a tenant-scoped agent account.

> Note (2026-12-21): superseded by [Amendment 15](#amendment-15-2026-12-21-a-tenant-account-with-a-passkey-gives-a-presence-tap-epic-6576): a tenant account with a passkey holds both ceremonies in its own tenant.

Founder decision (2026-11-12): revise D1. A software authenticator may be bound to a **dedicated root-scope agent account**, under stricter conditions than the tenant path. Amendment 10's non-goal "software authenticators for root-scope accounts" is withdrawn for this dedicated account only.

### Decision

1. **A separate opt-in in `controller.cfg`.** `webauthn.allow_software_authenticators.root_agent_accounts` is a boolean next to the `tenants` list. Absent means off. It has no API writer: changing it is an operator edit of `controller.cfg` on the controller host plus a controller restart, so a phished administrator cannot widen it through the API. The controller logs the effective value at startup when it is on.
2. **Eligibility.** A root-scope account may hold a CFGMS software authenticator only when all of these hold: the setting is on; `RootScope` is true; the per-account flag `account.AllowSoftwareAuthenticator` is set; the account is not `cfgms-admin` (the system admin account) and holds no bound admin certificate; and every credential the account holds is a CFGMS software credential (no platform or hardware authenticator). The flag is the existing one, set by `PUT /accounts/{username}/software-authenticator` (root-scope caller, Strong assurance plus a presence tap, audit event with previous and new value). The same predicate runs at registration, at flag-set time (the name and certificate rules) and at every use through `softwareAuthenticatorPermitted`. A human credential added later therefore makes the software credential inert at the next request. The stored credential is not deleted.
3. **No new crossing.** The flag changes neither `GlobalScope`, `AccountBound` nor `RootScoped`, so the agent is treated like a human root account by the ADR-025 boundary. It needs a crossing grant or break-glass to act below root, and it cannot create one: all five `tenant:crossing-*` permissions are excluded below. Break-glass is a tenant-crossing record (ADR-025), not an account kind, so there is nothing to refuse there.
4. **Limited authority (founder decision, 2026-11-13).** Every principal of a root-scope account that carries the flag, whether it comes from a session or from an admin certificate bound to the account, does **not** receive `ImplicitAdmin`. The principal is marked `RootAgent` and holds only the allowlist below, a named set in code (`rootAgentPermissions`). The restriction keys on the flag (`acct.RootScope && acct.AllowSoftwareAuthenticator`), not on which credential signed in and not on the root-agent setting or the eligibility predicate. A human credential added later, or the setting being switched off, cannot return the account to full admin. Returning to full admin needs the flag cleared, which needs another root caller and a presence tap; a flagged account cannot clear its own flag. The principal refresh re-derives the restriction on every request. A request outside the allowlist is refused with 403 and audited with the software-authenticator marker.
5. **Allowlist (16 permissions, exact).** `webauthn:assert-presence`, `webauthn:elevate`, `tenant:create`, `tenant:list`, `tenant:read`, `account:create`, `steward:list`, `steward:read`, `steward:read-scripts`, `steward:execute-scripts`, `operator-payload:sign`, `workflow:publish`, `workflow:read`, `workflow:list`, `module:approve`, `module:list-approvals`. Only `webauthn:assert-presence` and `webauthn:elevate` are outside `knownPermissions`. `account:create` is guarded in its handler: a root agent may create only a new tenant-scoped account, and a request that sets `root_scope`, names an existing account or sets `reset_credentials` is refused with 403 `ROOT_AGENT_LIMITED`.
6. **Excluded, default deny.** Every permission not in the allowlist is refused, including every key of `knownPermissions` and `permissionAssurance`. By class: authority and credential flags (`account:set-software-authenticator`, `account:update`, `account:delete`, `account:revoke-enrollment-link`); credential administration (`webauthn:register`, `webauthn:revoke`, `webauthn:rename`, `webauthn:list`, `cert-binding:*`, `signing-credential:request`, `session:*`, `cli-login:approve`, `enrolment-token:*`, `steward:rotate-credentials`, `steward:move-identity`, every `certificate:*`); credentials that carry the root-scope marker (`credential-request:approve` and the other `credential-request:*` permissions); roles, permissions and policy (every `rbac:*`, `assurance-policy:set`, `assurance-policy:get`); tenant crossings (all five `tenant:crossing-*`); API keys and automation credentials (every `api-key:*`, `rollout-credential:create`, `rollout-automation:set`, `automation-grant:create`, `automation-grant:revoke`, `content-approval:approve`, `content-approval:revoke`, `content-library:set-mode`); trust and controller settings (`module:reject`, the `installer:*` publish, approve, upload and dispatch permissions, `notification:configure`, `registration:manage-ip-trust`, `registration:manage-refresh-policy`, `refresh:set-policy`, `tenant:update`, `tenant:manage`, `tenant:delete`, `tenant:approve-delete`, `workflow:write`, `workflow:execute`). Adding to the allowlist later is a deliberate, reviewed change to one named set.
7. **Audit.** Registration refusals and every use of a software authenticator on a root agent account carry the existing software-authenticator marker and `root_scope: true`, which tells them from tenant use. A refusal's `reason` names the failed condition.
8. **Revocation.** Turning the setting off (edit and restart), clearing the flag, or giving the account a non-software credential makes the controller ignore its software credentials at the next request.

### Consequences

- **Supersedes in part** Amendment 10 Decision 2 ("never honours the setting for an account that can reach the whole fleet") and the Amendment 10 consequence that the account never reaches the whole fleet, for the dedicated root agent account only. The tenant path is unchanged.
- **Key protection is not server-observable.** *Superseded by [Amendment 12](#amendment-12-2026-11-13-server-verified-tpm-attestation-for-a-root-agent-accounts-software-authenticator-issue-6227): a root agent account now requires a TPM attestation the controller verifies.* The controller requests no attestation. It records the AAGUID and attestation format "none", and the CFGMS software AAGUID is the same whether the client keeps the key in a platform key provider or in the encrypted credential store; both are self-asserted. The controller therefore cannot require a non-exportable key. Operators must create a root agent account's authenticator with the platform key provider (`--key-provider platform`). A client-side refusal to register a `store`-protected authenticator against a root-scope account is separate work in `cmd/cfg`.
- **Accepted residual risk.** Within the allowlist a root agent account has fleet-wide reach below the ADR-025 root-to-MSP boundary. Whoever controls the agent host can use the authenticator key for every presence-gated action the account holds, and the key protection is not verifiable by the server. These bounds limit the risk: the setting lives in `controller.cfg`, the flag needs another root caller and a presence tap, the allowlist excludes credential, role, key, trust and crossing administration, every use is audited and marked `root_scope`, and the setting, the flag or a human credential revokes the credential at the next request.
- §8 stands: the agent account is a passkey account, not a machine principal.

## Amendment 12 (2026-11-13): Server-verified TPM attestation for a root agent account's software authenticator (Issue #6227)

### Context

Amendment 11 lets a dedicated root-scope agent account hold a CFGMS software authenticator, under a 16-permission allowlist. No person is present at each use, so where the key lives is the main protection and it must be non-exportable. The controller could not verify that: it requested attestation "none" and recorded the self-asserted AAGUID and format. The CFGMS AAGUID and the WebAuthn backup flags are identical whether the client keeps the key in a TPM or in the encrypted credential store, and a client-side check alone can be skipped by a modified client.

Founder decision (2026-11-13): the server **requires cryptographic proof that a root agent account's authenticator key lives in a TPM**. It applies to root agent accounts only. Human accounts and tenant-scoped software authenticators keep Amendment 10's behavior: any passkey is accepted (macOS, synced and hardware keys included) and no attestation is required. The client half (a TPM-held key and the attestation producer in `cfg`, `pkg/softauthn/tpmkey`) is a separate story. There is no operator off-switch for the requirement.

### Decision

1. **The trigger is the account.** A *root agent account* is `RootScope && AllowSoftwareAuthenticator` (the Amendment 11 mark, `rootAgentSession`). The trigger does not depend on the credential's AAGUID, which is self-asserted, and does not depend on `root_agent_accounts`: turning the setting off does not relax the requirement. Every credential registered on a root agent account, whatever AAGUID or format it claims, must carry a verified TPM attestation, or registration is refused and nothing is stored. The check is made on both registration routes (admin register and enrollment token) and, for the policy half, on the account record reloaded from the durable store.
2. **Mechanism: an EK-bound attestation key activated by a software `MakeCredential`, carried in the WebAuthn `tpm` attestation format.** go-webauthn verifies the `tpm` statement's structure (the public area matches the credential key, `certInfo` is a `TPM_ST_ATTEST_CERTIFY` whose `extraData` is the hash of `authData || clientDataHash`, the signature verifies under `x5c[0]`, `x5c[0]` has the AIK profile) but **never verifies the `x5c` chain** when no metadata provider is configured, and the controller configures none. So the controller makes every trust decision itself and uses the library only for the structural checks. Rejected: the controller as a privacy CA issuing AIK certificates (the same activation exchange plus a CA key and issuance policy, for no extra assurance); a custom registered attestation format (`protocol.RegisterAttestationFormat` is process-global and has no access to per-ceremony state or the configured roots).
3. **Begin extension.** For a root agent account both begin handlers add the per-ceremony option `WithConveyancePreference(PreferDirectAttestation)` (the global attestation preference is untouched) and require a body `{"tpm":{"ek_cert_chain":["<base64 DER EK certificate>", ...intermediates],"ak_public":"<base64 TPMT_PUBLIC of the AK>"}}`, capped at 64 KiB. The controller verifies the EK certificate chain to an operator-configured root (any key usage, the critical subject alternative name cleared on a copy as go-webauthn does for the AIK certificate, the current time), requires the AK to be ECC NIST P-256, ECDSA with SHA-256, `restricted`, `sign`, `fixedTPM`, `fixedParent` and `sensitiveDataOrigin` (authenticated by the activation, which binds to the AK's TPM name), generates a random 32-byte secret and wraps it for the AK name and the EK public key with `credactivation.Generate` (no TPM is needed on the controller). The pending ceremony session carries the AK, the EK identity and a digest of the secret, single use and with the session's TTL and binding, in the cluster wire form too. The response is the usual creation options object plus one top-level member `"cfgmsTpm":{"credential_blob":"<b64>","encrypted_secret":"<b64>"}`. A missing, oversized or invalid body is refused with `400 TPM_ATTESTATION_REQUIRED`.
4. **Finish.** The attestation object is `fmt: "tpm"` with the standard members plus one extra `attStmt` key, `cfgmsActivation`, holding the secret the TPM recovered with `ActivateCredential`. `x5c[0]` is a client-built carrier certificate that only satisfies the library's profile check: the controller uses only its public key. After `FinishRegistration` succeeds the controller requires, in this order: format `tpm`; `x5c[0]` holds the AK stored at begin; `cfgmsActivation` matches the stored secret (constant-time compare); the certified public area is `fixedTPM`, `fixedParent`, `sensitiveDataOrigin` and a sign-only key. The pending session is consumed by the existing single-use take, so the secret and the exchange are single use, and `certInfo.extraData` binds the certification to the ceremony's challenge. A `FinishRegistration` failure for a TPM-required ceremony is audited as well.
5. **Roots are operator-configured.** `webauthn.allow_software_authenticators.root_agent_tpm_roots` is a list of PEM file paths next to `tenants` and `root_agent_accounts`. It has no API writer: it is changed by editing `controller.cfg` and restarting. A file that cannot be read or holds no certificate fails startup. An empty list is valid and refuses every root agent registration (`tpm_no_trusted_roots`). **No roots are shipped in the repository**: an unverified vendor root in the tree is a supply-chain hole. The operator obtains each manufacturer's published EK root and intermediate CA certificates from the manufacturer and verifies them out of band. The update process is the same edit and restart.
6. **Fail closed.** No trusted roots configured, an unreadable root, an unknown root or any verification error is a refusal.
7. **The credential records the result.** `tpm_attestation` on the stored credential holds the endorsement certificate identity: manufacturer, model and firmware (best effort from the certificate's TCG device attributes, empty when absent), issuer, serial and the SHA-256 of the EK public key, plus the verification time. The registration audit event carries the same facts, so an auditor can tell which TPM holds each root agent key. Refusals are audited with `root_scope: true` and a `reason` (`tpm_attestation_required`, `tpm_no_trusted_roots`, `tpm_ek_chain`, `tpm_ak_template`, `tpm_attestation_format`, `tpm_attestation_invalid`, `tpm_ak_mismatch`, `tpm_activation_failed`, `tpm_key_not_fixed`).
8. **Use time.** On a root agent account every credential without a recorded TPM attestation is unusable, whatever its AAGUID: login, step-up, presence, operator-payload signing, workflow publish, run-command proof, steward roster inclusion and the session checks see a view without it, and it does not count as an authenticator. A credential registered before this amendment, or added by a client that lied about its AAGUID, is therefore inert. The stored credential is not deleted: it is listed and can be revoked. A stale unattested credential keeps the account "already enrolled" for the enrollment link, so a human root caller revokes it and the agent registers again.
   Note (2026-12-17): amended by [Amendment 14](#amendment-14-2026-12-06-an-agents-authenticator-enrolls-by-an-approved-public-key-with-no-enrollment-link-epic-6825): the root agent account registers its authenticator by an approved public key, not through the enrollment link; the TPM attestation rule applies to that route unchanged.

### Consequences

- **Supersedes in part** Amendment 11's consequence "Key protection is not server-observable" for the root agent account only. Amendment 11's eligibility, allowlist and revocation rules stand; this adds a requirement.
- **Accepted limitations.** A root agent account cannot run from macOS: no TPM attestation exists for an arbitrary third-party Secure Enclave key. A TPM whose endorsement certificate is not in NV storage (some firmware TPMs publish it only online) is unsupported in this version. Interoperability with real hardware (hardware EK chains, Windows TBS access for a standard user, firmware TPMs) cannot be proven by the automated tests, which use a software TPM and a CA generated at test time, and is measured operationally after release.
- **Not re-verified at use.** The recorded result is the evidence; the stored attestation is not re-verified at each use and no FIDO metadata service is consulted.
- **Residual risk.** A TPM-held key cannot be copied to another machine, but whoever controls the agent host can still ask the TPM to sign for every presence-gated action the account holds, within the Amendment 11 allowlist.

## Amendment 13 (2026-11-21): Credential creation, permission widening and break-glass need a per-action presence tap (Issue #6408)

### Context

The controller's threat model assumes an admin session or device can be hijacked, but that a hijacker cannot produce a fresh passkey assertion. The per-action presence tap (`RequireUserPresence`, Decision 4 and Amendment 2) is the control that bounds a hijacked session. Several permissions that create durable access, widen permissions or take over another administrator required only `AssuranceStrong`, which every passkey-established session already holds, so a hijacked session ran them with no tap. A browser session was observed updating two accounts' permission sets, and opening a break-glass crossing to do it, with no tap.

### Decision

Every action that creates a credential, adds an authenticator, binds a certificate, grants or widens permissions, changes an account, or opens a break-glass crossing needs a fresh per-action presence tap. `permissionAssurance` sets `RequireUserPresence: true` next to `Min: AssuranceStrong` on these permissions:

| Permission | Effect |
|---|---|
| `account:create` | Creates an account with permissions and returns its enrollment link. |
| `account:update` | Changes another account's permissions, disables it, or resets its credentials and returns a fresh enrollment link. |
| `webauthn:register` | Adds a passkey to an existing account (`register/begin` and `register/finish`). |
| `cert-binding:bind`, `cert-binding:rotate` | Binds an mTLS certificate to an account. |
| `api-key:create` | Creates a durable bearer credential. |
| `rbac:create-role`, `rbac:update-role`, `rbac:assign-role`, `role:write` | Creates, widens or assigns permissions. |
| `tenant:crossing-break-glass` | Opens root reach into a client tenant. |

Access reductions do not need a tap, so fast containment stays available: `account:delete`, `account:revoke-enrollment-link`, `webauthn:revoke`, `cert-binding:revoke`, `rbac:revoke-role`, `rbac:delete-role` and `session:revoke` (which has no `permissionAssurance` entry). `DELETE /api/v1/roles/{name}` is `role:write` and stays tap-free through a `PresenceExemptRoutes` entry on `role:write`.

Two choices follow from how presence requirements are matched:

1. **`account:update` is all-or-nothing.** A presence requirement matches on method and route (`PresenceExemptRoutes`), not on the request body, so disabling an account is gated like every other update. A body-dependent gate would need handler code and is not added. Disabling an account in a hurry goes through `account:delete`, `webauthn:revoke`, `cert-binding:revoke`, `rbac:revoke-role` or `session:revoke`, none of which needs a tap.
2. **Adding a passkey in the browser takes two taps.** Both `register/begin` and `register/finish` are gated, and a presence token is single use and bound to one request, so the browser flow runs the tap twice.

This **supersedes** Amendment 1's statement that "`webauthn:register` (add-to-existing) stays at `AssuranceStrong`". Redeeming an enrollment token for a first passkey is unchanged: it uses `/api/v1/web/passkey/enroll/begin|finish`, which have no `permissionAssurance` entry and need no tap.

### Consequences

- **Automation keeps working where a `cfg` path exists.** An agent account with a CFGMS software authenticator (Amendment 10) answers a presence challenge headlessly through the `cfg` step-up handler. `cfg account create`, `cfg account update`, `cfg account cert bind` and `rotate`, and `cfg tenant break-glass` use the step-up-aware session client, so `--authenticator` answers presence for them. `cfg api-key list`, `get`, `create` and `revoke` call the `/api-keys` routes through the same step-up-aware session client. `cfg api-key create` (`api-key:create`) and `cfg api-key revoke` (`api-key:delete`) need a Strong credential, the admin bundle or `--authenticator`; a browser session opened with `cfg login` or `cfg connect` can list and get keys but cannot create or revoke them. `create` also needs presence, which the `cfg` step-up handler answers, so `--authenticator` answers it headlessly. With `--store-credential <target>`, `cfg api-key create` checks that the OS secret store is open and that the item does not exist before it asks the controller for a key, then writes the key straight to the store and never prints it. `cfg webauthn register` is unsupported, so adding a passkey is web-only. Amendment 11's root agent allowlist is unchanged: of these permissions only `account:create` is on it, so a root agent still cannot update accounts, bind certificates, create keys or roles, or open break-glass.
  Note (2026-12-01): for which accounts can complete a presence tap on this date (root-scope accounts and the root agent account), see [Amendment 11](#amendment-11-2026-11-13-a-software-authenticator-on-a-dedicated-root-scope-agent-account-issue-6225), Context, and Decisions 4 and 5 for the root agent account. Since 2026-12-21, a tenant account with a passkey taps in its own tenant: see [Amendment 15](#amendment-15-2026-12-21-a-tenant-account-with-a-passkey-gives-a-presence-tap-epic-6576).
- **A principal needs a passkey to tap.** The gated routes are reachable only by a principal that already holds a registered credential. A newly bootstrapped administrator account that holds only an admin certificate holds none, so its first passkey comes from enrollment-token redemption, which is unchanged.
- **The web needs no new mechanism.** `apiFetch` already runs the step-up modal on any `CFGMS-StepUp` 401 with `presence="required"`.
- **Not covered here.** Presence for `terminal:create`, `steward:execute-scripts`, `script:admin` and installer writes stays the separate decision Amendment 8 left open. `tenant:crossing-approve-break-glass` is already presence-gated, and the second-approver rules are unchanged.
- **Accepted residual risk.** Amendment 9's residual risk applies to the new taps: a compromised page can show the admin one action and bind the tap to another. The server-side action binding (method, path, body hash, permission) still refuses a token minted for a different request.

## Amendment 14 (2026-12-06): An agent's authenticator enrolls by an approved public key, with no enrollment link (Epic #6825)

**Status:** Accepted · **Deciders:** Founder · **Amends:** Amendment 10, Decision 4

### Context

An enrollment link is a bearer secret: whoever redeems it first registers a passkey on the account. For an agent account, `cfg account create` prints the link, and a person carries it to the agent host. On the way it passes through a screen, a terminal, a chat or an assistant's context, and in some remote terminals copy and paste does not work. `cfg` exists so that agents can operate the platform. The link only authorizes a public key that the agent host has already made.

### Decision

1. **Enrollment request.** `cfg` produces, from an agent's software authenticator, an enrollment request: the public key and credential ID, signed by that key, and a short fingerprint of the key. It holds no secret and may travel by any channel.
2. **The admin approves the key.** An agent account is created, or given its authenticator, with an enrollment request. This needs the same authority and presence tap as `account:create` (Amendment 13). The controller stores the approved public key on the account and audits it. No enrollment link is minted for that account, and no response, output, log or audit record holds one.
3. **Registration proves possession live.** The agent host registers in a ceremony with a fresh controller challenge. The controller accepts only a credential whose public key equals the approved one. Any other key is refused and nothing is stored. The approval is single use, and a refused attempt does not consume it. An approved key that is not yet registered can be revoked without a tap, as an access reduction.
4. **The gates are unchanged.** Amendment 10's two switches and excluded account shapes, Amendment 11's root agent setting and allowlist, and Amendment 12's server-verified TPM attestation apply to this route exactly as to the enrollment-link route.
5. **The fingerprint guards the hand-over.** `cfg` and the web app show the fingerprint on both sides. Comparing it catches a key swapped in transit.
6. **Scope.** This applies to agent software authenticators. A person's first passkey still enrolls through an enrollment link. How that link is handed over is a separate decision.

Amendment 10, Decision 4 is amended: the first tenant agent account enrolls its authenticator by an approved public key under this amendment, not through the enrollment link.

### Threat-model bounds

- A leaked enrollment request gives nothing. It registers only the key whose private half stays on the agent host.
- A phished admin session without the passkey cannot approve a key, because approval needs a tap.
- A phished admin who can tap can approve an attacker's key, as today the same admin can create an account and take its link. Audit and revocation bound it.
- An attacker who swaps the request in transit gets their key approved unless the fingerprint is compared. This risk is accepted; `cfg` and the web app show the fingerprint on both sides.

### Consequences

- An agent can drive every step of agent onboarding through `cfg`. Nothing secret is printed, written or carried.
- "No cleartext secrets on disk" needs no exception.
- Person accounts keep the enrollment link until that separate decision is made.

## Amendment 15 (2026-12-21): A tenant account with a passkey gives a presence tap (Epic #6576)

**Status:** Accepted · **Deciders:** Founder · **Amends:** Amendment 11, Context

### Context

Amendment 11 recorded that a tenant-scoped account cannot hold `webauthn:assert-presence` or `webauthn:elevate`, so only root-scope accounts and the root agent account could complete a presence tap or a step-up. An MSP works in its own tenant, and many set-up actions need a fresh tap: creating an account, assigning a role, creating an API key or an automation grant, creating or changing a workflow trigger. So an MSP admin could not do them without a root account. That limit mixed up the root tenant, which is the SaaS operator level, with the admins of an MSP. Founder decisions (2026-12-01 and 2026-12-21): any admin account with a passkey can tap for each action that its roles allow, in its own tenant; roles and permissions, not being root, decide what each person may do.

### Decision

1. **Who taps.** A presence tap and a step-up are open to each passkey account principal, at any level, for the actions its roles and permissions allow, in its own tenant. Roles decide the rest: for example, a tech who holds only trigger rights can tap to run a workflow but not to edit it. The principal is resolved from a durable account record, has Basic assurance or higher, and signed in on a channel a person uses: a web session, a `cfg` session, or an admin certificate bound to the account.
2. **Not a role permission.** The two ceremonies are not permissions a role gives. They stay out of `knownPermissions`; a permission list that names them grants nothing; an assurance-policy override may not name them.
3. **Not a root-tenant member without root scope.** Such an account's tenant scope reaches every tenant without an ADR-025 crossing, so a tap would let one account act across every MSP. Root-scope accounts keep their existing path, and SaaS operator work stays at the root level.
4. **Never a machine principal.** API keys (rollout credentials included), automation grants, script relay principals, stewards, the trigger-fire principal and any principal with no account never hold them. §8 stands.
5. **No tap reaches beyond the caller.** Passkey registration on another account, certificate bind and rotate, and credential-request approval into an existing account refuse a target broader than the caller (`PERMISSION_ESCALATION`). Cell-wide settings and module approval stay root-scope only.
6. **Unchanged.** Amendment 10's two switches still decide whether a tenant account's software authenticator may tap, and every such use is marked in the audit record.

### Threat-model bounds

- A phished tenant admin who can tap can do the tapped actions that admin's permissions allow, in that admin's tenant only. Audit and revocation bound it, as for a root admin today.

### Consequences

- An MSP admin does set-up actions in the MSP's tenant without a root account.
- Amendment 11's Context statement that only root-scope accounts reach the two ceremonies no longer holds.

## Amendment 16 (2026-12-21): A root agent account's admin certificate (Epics #7183 and #7215)

**Status:** Accepted · **Deciders:** Founder · **Amends:** Amendment 11

### Context

A Claude session must be able to set up and run a test cluster on its own. Founder decision (2026-12-20): a root agent account may hold an admin certificate. Amendment 12 requires the root agent account's signing key to be TPM-attested, and the controller cannot verify where a certificate's key is held.

### Decision

1. **A root agent account may hold, rotate and renew an admin certificate.** A principal from that certificate is a `RootAgent` principal and holds only the Amendment 11 allowlist. The certificate adds no permission. Amendment 11 Decision 2 stays: while a certificate is bound, the account's software authenticator cannot be used.
2. **Audit.** A refused request names the channel and, for a certificate, its serial.
3. **Operator signatures are refused by default.** An X.509 operator proof made with a root agent account's admin certificate is refused, because Amendment 12 requires that account's signing key to be TPM-attested.
4. **An explicit setting allows them.** `webauthn.allow_software_authenticators.root_agent_x509_operator_proof` in `controller.cfg` allows such a proof. Absent means off. It has no API writer, a change needs a controller restart, and the controller logs at startup when it is on. It is meant for test clusters. Amendment 12's TPM requirement for the software authenticator keeps no off-switch.

### Consequences

- An agent session can run a test cluster with an admin certificate, within the root agent allowlist.
- Defaults stay at the strongest setting; the weaker behaviour needs an explicit, logged operator choice.

## Amendment 17 (2026-12-31): A person taps for each change to what a device gets or runs

**Status:** Accepted · **Deciders:** Founder · **Amends:** Decision 4; Amendment 9, note on Issue #5298

### Context

Decision 4 keeps the list of actions that need a presence tap small, and makes each addition a founder decision. Later amendments and notes added actions one at a time. Founder decision (2026-12-31): one rule covers every action by which a person changes what a device gets or runs.

### Decision

1. **These actions need a fresh presence tap from a person:** a config push, a config write or delete for one device, a config rollback, starting or resuming a device job, moving a device to another tenant, and removing the agent from a device.
2. **One tap covers one request.** A request may name many devices. The tap is bound to that request, as for every other presence tap.
3. **Agent removal** accepts the person's operator signature for that removal in place of the tap. A locked steward accepts only the signature.
4. **No tap:** reads, a rollback preview, cancelling a rollback, pausing or cancelling a job, and decommission alone, which removes no software from the device.
5. **Automation is unchanged.** An API key keeps the routes it can use today and gets no new one. A step of a running workflow asks for no tap.
6. Live queries, and actions that already take a person's operator signature for each request, keep their own rule.

### Consequences

- A person who changes many devices in one request taps once.
- The note on Issue #5298 stays true for API keys. For people, config push joins the actions that it lists.
- An admin certificate whose account holds no passkey cannot do these actions. On a new controller, an administrator registers a passkey first.
- A new route by which a person changes what a device gets or runs needs the tap from the start.
