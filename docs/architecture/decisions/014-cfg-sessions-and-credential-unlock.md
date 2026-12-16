# ADR-014: cfg Admin Sessions and Credential Storage (Zero Standing Privilege)

**Status:** Accepted

**Date:** 2026-06-28

**Amended:** 2026-12-04 (Amendment 1: device-bound sessions)

**Deciders:** Founder, Architecture

**Related:** Epic #2213 (cfg install + zero-standing-privilege controller sessions). [006](006-module-packaging-and-distribution.md) and [013](013-steward-controller-trust-and-distribution.md) (admin/trust model — the admin mTLS bundle this ADR puts behind a session). Auth-tier policy epic #1419 (session principals must be consistent with its tiers). Central provider system (`pkg/secrets`) — the storage seam reused here.

---

## Context

`cfg` is a **stateless, invoke-and-exit** admin CLI: each subcommand independently resolves an API client and makes HTTPS calls to the **controller's REST API**, managing the controller and managing stewards **only through the controller**. It has no resident process between invocations.

Today, authentication is the admin **mTLS bundle**, auto-discovered from disk (`--bundle` flag → `CFGMS_ADMIN_BUNDLE` → `os.UserConfigDir()/cfgms/admin.bundle.yaml` → system path). This works, but it means **using `cfg` at all silently exercises the long-lived admin credential on every invocation** — the credential is standing, always-usable authority. For a tool that pushes config, modules, and scripts to endpoints through the controller, an admin credential that is silently usable for its entire lifetime is a large blast radius if the workstation, account, or controller is compromised.

The operator goals (epic #2213) are: install `cfg` on PATH; have it *remember* the controllers it knows; reconnect in a later session without re-importing the bundle or relying on out-of-band notes; and keep the active connection discoverable (including by an AI assistant working in the repo). The security goal layered on top: **zero standing privilege** — the long-lived credential is never silently usable; using a controller requires an explicit, auth-gated `cfg connect` that establishes a short-lived, controller-revocable session.

Two facts constrain the design:

1. **`cfg` is stateless.** There is no daemon to hold a session in memory across invocations. Anything that must persist between two `cfg` commands has to live on disk, in the OS-native secret store, or in the process environment.
2. **No cleartext secrets on disk** is a zero-tolerance rule (CLAUDE.md), in dev as in prod.

These two together rule out the naive answer (drop a bearer token in a file) and the tempting answer (run an agent that holds the token), and point at the OS-native secret store.

---

## Decision

### 1. Zero standing privilege via an explicit, short-lived session

There is no path by which `cfg` uses the long-lived admin credential without an explicit `cfg connect`. `connect` unlocks the credential **once** to authenticate to the controller, which mints a short-lived session token; the **session token is the only standing authorization artifact**, and it is bounded and revocable. Token renewal never re-reads the long-lived credential. `cfg disconnect` (and idle/absolute expiry) ends the session and re-locks the credential.

### 2. Controller-issued rolling session token

On a valid connect (admin mTLS), the controller mints an opaque token: **32 bytes from `crypto/rand`, base64url** (≥256-bit entropy), non-JWT for v1. Each authenticated request carries `Authorization: Bearer <token>`; each authenticated response returns a freshly-TTL'd replacement in the **`X-Session-Token`** header, so continuous use stays valid. The controller stores **`SHA-256(token)`**, never the raw token, and **never logs token values** (`logging.SanitizeLogValue`). The session store is **in-memory for v1** (controller restart ⇒ re-auth).

**Addendum (story #2736, epic #2735):** A durable `session.Store` implementation backed by SQLite (`pkg/storage/providers/sqlite.SQLiteSessionTokenStore`) is now available. When wired via `server.SetDurableSessionStore`, both the CLI session manager and the web session manager share the same store, enabling sessions to survive controller restarts with no re-authentication. Nodes in a cluster that share the same SQLite file can validate each other's sessions (cache miss → store lookup) and detect cross-node revocation (store record deleted on revoke; the next Validate on any node sees ErrSessionNotFound). The SHA-256(token) key invariant is maintained: the raw token is never written to the durable store.

**Addendum (story #3310, epic #2858):** Sessions are now bound to the channel that issued them. The `session.Session` struct and both durable stores (`session_token_records` in SQLite, `session_token_store` in Postgres) carry a `channel TEXT NOT NULL DEFAULT ''` column. `SetDurableSessionStore` sets `Config.Channel = "cli"` for the CLI manager and `Config.Channel = "web"` for the web session manager. At issuance, `manager.issue` stamps `Session.Channel` from `Config.Channel`. `Validate`, `List`, and `Revoke` all enforce channel isolation: a token issued by one channel is rejected (or not listed / not deleted) by the other. Back-filled legacy records have an empty channel string and are rejected by both managers — this is a deliberate one-time forced re-auth on upgrade. `ErrSessionChannelMismatch` is the internal sentinel for in-memory-path cross-channel validation failures; it maps to the generic `INVALID_SESSION_TOKEN` 401 through the existing middleware fallthrough, so the response is byte-for-byte identical to an invalid-token rejection. Cross-channel `Revoke` returns `ErrSessionNotFound` rather than `ErrSessionChannelMismatch` to avoid disclosing that the session exists on another channel.

Amendment 1 binds this token to a device key, and the scheme becomes `DPoP`.

### 3. Lifecycle: idle TTL + absolute cap + immediate revocation

Defaults: **idle TTL 15m**, **absolute cap 8h** (measured from the original connect — caps even a continuously-active session), **grace window 30s**. An idle gap beyond the TTL lapses the session. Revocation takes effect within **≤ 1 token TTL**. The revoke endpoint accepts **either a valid session token or an admin mTLS cert**, so a client holding an already-expired token can still clean up server-side. The grace window is **time-only** for v1 (the prior token stays valid for 30s after a renewal, tolerating concurrent/racing requests from a stateless CLI); consume-on-first-use-after-renewal is a documented future hardening.

### 4. Credential access behind a pluggable `CredentialUnlocker` seam

Credential access goes through a `CredentialUnlocker` interface (`pkg/credential`). The **default implementation is machine-bound and non-interactive** — it wraps `pkg/secrets/providers/steward`'s user encryptor (`NewUserEncryptor`: user-scope DPAPI on Windows, machine-key AES-256-GCM on Linux/macOS) — so it requires **no passphrase prompt and no TTY**, and automation/remote sessions keep working. The unlock method is selectable **per-connection** (`ConnectionEntry.UnlockMethod`, default `"machine"`), so OS-native / hardware / passphrase unlockers slot in later as additional providers — **additively, and never as a mandatory-interactive requirement**.

### 5. Storage: no cleartext secret ever on disk, via the central `pkg/secrets` system

- **Session token (~32 bytes)** → the **OS-native secret store**, via a new `pkg/secrets/providers/oskeychain` provider: **Windows Credential Manager / macOS Keychain / Linux Secret Service**, with the kernel keyring (`keyctl`) as a headless fallback. The token is **never written to a file**. Because `cfg` is stateless, "the session goes away" is delivered by the controller's idle TTL + `cfg disconnect` (and, on the Linux keyring fallback, by the login session's lifetime) — **not** by a resident agent and not by a terminal binding.
- **Admin credential (multi-KB mTLS bundle)** → a machine-bound **encrypted file** (`os.UserConfigDir()/cfgms/credentials/<name>.enc`, dir 0700 / file 0600) via the existing `pkg/secrets/providers/steward` encryptor. It is **ciphertext, not cleartext**, so the rule holds. A file rather than the secret store because a full bundle exceeds Windows Credential Manager's small per-entry blob limit.
  - **Bound to the user and the machine.** On Windows the file is a **user-scope** DPAPI blob (no `CRYPTPROTECT_LOCAL_MACHINE`), so only the Windows user who stored it can decrypt it — not other accounts or services on the same workstation. Its DPAPI entropy is derived (HKDF-SHA256) from the machine's `MachineGuid` and a random per-store salt kept in the credentials directory, so a blob that travels to another machine (for example in a roaming profile) does not decrypt there as-is. The `MachineGuid` is a machine identity, not a secret, so this is a binding rather than a second key: the user scope of DPAPI is what keeps other accounts out. On Linux/macOS the key is derived from the machine ID and the same per-directory salt, and the 0700 directory / 0600 files in the user's config directory bind it to the user. The steward's own secrets keep the machine-scope encryptor.
  - **Windows DACL.** Mode bits set no ACL on Windows, so the credentials directory gets a **protected DACL** (no inherited ACEs) granting full control only to the current user's SID and SYSTEM, inheritable to the files in it; each `.enc` file and the salt file also carry their own protected DACL with the same two ACEs. It is applied with in-process Win32 security APIs on a handle that does not follow reparse points. An existing directory that is a link, or whose owner is neither the current user nor SYSTEM, is refused and named in the error.
  - **No migration.** A credential written under the earlier machine-scope DPAPI scheme does not decrypt; `cfg` reports it as locked and tells the admin to store it again with `cfg connect` or `cfg credential enroll`. There is no fallback decryption path.
    Note (2026-12-16): the command that stores a credential is `cfg credential enrol`, and the hint `cfg` prints names that command (Issue #7031).
- **Connection metadata** (`connections.json`: name, URL, admin identity, last-used, unlock-method) → non-secret; plaintext is fine.

No bespoke crypto: all secret handling goes through `pkg/secrets`; `pkg/credential` imports no `crypto/*` directly.

### 6. CLI surface

`cfg connect [<name>] [--bundle <path>] [--url <url>]`, `cfg disconnect`, `cfg connections list`, `cfg connections current`. After connect, every `cfg` admin command works with no `--bundle`/`--url` flags in a fresh shell until the session ends. `--bundle` / `--url` remain supported as **one-shot, no-session overrides** (the path for CI/automation without a secret store). `cfg connect` **requires HTTPS** for the controller URL (no `http://` for non-loopback; it does not inherit the legacy `http://localhost:9080` default).

### 7. Relationship to auth-tier policy (#1419)

Session-token principals are **RBAC-equivalent to API-key principals**. This model does **not** hard-depend on the (open) auth-tier epic #1419; when #1419 lands, it gates sensitive operations requiring step-up using the session token as the base credential — additively, with no change to the session-issuance contract defined here.

---

## Alternatives Considered

- **Plaintext `session.json` at mode 0600.** Simplest persistence for a stateless CLI, justified as "short-lived and revocable." **Rejected** — a bearer token is a secret, and a cleartext token file violates the zero-tolerance no-cleartext-on-disk rule (exposed to backups, disk images, snapshots, cloud-sync, permission drift, forensic recovery).
- **Per-terminal agent / daemon holding the token in memory** (ssh-agent style, scoped to the terminal). Gives true ephemerality and nothing on disk. **Rejected** — it turns a standalone stateless utility into a client/daemon pair, which is not what `cfg` is; it is the most novel, least-proven, highest-surface option (cross-platform IPC, parent-death detection) for a marginal gain over the secret store.
- **Passphrase / PBKDF2-derived key (`CFGMS_CREDENTIAL_PASSPHRASE`) as the default unlock.** **Rejected as the default** — an env-var passphrase is exposed via `/proc/<pid>/environ` to same-user processes, and an interactive prompt breaks automation. Retained as a future *selectable* unlock method behind the same seam.
- **Storing the admin credential in the OS secret store too** (one mechanism for both). **Rejected for the credential** — a full mTLS bundle exceeds Windows Credential Manager's per-entry blob limit; the credential stays a machine-bound encrypted file. The tiny token uses the secret store.
- **Consume-on-first-use grace window** (mark the prior token spent on first presentation after renewal). Eliminates grace-window replay but needs extra per-session state. **Deferred** — v1 uses a tightly-bounded (30s) time-only window; upgrade path documented.
- **JWT / self-describing session tokens.** **Rejected for v1** — an opaque token plus a server-side store gives immediate revocation without token-introspection complexity.

---

## Consequences

**Positive**

- The long-lived admin credential is never silently usable: zero standing privilege by construction. The standing artifact is a bounded, revocable session.
- No cleartext secret on disk — the rule holds with no carve-out.
- Reuses the central `pkg/secrets` system and the existing steward encryptor; the OS-native store is a normal new provider, not a bespoke seam.
- The non-interactive machine-bound default keeps automation and remote sessions working; the `CredentialUnlocker` seam allows hardware/keychain/passphrase unlock to be added later without rework.
- `--bundle` / `--url` one-shot overrides preserve the existing scripted/CI path unchanged.

**Negative / costs**

- The `pkg/secrets/providers/oskeychain` provider is **net-new, security-sensitive, and per-platform** (Credential Manager / Keychain / Secret Service / keyring). Each backend is only fully testable on its OS; Windows is the priority backend and is live-validated on the Windows e2e host rather than in a Linux container — it must not merge as never-run code.
- The in-memory controller session store drops all sessions on restart. Resolved by story #2736 (see §2 addendum): `SetDurableSessionStore` wires a SQLite-backed store so sessions survive restarts and validate across nodes.
- The time-only 30s grace window is a bounded replay surface; documented, with consume-on-first-use as the upgrade.
- The machine-bound credential is non-portable between hosts — intended (per-host "remember this controller"), but it means the encrypted credential cannot be copied to another machine; re-import the bundle there.

---

## Amendment 1 (2026-12-04) — Device-bound sessions

A `cfg` session works only on the device where the person or agent signed in. If someone copies the session token to another machine, the controller refuses it. Until this amendment, the §2 token was a bearer value: whoever held it could use it from any machine until it expired. Epic #6648 builds this amendment.

### A1.1 Scope

The binding covers every session the controller issues to `cfg`:

- the `cli`-channel bearer sessions from `cfg connect`, `cfg credential enrol` and `cfg login`;
- the `web`-channel sessions that `cfg --authenticator` opens.

Browser sessions of the web app (ADR-018) do not change. Binding them is a separate, later decision. The admin mTLS bundle, API keys and steward credentials are not sessions; this amendment does not change them.

### A1.2 The device key

- Each session is bound to one key pair that `cfg` makes on the device.
- The key uses the strongest algorithm on the controller's allowlist (A1.5) that the device's key store supports. Today that is ES384 (ECDSA P-384) where the chip supports it, else ES256 (ECDSA P-256). The macOS Secure Enclave supports only P-256; some TPMs also support P-384.
- A key in the chip is always preferred over a stronger key outside it.
- The private key is kept in the platform secure chip (TPM, Secure Enclave, Windows platform key) when there is one, else in the OS keychain beside the session record. It is never written to a file and never leaves the device.
- One stored session has one key. Every `cfg` process of that user on that device signs with it, so a stored session stays shared between processes.
- On a host with no chip and no keychain, nothing is stored. A session that `cfg` opens there is bound to a key held in memory, and the key and the session end with the command.
- There is no unbound session and no unbound fallback on any host.

### A1.3 Binding at issuance

- The request that creates a session carries a proof (A1.4) made with the device key. The controller records the key's SHA-256 JWK thumbprint (RFC 7638) and its algorithm with the session in the session store. A request to create a `cfg` session with no valid proof is refused.
- For `cfg login`, the `cfg` process presents its public key when it lodges the login request. The session that the approver mints is bound to that key, and collect requires a proof made with the same key. The approver's browser never holds the key.
- The thumbprint and the algorithm are set once at issuance and never change for the life of the session.

### A1.4 The proof on each request

The proof follows DPoP (RFC 9449), made with Go's standard crypto:

- Every request with a session carries a `DPoP` header: a JWS with `typ` `dpop+jwt`, the session's `alg` (A1.2), and the public key in the `jwk` header.
- Its claims are `htm` (the HTTP method), `htu` (the request URL without query or fragment), `iat` (the time it was made), `jti` (at least 128 random bits), and `ath` (the base64url SHA-256 of the session token or cookie value sent with the request).
- A bearer session is sent as `Authorization: DPoP <token>`. A bound token sent with the `Bearer` scheme is refused.
- The controller accepts a request only when the proof's signature is valid, its key thumbprint equals the session's, and `htm`, `htu` and `ath` match the request.

### A1.5 Algorithms

- The controller holds an allowlist of accepted algorithms: today ES384 and ES256.
- Removing an algorithm from the allowlist refuses every session bound with it, at once. Those users sign in again and get a key of an allowed algorithm.
- A post-quantum signature (ML-DSA) is added to the allowlist when the secure chips support it. That needs no change to the design.

### A1.6 Freshness and reuse

- A proof is accepted when its `iat` is at most 60 seconds in the past and at most 5 seconds in the future, by the controller's clock.
- `cfg` makes each proof on the controller's time, not its own. Every controller response, a refusal included, carries the controller's time in the HTTP `Date` header. `cfg` keeps the difference between the two clocks beside the session (in memory on a host with no store). When a request is refused and the clocks differ by more than the window allows, `cfg` corrects the time and retries the request once. So any clock skew between the `cfg` host and the controller works, and the window does not grow.
- The controller remembers each `jti` for that window and refuses a second use. All controller nodes share this memory, so a proof used on one node is refused on every other node.
- The controller sends no nonce. Each `cfg` command costs no extra round trip.

### A1.7 Renewal, rotation and revocation

- A renewed token (`X-Session-Token`, §2) or a rotated cookie (ADR-018) is bound to the same key. No path renews or rotates a session to a different key.
- During the §3 grace window, the prior token is accepted only with a valid proof from the same key.
- Revoking with a session token requires a valid proof. Revoking with an admin mTLS certificate is unchanged.

### A1.8 Refusals

- A missing, invalid, stale or reused proof, or a proof made with another key, gets the same generic 401 (`INVALID_SESSION_TOKEN`) as an invalid token. The response does not say which check failed.
- When the stored session's key is missing or unusable (chip reset, keychain wiped, new machine), `cfg` does not use that session and tells the operator to sign in again. There is no command or endpoint that moves a session to a new key. The old session ends at its normal expiry or when it is revoked.

### A1.9 Going live

On the release that turns binding on, every `cfg` session with no bound key is refused, as the channel change (#3310) was done. Each user signs in once more. There is no transition window and no migration.

### A1.10 Not changed

- The session token stays opaque and is not a JWT (§2). The DPoP proof is a separate, per-request value.
- Session lifetimes, idle timeouts, assurance levels and the channels of the #3310 addendum.
- The rule that a session is never written to a file (§5).

### A1.11 Alternatives considered

- **An unbound fallback on hosts with no chip or keychain.** Rejected: a copied token would work again on those hosts, and every host has a bound option (a key in memory for one command).
- **A proof format of our own** (a signature over the method, the path, the time and a body hash). Rejected: a reviewed public standard is safer and easier to audit; HTTPS already protects the body in transit.
- **A hybrid proof** (a chip key signature plus an ML-DSA signature by a key in the keychain). Rejected for now: no standard defines it for DPoP, it adds about 4 KB to each request, and the risk it covers is not urgent for a signature. A signature cannot be recorded now and broken later, and if an algorithm falls, the allowlist (A1.5) retires it in one step.
- **A longer window to tolerate clock skew.** Rejected: a stolen proof would live longer. `cfg` uses the controller's time instead (A1.6).
- **A controller nonce in every proof.** Rejected: `cfg` keeps no state between commands, so each command would cost an extra round trip, for a small gain over a 60-second window with one-time IDs.
- **Recovery that re-binds a session to a new key.** Rejected: any such path also lets a copied token be bound to an attacker's key.
- **Keeping unbound sessions valid until they expire.** Rejected: before production, one extra sign-in costs almost nothing.

### A1.12 Consequences

- A leaked session token (from a log, a crash report, a backup or a copied home folder) gives nothing on another machine.
- On a host where the key sits in the OS keychain, other code running as the same user can still read both the key and the token. Binding stops copies to another machine; it does not stop malware already running as that user on the same device. The secure chip, when present, closes that gap for the key.
- Each request costs one signature. A signature by a TPM is slower than one by a key in memory.
- The session store records the key thumbprint and algorithm, and the controller keeps a shared, short-lived `jti` memory.
- If an allowed algorithm is ever broken, the binding of sessions that use it falls back to today's bearer risk until the algorithm is removed from the allowlist. It never becomes weaker than a bearer token.
- A `cfg` host whose clock is far off pays one extra request for the first command of a session.
