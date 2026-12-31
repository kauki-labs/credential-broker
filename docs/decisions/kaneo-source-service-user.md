---
title: Kaneo source mints keys as a service user
status: accepted
project: credential-broker
updated: 2026-12-31
---

# Kaneo source mints keys as a service user

**Context.** Agent runs need to read and comment on one Kaneo issue without holding a credential
the broker did not issue. Kaneo (v2.53.0, better-auth `apiKey` plugin) cannot create a
permission-scoped key over HTTP: `POST /api/auth/api-key/create` rejects `permissions` from HTTP
callers (`SERVER_ONLY_PROPERTY`), and an API key cannot create keys, only a session can.

**Decision.** The `kaneo` source signs in as a dedicated service user, creates a key with that
session, and signs out. Credentials (`email`, `password`) sit in OpenBao KV at
`kaneo/service-user` (`--kaneo-kv-path`) and are read on demand. The narrowing is the Kaneo role of
that user, not the key. Revoke signs in again, deletes the key by id, then lists the user's keys and
fails with `revoke probe failed: key still present` if the id remains (the key string is no longer
known, so the probe cannot call Kaneo with it).

**Consequences.**
- Kaneo's minimum key expiry is one day, so `expiresIn` is `max(ttl, 86400)` and only a backstop.
  The lease `expires_at` stays now+ttl; the broker's revoke is the real bound, and a failed revoke
  locks the runner out.
- A key carries the full role of the service user. Give that user the least role that lets agents
  read and comment.
- A Kaneo key cannot name a project or issue, and `task: update` includes the status change. The
  source validates `project` and `issue` only against the policy rule (a request can never change
  or drop a pin). It does not send the pin to Kaneo and the broker keeps no scope on the lease and
  returns none in the mint reply. Enforcing one project, one issue and the no-Done rule is the sandy
  proxy route allow-list, which gets the pin from sandy's own run configuration. Without that rule
  the minted key carries the service user's full role.
- Narrowing only keeps or tightens: a pinned `project` or `issue` cannot change, an unpinned one
  may be set by the request, unknown keys are refused.

The source sits behind the default-on `kaneo` Cargo feature of the broker crate; build with
`--no-default-features` to leave it out, and a rule naming `kaneo` then fails at startup as an unknown
source.

**Set aside.** A Kaneo gateway holding one key and filtering calls: a new component and a second
audit point, when the broker already leases, revokes and locks out. One long-lived key per lead: no
expiry and no revoke on release.
