---
title: Policy reloads live and fails safe
status: accepted
project: credential-broker
updated: 2027-01-01
---
# Policy reloads live and fails safe
**Context.** The broker read `--policy` once at startup. A changed ConfigMap reached the pod but
not the process, and the Deployment uses `Recreate`, so each restart was a short outage
(kauki-labs/infra#438).
**Decision.** `reload::spawn_reloader` swaps the policy on SIGHUP and, every
`--policy-poll-secs` (default 5, 0 disables), when the SHA-256 of the file content differs from
the last content it judged. Content, not mtime or inotify: a ConfigMap update swaps a
directory symlink, and hashing follows it with no new dependency. New content goes through
`Policy::parse` and `validate_policy`; on any failure the active policy stays and the failure is
logged and counted (`credbroker_policy_reloads_total{result}`). Unchanged bad content is judged
once. Each request takes one `Arc<Policy>` snapshot, so a swap never changes a request midway.
**Consequences.**
- Logs carry the rule count and a reason, never rule contents; JSON errors are reduced to a
  line and column because serde messages can quote values.
- A revoked rule stops authorising new mints and revalidations after the next poll, not
  instantly; call SIGHUP for an immediate swap.
- TLS cert, key and client CA still need a restart. Out of scope here.
