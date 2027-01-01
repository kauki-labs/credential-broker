---
title: Config reloads live, rollouts do not drop requests
status: accepted
project: credential-broker
updated: 2027-01-01
---
# Config reloads live, rollouts do not drop requests
**Context.** The broker read its policy, TLS cert, key and client CA once at startup. A changed
ConfigMap or Secret reached the pod but not the process, the Deployment used `Recreate`, and
the pod had no SIGTERM handler, so every config change or upgrade meant an outage
(kauki-labs/infra#438). The requirement is no downtime.
**Decision.**
1. `reload::spawn_reloader` (policy) and `spawn_tls_reloader` (cert, key, client CA) reload on
   SIGHUP and, every `--policy-poll-secs` / `--tls-poll-secs` (default 5, 0 disables), when the
   SHA-256 of the file content differs from the last content judged. Content, not mtime or
   inotify: a ConfigMap or Secret update swaps a directory symlink, and hashing follows it with
   no new dependency.
2. New content is parsed and validated (policy: `Policy::parse` and `validate_policy`; TLS:
   the rustls config is built, which rejects an empty client CA and a key that does not match
   its cert). On any failure the active value stays and the failure is logged and counted
   (`credbroker_policy_reloads_total`, `credbroker_tls_reloads_total`, label `result`). There
   is no fallback to a weaker TLS config. Unchanged bad content is judged once.
3. Each request takes one `Arc<Policy>` snapshot, each connection one TLS acceptor snapshot.
   A swap never changes work already started.
4. On SIGTERM the server keeps accepting for `--shutdown-delay-secs` (default 5) so the
   endpoint leaves load balancers, then stops accepting, asks open connections to finish their
   request and close, and waits up to `--drain-secs` (default 20). The chart sets
   `terminationGracePeriodSeconds: 30`.
5. The chart uses `RollingUpdate` with `maxSurge: 1`, `maxUnavailable: 0`, and a
   PodDisruptionBudget when `replicas > 1`. Two pods can overlap because lease writes that can
   race (mark revoked, claim and abort supersede) are compare-and-set in OpenBao KV, and the
   other writes are unique keys or an idempotent lockout flag. The Stakater Reloader
   annotation is removed: it would restart the pod on every cert rotation.
**Consequences.**
- Logs carry the rule count and a fixed reason, never values from the file. JSON errors are
  reduced to a line and column because serde messages can quote values.
- Propagation is the kubelet's ConfigMap and Secret sync (often tens of seconds to about a
  minute) plus the poll. A revoked rule or a rotated CA is not instant. SIGHUP adds nothing in
  Kubernetes: the image has no shell, so nothing can send it.
- A connection authenticated under the old client CA keeps working until it closes. Rotating
  a CA to revoke a runner needs the old runner connections closed too (restart, or wait for
  idle timeouts).
- The chart no longer restarts on cert change, so it needs an image that reloads TLS. Deploy
  the image first, then the chart.
- Each pod keeps its own audit file in an `emptyDir`; a rolled pod's file is lost with it.
  That was already true for `Recreate`.
