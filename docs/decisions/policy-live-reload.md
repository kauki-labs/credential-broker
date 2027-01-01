---
title: Config reloads live, rollouts do not drop requests
status: accepted
project: credential-broker
updated: 2027-01-01
---
# Config reloads live, rollouts do not drop requests
**Context.** The broker read its policy, TLS cert, key and client CA once at startup. A changed
ConfigMap or Secret reached the pod but not the process, the Deployment used `Recreate`, and
the pod had no SIGTERM handler, so every config change or upgrade meant an outage (seen while
changing the broker policy in kauki-labs/infra#438; restart note in infra#439). The requirement is no downtime.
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
   endpoint leaves load balancers. Then it closes the listener (new clients are refused, not
   queued), asks open connections to finish their request and close, and waits up to
   `--drain-secs` (15). A lease request runs detached from its connection, so the drain
   deadline cannot cut it between the upstream mint and the lease write; the server then
   waits up to `--critical-wait-secs` (5) for those. The three waits sum to 25 s, inside the
   chart's `terminationGracePeriodSeconds: 30`.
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
  Kubernetes: the image has no shell, so only an ephemeral debug container can send it.
- A connection authenticated under the old client CA keeps working until it closes. The server
  closes a connection idle for `--idle-timeout-secs` (60) and any connection older than
  `--max-conn-age-secs` (600) after its current request, and drops a handshake after 10 s. So
  a rotated-out CA stops working for an open connection within about 10 minutes, on top of
  the kubelet sync and poll.
- The chart no longer restarts on cert change, so it needs an image that reloads TLS. Deploy
  the image first, then the chart.
- Each pod keeps its own audit file in an `emptyDir`; a rolled pod's file is lost with it.
  That was already true for `Recreate`.
- A mint that outlasts drain plus critical wait (each upstream call can take 10 s, with
  retries) can still be cut. A cut supersede leaves `superseding` set on the old lease with no
  expiry. Tracked as a follow-up.
- A connection whose handshake completes just after shutdown starts can be closed before it
  sends its first request; the client sees a reset and retries.
