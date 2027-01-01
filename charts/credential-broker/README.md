# `credential-broker` Helm Chart

Helm chart for deploying `credential-broker` on Kubernetes (`PodSecurityAdmission: restricted`) with SPIFFE mTLS client verification, Kubernetes projected ServiceAccount authentication to OpenBao/Vault, and optional `cert-manager` server TLS management.

- **Chart repository:** `https://kauki-labs.github.io/credential-broker/charts`
- **Repository index:** [`index.yaml`](index.yaml)
- **Project overview:** [`credential-broker` README](../../README.md)

## Architecture

```mermaid
flowchart LR
  runner["Sandbox Runner<br/>(SPIFFE client cert)"]
  svc["Service :8443<br/>(LoadBalancer or ClusterIP)"]
  pod["Pod: credential-broker<br/>(UID 65532, PSA restricted)"]
  cm["ConfigMap<br/>policy.json + client-ca.crt"]
  tls["Secret: broker-tls<br/>(cert-manager or external)"]
  bao["OpenBao / Vault<br/>(K8s JWT auth + Transit + KV)"]

  runner -->|HTTPS mTLS :8443| svc
  svc --> pod
  cm -.-> pod
  tls -.-> pod
  pod -->|projected SA JWT + HTTPS| bao
```

## Prerequisites

- Kubernetes 1.28+.
- An OCI image of `credential-broker` pinned by immutable `sha256:...` digest (mutable tags are refused).
- An OpenBao or Vault instance with Kubernetes auth enabled (`openbao.k8sRole`), a non-exportable Transit RSA signing key (`openbao.transitMount` / `github.transitKey`), and optional KV v2 mount (`openbao.kvMount`).
- A server TLS Secret (`tls.secretName`) provided either externally or by `cert-manager` (`tls.certManager.enabled: true`).
- A public client CA PEM (`clientCaPem`) that signs runner SPIFFE mTLS client certificates.

## Quick Start

Add the Helm repository and install the chart:

```sh
helm repo add credential-broker https://kauki-labs.github.io/credential-broker/charts
helm repo update

helm install credential-broker credential-broker/credential-broker \
  --namespace credential-broker \
  --create-namespace \
  -f values.yaml
```

Minimal `values.yaml`:

```yaml
image:
  repository: registry.example.com/credential-broker
  digest: "sha256:<64-hex-digest>"

replicas: 1

service:
  type: LoadBalancer
  port: 8443
  loadBalancerIP: ""

tls:
  secretName: "broker-tls"
  certManager:
    enabled: true
    issuerRef:
      name: "my-cluster-issuer"
      kind: "ClusterIssuer"
    dnsNames:
      - "broker.example.internal"

openbao:
  addr: "https://openbao.example.internal:8200"
  resolveHost: "openbao.openbao.svc"

github:
  appId: "123456"
  installationId: "78901234"
  transitKey: "github-app"

spiffePrefix: "spiffe://example.org/runner/"

policyJson: |
  {
    "rules": [
      {
        "spiffe_id": "spiffe://example.org/runner/ci-01",
        "target": "api.github.com",
        "source": "github",
        "scope": {
          "repos": ["my-repo"],
          "write": false
        },
        "max_ttl_secs": 3600
      }
    ]
  }

clientCaPem: |
  -----BEGIN CERTIFICATE-----
  ...
  -----END CERTIFICATE-----
```

## Argo CD Multi-Source Example

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: apps-credential-broker
  namespace: argocd
spec:
  project: apps
  sources:
    - repoURL: https://kauki-labs.github.io/credential-broker/charts
      chart: credential-broker
      targetRevision: 0.1.2
      helm:
        valueFiles:
          - $values/k8s/apps/credential-broker/values.yaml
    - repoURL: git@github.com:example/infra.git
      targetRevision: main
      ref: values
  destination:
    name: apps
    namespace: credential-broker
  syncPolicy:
    managedNamespaceMetadata:
      labels:
        pod-security.kubernetes.io/enforce: restricted
        pod-security.kubernetes.io/enforce-version: latest
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      - CreateNamespace=true
      - ServerSideApply=true
```

## Values Reference

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `image.repository` | string | `""` (**required**) | Container image repository for `credential-broker`. |
| `image.digest` | string | `""` (**required**) | Immutable image digest (`^sha256:[0-9a-f]{64}$`). Mutable tags are refused. |
| `replicas` | int | `0` | Replica count (defaults to `0` so new installs stay dormant until policy, CA, and GitHub App IDs are configured). |
| `service.type` | string | `"LoadBalancer"` | Kubernetes Service type (`LoadBalancer`, `ClusterIP`, or `NodePort`). |
| `service.port` | int | `8443` | Service and container mTLS listen port. |
| `service.loadBalancerIP` | string | `""` | Optional static `LoadBalancer` IP (`kube-vip.io/loadbalancerIPs` annotation when non-empty). |
| `tls.secretName` | string | `"broker-tls"` | TLS Secret mounted at `/tls`. The broker reloads cert, key and client CA in place; no restart or Reloader annotation is needed (requires an image with TLS reload). |
| `tls.certManager.enabled` | bool | `false` | Render a `cert-manager.io/v1` `Certificate` resource. |
| `tls.certManager.issuerRef.name` | string | `""` | `cert-manager` issuer name (required when `tls.certManager.enabled=true`). |
| `tls.certManager.issuerRef.kind` | string | `"ClusterIssuer"` | `cert-manager` issuer kind (`ClusterIssuer` or `Issuer`). |
| `tls.certManager.dnsNames` | list | `[]` | DNS SANs for the `Certificate` (non-empty required when `tls.certManager.enabled=true`). |
| `hostAliases` | list | `[]` | Optional pod hostAliases for custom `/etc/hosts` entries. |
| `openbao.addr` | string | `""` (**required**) | OpenBao / Vault HTTPS base URL. |
| `openbao.resolveHost` | string | `""` | Optional in-cluster service DNS override for TLS SNI / DNS resolution. |
| `openbao.k8sRole` | string | `"credential-broker"` | OpenBao Kubernetes auth role bound to the broker ServiceAccount. |
| `openbao.k8sMount` | string | `"kubernetes"` | OpenBao Kubernetes auth mount path. |
| `openbao.k8sJwtPath` | string | `"/var/run/secrets/openbao/token"` | Mount path for the projected ServiceAccount JWT. |
| `openbao.k8sAudience` | string | `"openbao"` | Audience claim for the projected ServiceAccount JWT. |
| `openbao.transitMount` | string | `"transit"` | OpenBao Transit mount path for RS256 GitHub App JWT signing. |
| `openbao.kvMount` | string | `"broker"` | OpenBao KV v2 mount path for optional upstream management keys. |
| `github.appId` | string | `""` | GitHub App ID (`GH_APP_ID` env var when non-empty). |
| `github.installationId` | string | `""` | GitHub App Installation ID (`GH_APP_INSTALLATION_ID` env var when non-empty). |
| `github.transitKey` | string | `"github-app"` | Transit key name used to sign GitHub App JWTs. |
| `kaneo.apiBase` | string | `""` | Optional Kaneo API base URL (`--kaneo-api-base` flag when non-empty). |
| `kaneo.kvPath` | string | `""` | Optional OpenBao KV path for Kaneo service user (`--kaneo-kv-path` flag when non-empty). |
| `spiffePrefix` | string | `""` (**required**) | Allowed SPIFFE URI prefix for mTLS client certificates (e.g. `spiffe://example.org/runner/`). |
| `policyJson` | string | example read-only rule | JSON policy mounted at `/etc/credential-broker/policy.json`. The broker reloads it on change (poll, default 5 s) and on SIGHUP; a bad file keeps the old policy. |
| `clientCaPem` | string | placeholder comment | Public CA PEM mounted at `/etc/credential-broker/client-ca.crt` to verify runner client certs. |
| `resources` | object | `cpu: 25m`, `mem: 32Mi/128Mi` | Container resource requests and limits. |
| `limitRange.enabled` | bool | `true` | Render a namespace `LimitRange`. |
| `limitRange.name` | string | `"default-limits"` | `LimitRange` object name. |
| `limitRange.limits` | list | `25m/32Mi` req, `128Mi` def, `512Mi` max | Container default requests, limits, and max memory. |
| `resourceQuota.enabled` | bool | `true` | Render a namespace `ResourceQuota`. |
| `resourceQuota.name` | string | `"namespace-quota"` | `ResourceQuota` object name. |
| `resourceQuota.hard` | object | `512Mi` req, `1Gi` lim, `6` pods | Hard namespace quota caps. |
| `serviceAccount.create` | bool | `true` | Create a dedicated `ServiceAccount` (`automountServiceAccountToken: false`). |
| `serviceAccount.name` | string | `"credential-broker"` | `ServiceAccount` name. |
| `nameOverride` | string | `""` | Override chart name. |
| `fullnameOverride` | string | `"credential-broker"` | Override full resource name prefix. |

## Security Model and Invariants

- **Pod Security Admission (`restricted`):** Runs as non-root UID/GID `65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, `enableServiceLinks: false`.
- **Immutable image digests:** Helm template rendering refuses missing `image.repository` or any `image.digest` that does not match `^sha256:[0-9a-f]{64}$`.
- **Short-lived OpenBao auth:** Uses a projected ServiceAccount token (`expirationSeconds: 3600`, scoped `audience`) instead of static Vault tokens.
- **Zero-secret chart defaults:** No cluster-specific hostnames, IPs, SPIFFE trust domains, or secrets are embedded in chart defaults.
