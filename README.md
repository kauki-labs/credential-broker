# credential-broker

[![PR](https://github.com/kauki-labs/credential-broker/actions/workflows/pr.yaml/badge.svg)](https://github.com/kauki-labs/credential-broker/actions/workflows/pr.yaml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)

`credential-broker` issues short-lived, action-scoped credentials (GitHub App installation tokens, scoped OpenRouter keys and short-lived Kaneo API keys) to external sandbox runners over mutual TLS. Long-lived signing keys stay inside OpenBao Transit (`exportable=false`); neither the broker nor any runner ever holds raw GitHub App private key material.

## Architecture

Runners authenticate with a short-lived X.509 client certificate carrying a `URI:spiffe://...` SAN. The broker checks the requested target, repository list, and permission set against its static JSON policy, signs a GitHub App JWT through OpenBao Transit, mints a narrowed installation token, logs the lease (never the token bytes), and revokes the token on teardown or expiry.

```mermaid
flowchart LR
  runner["External Runner / microVM Host<br/>(SPIFFE client cert mTLS)"]
  broker["credential-broker<br/>(policy + lease manager)"]
  bao[("OpenBao / Vault<br/>Transit RS256 + KV v2")]
  gh["GitHub API<br/>(narrowed installation token)"]
  or["OpenRouter API<br/>(budget-capped key)"]

  runner -->|POST /v1/leases (mTLS)| broker
  broker -->|transit/sign (exportable=false)| bao
  broker -->|POST /app/installations/.../access_tokens| gh
  broker -.->|KV management key| bao
  broker -.->|budget-capped key| or
  runner -->|DELETE /v1/leases/:id| broker
  broker -->|DELETE /installation/token| gh
```

## Credential sources

| Source | Mints | Config |
|--------|-------|--------|
| `github` | narrowed GitHub App installation token | `--github-app-id`, `--github-installation-id`, Transit key |
| `openrouter` | spend-capped OpenRouter key | `--openrouter-api-base`, `--openrouter-kv-path`, `--openrouter-kv-field` |
| `kaneo` | Kaneo API key for a service user | `--kaneo-api-base` / `KANEO_API_BASE`, `--kaneo-kv-path` / `KANEO_KV_PATH` (KV fields `email`, `password`) |

The `kaneo` scope takes `project`, `issue` and `name`. The source checks the pin only against the
policy rule: a request can never change or drop a pinned `project` or `issue`. It does not send the
pin to Kaneo and the broker does not return it. One project, one issue and the no-Done rule are
enforced by the sandy proxy route allow-list, which takes the pin from sandy's own run
configuration. Without that rule the minted key carries the service user's full role. Kaneo floors
key expiry at one day, so revoke is the real bound. The source is behind the default-on `kaneo` Cargo feature; build without it using `--no-default-features`, and a policy rule naming `kaneo` then fails at startup as an unknown source. See [the decision](docs/decisions/kaneo-source-service-user.md).

## Security Properties

- **Non-exportable signing keys:** GitHub App RSA private keys are imported into OpenBao Transit with `exportable=false`. The broker authenticates to OpenBao via Kubernetes projected ServiceAccount JWT and holds only `update` on the transit signing path.
- **SPIFFE mTLS authentication:** Every lease request requires a valid client certificate signed by the configured client CA with a URI SAN matching `--spiffe-prefix`. Requests without a valid client cert fail during the TLS handshake.
- **Strict scope narrowing:** Empty repository lists, disallowed repositories, or permission widening (for example `administration: write`) are refused with HTTP `403`.
- **Clean audit trail:** `audit.jsonl` records mint and revoke events with lease IDs, SPIFFE IDs, targets, and scopes, with zero secret token bytes logged.

## Deploying on Kubernetes (Helm)

A first-party Helm chart (`PodSecurityAdmission: restricted`) is published dynamically via GitHub Pages at [`https://kauki-labs.github.io/credential-broker/charts/`](https://kauki-labs.github.io/credential-broker/charts/).

```sh
helm repo add credential-broker https://kauki-labs.github.io/credential-broker/charts
helm repo update
helm install credential-broker credential-broker/credential-broker \
  --namespace credential-broker \
  --create-namespace \
  -f values.yaml
```

Full values reference, Argo CD example, and security invariants: [`charts/credential-broker/README.md`](charts/credential-broker/README.md).

## Standalone CLI Invocation

```sh
credential-broker \
  --listen 0.0.0.0:8443 \
  --policy /etc/credential-broker/policy.json \
  --tls-cert /etc/credential-broker/tls.crt \
  --tls-key /etc/credential-broker/tls.key \
  --client-ca /etc/credential-broker/client-ca.crt \
  --audit-log /var/log/credential-broker/audit.jsonl \
  --openbao-addr https://openbao.example.internal:8200 \
  --openbao-k8s-jwt-file /var/run/secrets/openbao/token \
  --openbao-k8s-role credential-broker \
  --openbao-transit-mount transit \
  --openbao-kv-mount broker \
  --github-transit-key github-app \
  --spiffe-prefix "spiffe://example.org/runner/"
```

## Documentation and Tools

- Design package, decisions, and architecture: [`docs/overview.md`](docs/overview.md)
- Interim operator-side GitHub App token minter: [`docs/runbooks/external-app.md`](docs/runbooks/external-app.md)
- Nix container image and chart packaging: `nix build .#packages.x86_64-linux.container-image`

## License

Licensed under [AGPL-3.0-only](LICENSE), with a commercial license available ([COMMERCIAL.md](COMMERCIAL.md)). Report vulnerabilities per [SECURITY.md](SECURITY.md). Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md).
