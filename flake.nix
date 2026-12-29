{
  description = "credential-broker";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs, ... }:
    let
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
        ] (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: {
        credential-broker = pkgs.rustPlatform.buildRustPackage {
          pname = "credential-broker";
          version = "0.0.0";
          src = ./.;
          cargoLock = {
            lockFile = ./Cargo.lock;
          };
          nativeBuildInputs = with pkgs; [
            pkg-config
          ];
          nativeCheckInputs = with pkgs; [
            openbao
          ];
          # The sandbox has no CA store; rustls-platform-verifier fails the client build without one.
          preCheck = ''
            export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt
          '';
        };
      } // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        container-image =
          let
            broker = pkgs.rustPlatform.buildRustPackage {
              pname = "credential-broker";
              version = "0.0.0";
              src = ./.;
              cargoLock = {
                lockFile = ./Cargo.lock;
              };
              nativeBuildInputs = with pkgs; [
                pkg-config
              ];
              doCheck = false;
            };
          in
          pkgs.dockerTools.buildLayeredImage {
            name = "credential-broker";
            tag = "latest";
            contents = [
              pkgs.cacert
            ];
            config = {
              User = "65532:65532";
              Entrypoint = [ "${broker}/bin/credential-broker" ];
              Env = [
                "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
              ];
              Labels = {
                "org.opencontainers.image.source" = "https://github.com/kauki-labs/credential-broker";
                "org.opencontainers.image.description" = "Short-lived credential broker for sandboxed runners";
              };
            };
          };
      });

      # `nix flake check` builds the broker with its checkPhase (cargo test, openbao on PATH).
      checks = forAllSystems (pkgs: {
        broker-tests = self.packages.${pkgs.stdenv.hostPlatform.system}.credential-broker;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            clippy
            kubernetes-helm
            openbao
            rustc
            rustfmt
            skopeo
          ];
        };
      });

      # `nix run .#tests` from the repo root: lint the shell scripts, then run every offline suite
      # with pytest-xdist (extra arguments go to pytest).
      # The live suite (tests/acceptance_live.py) is not here: it needs the real key.
      apps = forAllSystems (pkgs: {
        tests = {
          type = "app";
          program = pkgs.lib.getExe (
            pkgs.writeShellApplication {
              name = "tests";
              runtimeInputs = with pkgs; [
                bash
                coreutils
                curl
                jq
                openssl
                (python3.withPackages (ps: [
                  ps.pytest
                  ps.pytest-xdist
                ]))
                shellcheck
              ];
              text = ''
                [ -f scripts/github-app-token ] || { echo "run from the credential-broker repo root" >&2; exit 2; }
                shellcheck --severity=warning -x scripts/github-app-token scripts/github-app-webhook scripts/lib-app-jwt.sh
                PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -W error -p no:cacheprovider -n auto --dist loadscope tests "$@"
              '';
            }
          );
        };

        push-image = {
          type = "app";
          program = pkgs.lib.getExe (
            pkgs.writeShellApplication {
              name = "push-image";
              runtimeInputs = with pkgs; [
                bash
                coreutils
                nix
                skopeo
              ];
              text = ''
                REGISTRY="''${REGISTRY:-registry.apps.int.kauki.xyz}"
                IMAGE_TAG="''${IMAGE_TAG:-latest}"
                ALLOW_INSECURE_LOCAL_TEST="''${ALLOW_INSECURE_LOCAL_TEST:-0}"

                TLS_VERIFY_ARGS=()
                if [[ "$REGISTRY" =~ ^http:// ]]; then
                  if [[ "$ALLOW_INSECURE_LOCAL_TEST" == "1" && ("$REGISTRY" =~ ^http://127\.0\.0\.1(:[0-9]+)?(/.*)?$ || "$REGISTRY" =~ ^http://localhost(:[0-9]+)?(/.*)?$) ]]; then
                    REGISTRY="''${REGISTRY#http://}"
                    TLS_VERIFY_ARGS=("--dest-tls-verify=false")
                  else
                    echo "ERROR: Refusing insecure HTTP registry URL '$REGISTRY' (INV-7). Verified TLS is required." >&2
                    exit 1
                  fi
                elif [[ "$REGISTRY" =~ ^https:// ]]; then
                  REGISTRY="''${REGISTRY#https://}"
                elif [[ "$ALLOW_INSECURE_LOCAL_TEST" == "1" && ("$REGISTRY" =~ ^127\.0\.0\.1(:[0-9]+)?(/.*)?$ || "$REGISTRY" =~ ^localhost(:[0-9]+)?(/.*)?$) ]]; then
                  TLS_VERIFY_ARGS=("--dest-tls-verify=false")
                fi

                IMAGE_ARCHIVE="''${CONTAINER_IMAGE_ARCHIVE:-}"
                if [ -z "$IMAGE_ARCHIVE" ]; then
                  echo "Resolving .#packages.x86_64-linux.container-image..." >&2
                  IMAGE_ARCHIVE="$(nix build --no-link --print-out-paths .#packages.x86_64-linux.container-image)"
                fi

                if [ ! -f "$IMAGE_ARCHIVE" ]; then
                  echo "ERROR: Image archive file not found: $IMAGE_ARCHIVE" >&2
                  exit 1
                fi

                DIGEST_FILE="$(mktemp)"
                trap 'rm -f "$DIGEST_FILE"' EXIT

                SKOPEO_EXTRA_ARGS=()
                if [ -n "''${REGISTRY_AUTH_FILE:-}" ]; then
                  SKOPEO_EXTRA_ARGS+=("--authfile" "$REGISTRY_AUTH_FILE")
                fi

                skopeo copy \
                  ''${TLS_VERIFY_ARGS[@]+"''${TLS_VERIFY_ARGS[@]}"} \
                  ''${SKOPEO_EXTRA_ARGS[@]+"''${SKOPEO_EXTRA_ARGS[@]}"} \
                  "docker-archive:$IMAGE_ARCHIVE" \
                  "docker://$REGISTRY/credential-broker:$IMAGE_TAG" \
                  --digestfile "$DIGEST_FILE"

                DIGEST="$(cat "$DIGEST_FILE")"
                echo "$REGISTRY/credential-broker@$DIGEST"
              '';
            }
          );
        };

        push-chart = {
          type = "app";
          program = pkgs.lib.getExe (
            pkgs.writeShellApplication {
              name = "push-chart";
              runtimeInputs = with pkgs; [
                bash
                coreutils
                findutils
                kubernetes-helm
              ];
              text = ''
                REGISTRY="''${REGISTRY:-registry.apps.int.kauki.xyz}"
                ALLOW_INSECURE_LOCAL_TEST="''${ALLOW_INSECURE_LOCAL_TEST:-0}"

                HELM_PUSH_ARGS=()
                if [[ "$REGISTRY" =~ ^http:// ]]; then
                  if [[ "$ALLOW_INSECURE_LOCAL_TEST" == "1" && ("$REGISTRY" =~ ^http://127\.0\.0\.1(:[0-9]+)?(/.*)?$ || "$REGISTRY" =~ ^http://localhost(:[0-9]+)?(/.*)?$) ]]; then
                    REGISTRY="''${REGISTRY#http://}"
                    HELM_PUSH_ARGS+=("--insecure-skip-tls-verify")
                  else
                    echo "ERROR: Refusing insecure HTTP registry URL '$REGISTRY' (INV-7). Verified TLS is required." >&2
                    exit 1
                  fi
                elif [[ "$REGISTRY" =~ ^https:// ]]; then
                  REGISTRY="''${REGISTRY#https://}"
                elif [[ "$ALLOW_INSECURE_LOCAL_TEST" == "1" && ("$REGISTRY" =~ ^127\.0\.0\.1(:[0-9]+)?(/.*)?$ || "$REGISTRY" =~ ^localhost(:[0-9]+)?(/.*)?$) ]]; then
                  HELM_PUSH_ARGS+=("--insecure-skip-tls-verify")
                fi

                if [ ! -d "charts/credential-broker" ]; then
                  echo "ERROR: charts/credential-broker not found. Run from repository root." >&2
                  exit 1
                fi

                echo "Linting charts/credential-broker..." >&2
                helm lint "charts/credential-broker"

                PKG_DIR="$(mktemp -d)"
                trap 'rm -rf "$PKG_DIR"' EXIT

                echo "Packaging charts/credential-broker..." >&2
                helm package "charts/credential-broker" -d "$PKG_DIR"

                PKG_FILE="$(find "$PKG_DIR" -name "*.tgz" -print -quit)"
                if [ -z "$PKG_FILE" ] || [ ! -f "$PKG_FILE" ]; then
                  echo "ERROR: helm package produced no .tgz package" >&2
                  exit 1
                fi

                echo "Pushing $PKG_FILE to oci://$REGISTRY/charts..." >&2
                helm push ''${HELM_PUSH_ARGS[@]+"''${HELM_PUSH_ARGS[@]}"} "$PKG_FILE" "oci://$REGISTRY/charts"
              '';
            }
          );
        };
      });
    };
}
