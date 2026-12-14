{
  description = "credential-broker";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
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
            };
          };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            clippy
            openbao
            rustc
            rustfmt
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
      });
    };
}
