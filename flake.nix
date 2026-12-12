{
  description = "Bunker: a self-hosted Nix binary cache with hybrid post-quantum signing";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    nixpkgs-stable.url = "github:NixOS/nixpkgs/nixos-25.11";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
    crane = {
      url = "github:ipetkov/crane";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nix-github-actions = {
      url = "github:nix-community/nix-github-actions";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-compat = {
      url = "github:edolstra/flake-compat";
      flake = false;
    };
  };

  outputs = inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "riscv64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];

      perSystem = { pkgs, lib, system, ... }:
        let
          src = ./.;
          cargoLock = { lockFile = ./Cargo.lock; };
          mkBunker = args: pkgs.rustPlatform.buildRustPackage ({
            pname = "bunker";
            version = "0.1.0";
            inherit src cargoLock;
            cargoBuildFlags = args;
            env.BUNKER_DISTRIBUTOR = "bunker";
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = lib.optionals pkgs.stdenv.isLinux [ pkgs.xz ];
          });
          bunker = mkBunker [ "-p" "bunker-client" "-p" "bunker-server" "-p" "bunker-proxy" ] // {
            postInstall = ''
              for shell in bash zsh fish; do
                installShellCompletion --cmd bunker \
                  --$shell <($out/bin/bunker gen-completions $shell)
              done
            '';
            nativeBuildInputs = [ pkgs.pkg-config pkgs.installShellFiles ];
          };
          bunker-server = mkBunker [ "-p" "bunker-server" ];
          bunker-client = mkBunker [ "-p" "bunker-client" ] // {
            postInstall = ''
              for shell in bash zsh fish; do
                installShellCompletion --cmd bunker \
                  --$shell <($out/bin/bunker gen-completions $shell)
              done
            '';
            nativeBuildInputs = [ pkgs.pkg-config pkgs.installShellFiles ];
          };
          bunker-proxy = mkBunker [ "-p" "bunker-proxy" ];
        in
        {
          packages = {
            inherit bunker bunker-server bunker-client bunker-proxy;
            default = bunker;
          } // lib.optionalAttrs pkgs.stdenv.isLinux {
            bunker-server-image = pkgs.dockerTools.buildImage {
              name = "bunker-server";
              tag = "main";
              copyToRoot = pkgs.buildEnv {
                name = "bunker-server-image-root";
                paths = [ bunker-server pkgs.busybox ];
                pathsToLink = [ "/bin" ];
              };
              config = {
                Entrypoint = [ "${bunker-server}/bin/bunkerd" ];
                Env = [ "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" ];
              };
            };
          };

          devShells.default = pkgs.mkShell {
            packages = [
              pkgs.rustc
              pkgs.cargo
              pkgs.rustfmt
              pkgs.clippy
              pkgs.pkg-config
              pkgs.xz
              pkgs.sqlite
            ];
            env.BUNKER_DISTRIBUTOR = "bunker";
          };
        };

      flake = {
        nixosModules = {
          bunkerd = import ./nixos/bunkerd.nix;
          bunker-proxy = import ./nixos/bunker-proxy.nix;
          default = import ./nixos/bunkerd.nix;
        };
      };
    };
}
