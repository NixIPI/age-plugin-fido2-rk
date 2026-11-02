/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

{
  description = "age-plugin-fido2-rk: an age plugin whose keys live on a FIDO2 security key as resident credentials";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    nixipi-spec = {
      url = "gitlab:nixipi/nixipi-spec";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, nixipi-spec }:
    let
      lib = nixpkgs.lib;
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      source = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [ ./go.mod ./cmd ./internal ];
      };
      pluginFor = pkgs: { pname, tags ? [ ] }:
        (pkgs.buildGoModule.override { go = pkgs.go_1_26; }) {
          inherit pname tags;
          version = "0.0.0";
          src = source;
          vendorHash = null;
          env = {
            CGO_ENABLED = "0";
            GOEXPERIMENT = "runtimesecret";
          };
          meta = {
            description = "An age plugin whose keys live on a FIDO2 security key as resident credentials";
            license = lib.licenses.mit;
            mainProgram = "age-plugin-fido2-rk";
          };
        };
      bookFor = pkgs: nixipi-spec.packages.${pkgs.stdenv.hostPlatform.system}.age-plugin-fido2-rk;
    in
    {
      packages = forAllSystems (pkgs: rec {
        age-plugin-fido2-rk = pluginFor pkgs { pname = "age-plugin-fido2-rk"; };
        test = pluginFor pkgs { pname = "age-plugin-fido2-rk-test"; tags = [ "testseam" ]; };
        book = bookFor pkgs;
        default = age-plugin-fido2-rk;
      });

      overlays.default = final: prev: {
        age-plugin-fido2-rk = self.packages.${final.stdenv.hostPlatform.system}.age-plugin-fido2-rk;
      };

      apps = forAllSystems (pkgs:
        let
          serve = pkgs.writeShellScriptBin "age-plugin-fido2-rk-book" ''
            exec ${pkgs.darkhttpd}/bin/darkhttpd ${bookFor pkgs} --addr 127.0.0.1 --port 3000 "$@"
          '';
        in
        {
          default = {
            type = "app";
            program = lib.getExe self.packages.${pkgs.stdenv.hostPlatform.system}.age-plugin-fido2-rk;
            meta.description = "The plugin";
          };
          book = {
            type = "app";
            program = "${serve}/bin/age-plugin-fido2-rk-book";
            meta.description = "Serve the book, at the pinned NixIPI spec, on 127.0.0.1:3000";
          };
        });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            go_1_26
            gopls
            golangci-lint
            delve
            age
            rage
            sops
            yubikey-manager
            gosec
            govulncheck
            semgrep
            gitleaks
            reuse
            vulnix
            sbomnix
            cyclonedx-gomod
            gocover-cobertura
            shellcheck
            nixpkgs-fmt
            yq-go
          ];
          GOTOOLCHAIN = "local";
          GOEXPERIMENT = "runtimesecret";
          NIXIPI_SPEC = nixipi-spec;
        };
      });

      checks = forAllSystems (pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
        in
        {
          inherit (self.packages.${system}) age-plugin-fido2-rk test book;

          reuse = pkgs.runCommand "age-plugin-fido2-rk-reuse" { nativeBuildInputs = [ pkgs.reuse ]; } ''
            cd ${lib.cleanSource ./.}
            reuse lint
            touch "$out"
          '';

          shellcheck = pkgs.runCommand "age-plugin-fido2-rk-shellcheck" { nativeBuildInputs = [ pkgs.shellcheck ]; } ''
            shellcheck ${./ci.sh}
            touch "$out"
          '';

          nixpkgs-fmt = pkgs.runCommand "age-plugin-fido2-rk-nixpkgs-fmt" { nativeBuildInputs = [ pkgs.nixpkgs-fmt ]; } ''
            nixpkgs-fmt --check ${./flake.nix}
            touch "$out"
          '';
        });

      formatter = forAllSystems (pkgs: pkgs.nixpkgs-fmt);
    };
}
