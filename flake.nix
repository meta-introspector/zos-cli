{
  description = "zos-cli — command-line driver for the ZOS plugin registry";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/0954f7ee2f6bb3dc7d4e3d0d8bcb8fd4bde4cfc5";
    flake-utils.url = "github:numtide/flake-utils/11707dc2f618dd54ca8739b309ec4fc024de578b";
    crane.url = "github:ipetkov/crane/8833b7dc3c7426ce1110ed6fed31b6f63d74f2dc";
  };

  outputs = { self, nixpkgs, flake-utils, crane }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        craneLibOrig = crane.mkLib pkgs;
        # Every crate comes from a registry over HTTPS, and the sha256 in
        # Cargo.lock checks the bytes. Which registry is a choice: nora is this
        # host's own service, and solana.solfunmeme.com is a LAN name (public
        # DNS answers 192.168.68.65), so only a machine on this network can
        # reach it. A GitHub-hosted runner cannot, and sets
        # ZOS_CRATE_REGISTRY=crates-io to download from crates.io instead —
        # same index, same bytes, same checksums. The vendor/ directory stays
        # out of git either way (the vendored crates are published to nora).
        craneLib = craneLibOrig.appendCrateRegistries [
          (craneLibOrig.registryFromDownloadUrl {
            indexUrl = "https://github.com/rust-lang/crates.io-index";
            dl =
              if builtins.getEnv "ZOS_CRATE_REGISTRY" == "crates-io"
              then "https://static.crates.io/crates/{crate}/{version}/download"
              else "https://solana.solfunmeme.com/nora/cargo/api/v1/crates/{crate}/{version}/download";
          })
        ];
        # Keep .cargo/config.toml (local cargo points at nora) and vendor/ out of
        # the sandbox source; crane writes its own offline config for the
        # vendored sources it fetched from nora.
        src = pkgs.lib.cleanSourceWith {
          src = ./.;
          filter =
            path: _type:
            let
              base = baseNameOf (toString path);
            in
            !(builtins.elem base [
              ".cargo"
              "vendor"
              "target"
              "build"
              "result"
            ]);
        };
        commonArgs = {
          inherit src;
          strictDeps = true;
          doCheck = false;
        };
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
        # nora.wasm — the browser runtime the Worker serves at /nora.wasm.
        # Same pinned toolchain as the native build, one target over: rustc
        # from this nixpkgs ships the wasm32-unknown-unknown std, and lld
        # provides wasm-ld (the repo's .cargo/config.toml is filtered out of
        # the sandbox source, so the linker comes in as an env var). Its own
        # dependency cache, because the target triple is not the native one.
        wasmCommonArgs = commonArgs // {
          cargoExtraArgs = "--locked -p nora-wasm --lib --target wasm32-unknown-unknown";
          CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_LINKER = "wasm-ld";
          nativeBuildInputs = (commonArgs.nativeBuildInputs or []) ++ [ pkgs.lld ];
        };
        wasmArtifacts = craneLib.buildDepsOnly wasmCommonArgs;
      in
      {
        # The package carries the binary and the repo's cdylib plugins, so one
        # nix profile generation is one complete zos version: bin/zos plus
        # share/zos/plugins/<name>/{manifest.json,libzos_plugin_<name>.so}.
        packages.zos-cli = craneLib.buildPackage (commonArgs // {
          inherit cargoArtifacts;
          pname = "zos-cli";
          version = "0.2.3";
          cargoExtraArgs = "--locked --workspace";
          installPhase = ''
            runHook preInstall
            mkdir -p $out/bin $out/share/zos/plugins
            cp target/release/zos $out/bin/zos
            for d in plugins/*/; do
              name=$(basename "$d")
              safe=$(printf '%s' "$name" | tr '-' '_')
              so="target/release/libzos_plugin_$safe.so"
              [ -f "$so" ] || continue
              mkdir -p "$out/share/zos/plugins/$name"
              cp "$so" "$out/share/zos/plugins/$name/"
              cp "$d/manifest.json" "$out/share/zos/plugins/$name/manifest.json"
            done
            runHook postInstall
          '';
          meta = with pkgs.lib; {
            description = "Command-line driver for the ZOS plugin registry";
            license = licenses.agpl3Plus;
            mainProgram = "zos";
            platforms = platforms.linux;
          };
        });

        packages.zos-wasm = craneLib.buildPackage (wasmCommonArgs // {
          cargoArtifacts = wasmArtifacts;
          pname = "nora-wasm";
          version = "0.1.0";
          installPhase = ''
            runHook preInstall
            mkdir -p $out
            cp target/wasm32-unknown-unknown/release/nora_wasm.wasm $out/nora.wasm
            runHook postInstall
          '';
          meta = with pkgs.lib; {
            description = "NORA hash/pin operations as a browser wasm module";
            license = licenses.agpl3Plus;
            platforms = platforms.all;
          };
        });

        packages.default = self.packages.${system}.zos-cli;
      });
}
