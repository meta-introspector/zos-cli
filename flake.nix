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
        # Every crate comes from nora, the local registry, over HTTPS. Cargo.lock
        # names the crates.io source, so point that source's downloads at the
        # nora download endpoint; the sha256 in Cargo.lock still checks the bytes.
        # The vendor/ directory stays out of git (the vendored crates are
        # published to nora first).
        craneLib = craneLibOrig.appendCrateRegistries [
          (craneLibOrig.registryFromDownloadUrl {
            indexUrl = "https://github.com/rust-lang/crates.io-index";
            dl = "https://solana.solfunmeme.com/nora/cargo/api/v1/crates/{crate}/{version}/download";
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
      in
      {
        packages.zos-cli = craneLib.buildPackage (commonArgs // {
          inherit cargoArtifacts;
          pname = "zos-cli";
          version = "0.2.1";
          cargoExtraArgs = "--locked --bin zos";
          meta = with pkgs.lib; {
            description = "Command-line driver for the ZOS plugin registry";
            license = licenses.agpl3Plus;
            mainProgram = "zos";
            platforms = platforms.linux;
          };
        });

        packages.default = self.packages.${system}.zos-cli;
      });
}
