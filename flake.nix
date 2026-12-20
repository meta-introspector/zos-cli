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
        craneLib = crane.mkLib pkgs;
        src = self;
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
          version = "0.1.0";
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
