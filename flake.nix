{
  description = "Development environment for sush";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.zst";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    { nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
      in
      {
        devShells.default = pkgs.mkShellNoCC {
          # Set binaries used during testing. If we don't do this, sush will try to load them
          # through /usr/bin, which doesn't exist in NixOS.
          RUSTFLAGS = "--cfg sush_insecure_allow_bin_override";
          SUSH_OVERRIDE_BIN_BASH = "${pkgs.bash}/bin/bash";
          SUSH_OVERRIDE_BIN_TTY = "${pkgs.coreutils-full}/bin/tty";
        };
      }
    );
}
