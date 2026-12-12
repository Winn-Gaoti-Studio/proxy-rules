{
  description = "Proxy rule sets for Surge, mihomo, and sing-box";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      tools =
        pkgs: with pkgs; [
          python3
          sing-box
          mihomo
        ];
    in
    {
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell { packages = tools pkgs; };
      });

      # The tests use local files only. The build of the release needs the network and is not a check.
      checks = forAllSystems (pkgs: {
        tests = pkgs.runCommand "proxy-rules-tests" { nativeBuildInputs = tools pkgs; } ''
          cp -r ${self}/. source
          chmod -R u+w source
          cd source
          python3 -I -m unittest discover -s tests -v
          touch $out
        '';
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
