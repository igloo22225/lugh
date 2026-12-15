{
  description = "SSH agent for PIV-enabled smartcards";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      forSystems = nixpkgs.lib.genAttrs [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
    in
    {
      packages = forSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          lugh = pkgs.callPackage ./package.nix { };
        in
        {
          inherit lugh;
          default = lugh;
        }
      );
    };
}
