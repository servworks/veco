{ pkgs, craneLib, extra ? { } }:
let
  src = pkgs.lib.cleanSourceWith {
    src = ../.;
    filter = path: type:
      (craneLib.filterCargoSources path type)
      || pkgs.lib.hasSuffix ".toml" path;
  };
  nativeBuildInputs = [
    pkgs.buildPackages.pkg-config
    pkgs.buildPackages.cmake
    pkgs.installShellFiles
  ];
  buildInputs = [ ];
  common = {
    inherit src nativeBuildInputs buildInputs;
    pname = "veco";
    version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).package.version;
    strictDeps = true;
    installCargoArtifactsMode = "use-zstd";
  } // extra;
  cargoArtifacts = craneLib.buildDepsOnly common;
in {
  package = craneLib.buildPackage (common // {
    inherit cargoArtifacts;
    doCheck = false;
    postInstall = pkgs.lib.optionalString (pkgs.stdenv.hostPlatform == pkgs.stdenv.buildPlatform) ''
      installShellCompletion --cmd veco \
        --bash <($out/bin/veco system completions bash) \
        --zsh <($out/bin/veco system completions zsh) \
        --fish <($out/bin/veco system completions fish)
    '';
    meta = {
      description = "Unified standalone Git, Radicle & Forge engine";
      license = pkgs.lib.licenses.mit;
      mainProgram = "veco";
    };
  });
}
