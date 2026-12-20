{
  lib,
  stdenv,
  buildGoModule,
  coreutils,
  darwin,
  pcsclite,
  pkg-config,
}:

let
  inherit (stdenv.hostPlatform) isDarwin isLinux;
in
buildGoModule {
  pname = "lugh";
  version = "unstable";
  src = lib.cleanSource ./.;

  goSum = ./go.sum;
  vendorHash = "sha256-DR/JTUIHj+OF6UxCuIqKUOha/1pvnsdlVLydpX9RbOY=";

  subPackages = [ "." ];
  env.CGO_ENABLED = 1;

  nativeBuildInputs = lib.optional isLinux pkg-config;
  buildInputs = lib.optional isLinux pcsclite;

  checkPhase = ''
    runHook preCheck
    go test ./...
    runHook postCheck
  '';

  postInstall = ''
    install -Dm644 LICENSE "$out/share/licenses/lugh/LICENSE"
  ''
  + lib.optionalString isLinux ''
    mkdir -p "$out/lib/systemd/user"
    substitute contrib/systemd/user/lugh.service \
      "$out/lib/systemd/user/lugh.service" \
      --replace-fail 'ExecStart=lugh ' "ExecStart=$out/bin/lugh " \
      --replace-fail 'ExecReload=/bin/kill ' \
        'ExecReload=${coreutils}/bin/kill '
  '';

  # Use the system resolver so hardened runtime library validation accepts
  # it. Sign after fixup, with the same ad-hoc hardened runtime as Makefile.
  darwinDontCodeSign = isDarwin;
  postFixup = lib.optionalString isDarwin ''
    install_name_tool -change "${darwin.libresolv}/lib/libresolv.9.dylib" \
      /usr/lib/libresolv.9.dylib "$out/bin/lugh"
    ${darwin.sigtool}/bin/codesign \
      --force --sign - --options runtime --timestamp=none "$out/bin/lugh"
  '';

  doInstallCheck = stdenv.buildPlatform.canExecute stdenv.hostPlatform;
  installCheckPhase = ''
    runHook preInstallCheck
    "$out/bin/lugh" -help
    runHook postInstallCheck
  '';

  meta = {
    description = "SSH agent for PIV-enabled smartcards";
    homepage = "https://github.com/igloo22225/lugh";
    license = lib.licenses.bsd3;
    mainProgram = "lugh";
    platforms = lib.platforms.darwin ++ lib.platforms.linux;
  };
}
