{ pkgs ? import <nixpkgs> {} }:

pkgs.mkShell {
  buildInputs = with pkgs; [
    bazelisk
    clang
    llvm
    libbpf
    bpftools
    elfutils
    zlib
    linuxHeaders
  ];

  # clang with -target bpf is cross-compiling, not building a host binary;
  # Nix's default hardening flags (fortify, PIE, ...) don't apply there and
  # can make the BPF object build fail.
  hardeningDisable = [ "all" ];

  shellHook = ''
    mkdir -p .nix-bin
    ln -sf "$(command -v bazelisk)" .nix-bin/bazel
    export PATH="$PWD/.nix-bin:$PATH"

    cat > .bazelrc.nix <<EOF
    build --shell_executable=/bin/sh
    build --repo_env=CPATH=${pkgs.libbpf}/include:${pkgs.linuxHeaders}/include
    build --action_env=PATH
    build --host_action_env=PATH
    build --action_env=CPATH=${pkgs.libbpf}/include:${pkgs.linuxHeaders}/include
    build --action_env=LIBRARY_PATH=${pkgs.libbpf}/lib
    build --linkopt=-Wl,-rpath,${pkgs.libbpf}/lib
    EOF
  '';
}
