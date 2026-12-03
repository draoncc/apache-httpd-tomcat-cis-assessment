{
  description = "CIS audit for Apache HTTPD and Tomcat: dev shell";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (
        pkgs:
        let
          # ansible-core 2.16 supports controller Python 3.10-3.12.
          # .python-version is the single source; tests/unit/test_scaffold.py checks it.
          pythonAttr = "python" + builtins.replaceStrings [ "." ] [ "" ] (pkgs.lib.fileContents ./.python-version);
          python = pkgs.${pythonAttr}.override {
            self = python;
            packageOverrides = pyself: pysuper: {
              ansible-core = pysuper.ansible-core.overridePythonAttrs (old: rec {
                version = "2.16.20";
                src = pkgs.fetchPypi {
                  pname = "ansible_core";
                  inherit version;
                  hash = "sha256-LVISHIfnRM+NAUZL8e1KfybJ6V9DBjPqDungM1g+5L4=";
                };
                # Drop the community "ansible" bundle; it pins a newer core.
                dependencies = builtins.filter (p: (p.pname or "") != "ansible") old.dependencies;
                pythonRelaxDeps = [ "resolvelib" ];
                # 2.16 sdist ships prebuilt man pages.
                postInstall = ''
                  installManPage docs/man/man1/*.1
                '';
              });
              # jsonschema came in transitively via the dropped bundle.
              ansible-compat = pysuper.ansible-compat.overridePythonAttrs (old: {
                dependencies = old.dependencies ++ [ pyself.jsonschema ];
              });
              ansible-lint = pyself.toPythonModule (
                pkgs.ansible-lint.override {
                  python3Packages = pyself;
                  ansible = pyself.ansible-core;
                }
              );
            };
          };

          pyEnv = python.withPackages (ps: [
            ps.ansible-core
            ps.ansible-lint
            ps.lxml
            ps.molecule
            ps.molecule-plugins
            ps.pytest
            ps.python-vagrant # molecule-plugins' vagrant driver (molecule/vm)
          ]);

          # Vagrant's licence (BUSL) is unfree: allowed for it alone, and
          # only in the vm shell, so CI's default shell never builds it.
          unfreePkgs = import nixpkgs {
            inherit (pkgs.stdenv.hostPlatform) system;
            config.allowUnfreePredicate = p: pkgs.lib.getName p == "vagrant";
          };
        in
        {
          # Podman comes from the host: rootless setup (newuidmap, policy.json)
          # is system configuration, not something a dev shell can provide.
          default = pkgs.mkShell {
            packages = [
              pyEnv
              pkgs.ruff
              pkgs.gnumake
              pkgs.util-linux # flock serialises make molecule
              pkgs.poppler-utils # pdftotext for make benchmark-index
            ];
            # Tracked git hooks (.githooks/pre-push), shared by all worktrees.
            shellHook = ''
              git config core.hooksPath .githooks 2>/dev/null || true
            '';
          };

          # Opt-in VM suite (molecule/vm, `make molecule-vm`): Vagrant with
          # the vagrant-libvirt plugin bundled, and virsh. libvirtd, KVM and
          # membership of the libvirtd group are host configuration
          # (docs/testing.md).
          vm = pkgs.mkShell {
            inputsFrom = [ self.devShells.${pkgs.stdenv.hostPlatform.system}.default ];
            packages = [
              ((unfreePkgs.vagrant.override { withLibvirt = true; }).overrideAttrs (old: {
                # The install check runs `vagrant`, which on a WSL kernel looks
                # for cmd.exe: on PATH in the shell, not in the build sandbox.
                doInstallCheck = false;
                # nixpkgs writes an unversioned `{}`, which vagrant upgrades
                # in place on start: a write into the read-only store.
                postInstall = old.postInstall + ''
                  echo '{"version":"1","installed":{}}' > "$out/vagrant-plugins/plugins.json"
                '';
              }))
              pkgs.libvirt
            ];
            VAGRANT_DEFAULT_PROVIDER = "libvirt";
            LIBVIRT_DEFAULT_URI = "qemu:///system";
            shellHook = ''
              git config core.hooksPath .githooks 2>/dev/null || true
            '';
          };
        }
      );
    };
}
