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
          ]);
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
        }
      );
    };
}
