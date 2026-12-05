# Testing

Seam 1: `evaluate(bundle, policy, waivers, run)` in pytest (`tests/unit/`).
Seam 2: Molecule container scenarios (`molecule/`). VM suite: opt-in
([below](#vm-suite)).

## Read-only snapshot

Each scenario's verify step snapshots the target before and after a second
audit (`molecule/default/snapshot.py`, shared by every scenario) and fails
on any difference. A difference is an audit write until shown to be noise
the audit did not cause. Proven noise is exempted here, one entry each, and
in exactly one place in code:

| Exemption | Why | Where |
| --- | --- | --- |
| `/proc`, `/sys`, `/dev`, `/run` | Kernel and runtime state | `EXCLUDE`, snapshot.py |
| `/var/log/journal` | Logs every command run on the host | `EXCLUDE` |
| snapshot.py's own temp dir | Copied in by `ansible.builtin.script` | `EXCLUDE` |
| `*.sqlite-shm` content | SQLite WAL index any reader rewrites (RHEL 10 rpmdb on `rpm -qf`) | `_reader_scratch`, snapshot.py |
| `__db.*` content | Berkeley DB environment regions any reader rewrites (RHEL 8 `/var/lib/rpm` on `rpm -qf`) | `_reader_scratch` |
| `dnf-makecache.timer`, `systemd-tmpfiles-clean.timer`, `logrotate.timer` | Fire on a schedule mid-run | masked in `molecule/default/Dockerfile.j2` |

The VM suite adds its own, passed to snapshot.py from
`molecule/vm/inventory/group_vars/all.yml`. They are predicted, not yet
seen on a VM run: confirm or drop each on the first run, and treat any
other difference as an audit write.

| Exemption (VM only) | Why | Where |
| --- | --- | --- |
| `/var/log/{audit,secure,messages,wtmp,btmp,lastlog}`, `/var/lib/lastlog`, `/var/lib/rsyslog` | Each SSH login and sudo (the audit's transport) is logged | `molecule_snapshot_exclude` |
| `/var/lib/NetworkManager`, `/var/lib/chrony` | DHCP lease renewal, clock drift file | `molecule_snapshot_exclude` |
| `user@*.service`, `user-runtime-dir@*.service` | Start and stop with the SSH user's sessions | `molecule_snapshot_ignore_services` |
| `NetworkManager-dispatcher.service` | Runs on DHCP events | `molecule_snapshot_ignore_services` |
| Every timer, `crond.service` | Fire on a schedule mid-run | masked in `molecule/vm/prepare.yml` |

## Not container-testable

A container shares the host kernel's MAC state and has no confined Apache
processes of its own. These controls are proven at seam 1; the container
scenarios check just that they are reported. The VM suite proves them end
to end.

| Control | Title | Why |
| --- | --- | --- |
| 11.1 | Ensure SELinux Is Enabled in Enforcing Mode | Kernel SELinux state |
| 11.2 | Ensure Apache Processes Run in the httpd_t Confined Context | Process labels |
| 11.3 | Ensure the httpd_t Type is Not in Permissive Mode | Policy store |
| 11.4 | Ensure Only the Necessary SELinux Booleans are Enabled | Kernel SELinux state |

Section 12 (AppArmor) is always NA: RHEL ships SELinux, so no AppArmor
evidence is collected.

## Fixtures

`tests/unit/fixtures/<product>/<platform>.json` are bundles Molecule
collects (`make fixtures-httpd`, `make fixtures-tomcat`). Change collection
or a scenario's `prepare.yml`, and regenerate in the same commit. They are
generated (`.gitattributes`): a rebase or merge conflict keeps one side
whole, then `make fixtures-<product>` rebuilds it on the combined tree.

## Proven at seam 1 only

Molecule audits as root, so section 3's `ERROR` (insufficient privilege)
for an unreadable shadow entry or `find: Permission denied` is proven in
`tests/unit/test_httpd_section3.py` only.

## VM suite

`molecule/vm`: Vagrant + libvirt on KVM, one RHEL 8.10 and one RHEL 10 VM.
Opt-in and local: not in `make check` or CI.

Each VM gets both products and runs the container scenarios' own prepare,
converge and verify plays (`molecule/default`, `molecule/tomcat`): a full
HTTPD and Tomcat run, the check-mode rerun and the read-only snapshot. On
top, `molecule/vm/verify.yml` proves section 11 against the VM's kernel,
policy store and process labels:

- 11.1 PASS while enforcing, FAIL after `setenforce 0`;
- 11.2 MANUAL, verdict PASS for `httpd.service` in `httpd_t`, FAIL for
  the hand-started `/opt` copy outside it;
- 11.3 PASS, FAIL after `semanage permissive -a httpd_t`;
- 11.4 MANUAL, no verdict (no policy), with the booleans prepare sets;
- section 12 NA.

The failing side is a third audit, after the read-only proof, and is
reverted.

### Setup on NixOS WSL

Host configuration, done once by you (the dev shell can't):

1. KVM in WSL: `/dev/kvm` must exist (Windows 11 nests it by default;
   otherwise `nestedVirtualization=true` under `[wsl2]` in `.wslconfig`).
2. libvirtd. In the NixOS config, then `sudo nixos-rebuild switch` and
   restart WSL:

   ```nix
   virtualisation.libvirtd.enable = true;
   users.users.<you>.extraGroups = [ "libvirtd" ];
   ```

   `virsh -c qemu:///system list` must then work without sudo. If VMs get
   no address, the firewall is dropping DHCP on the libvirt bridges:
   `networking.firewall.trustedInterfaces = [ "virbr+" ];`.
3. RHEL boxes. Red Hat publishes no Vagrant boxes; build them from the
   RHEL 8.10 and RHEL 10 "KVM Guest Image" qcow2s
   (access.redhat.com/downloads; a free Developer subscription works).
   Per image, in `nix shell nixpkgs#guestfs-tools`, with Vagrant's
   insecure key (`keys/vagrant.pub` in the Vagrant package):

   ```sh
   virt-customize -a rhel-8.10-x86_64-kvm.qcow2 \
     --uninstall cloud-init --run-command 'useradd -m vagrant' \
     --write '/etc/sudoers.d/vagrant:vagrant ALL=(ALL) NOPASSWD: ALL' \
     --ssh-inject vagrant:file:vagrant.pub --selinux-relabel
   mv rhel-8.10-x86_64-kvm.qcow2 box.img
   echo '{"provider":"libvirt","format":"qcow2","virtual_size":10}' > metadata.json
   tar czf rhel8.box box.img metadata.json
   vagrant box add --name cis-audit/rhel8 rhel8.box
   ```

   Likewise RHEL 10 as `cis-audit/rhel10`. `virtual_size` is the image's
   size in GB (`qemu-img info`). Other box names: `CIS_AUDIT_VM_RHEL8_BOX`,
   `CIS_AUDIT_VM_RHEL10_BOX`.
4. Repositories. Guest images aren't registered: create an activation key
   (console.redhat.com, Inventory > Activation Keys) and export
   `CIS_AUDIT_VM_RHSM_ORG` and `CIS_AUDIT_VM_RHSM_ACTIVATION_KEY`. Prepare
   registers each VM, cleanup unregisters it. Unset, the boxes must
   already reach BaseOS and AppStream.

Then:

```sh
nix develop .#vm   # adds Vagrant (with vagrant-libvirt) and virsh
make molecule-vm   # molecule test -s vm, plus the driver's module path
```

Vagrant is unfree (BUSL): the `vm` shell allows it alone, so the default
shell and CI never build it. The boxes must be exactly RHEL 8.10 and
RHEL 10 with Python 3.12: the shared verify plays assert no record is
`out_of_spec`.

### Fallback: VMs you provide (Hyper-V)

Without KVM, `molecule/vm-delegated` runs the same plays against two RHEL
VMs that Molecule neither creates nor destroys, e.g. Hyper-V guests. Give
each a user with passwordless sudo and your SSH key, make them reachable
from WSL (`networkingMode=mirrored` in `.wslconfig` helps), checkpoint
them, then:

```sh
export CIS_AUDIT_VM_RHEL8_HOST=<ip> CIS_AUDIT_VM_RHEL10_HOST=<ip>
export CIS_AUDIT_VM_USER=<user>          # default cloud-user
export CIS_AUDIT_VM_SSH_KEY=<private key>  # default ~/.ssh/id_ed25519
make molecule-vm-delegated
```

Revert the checkpoints before each run: prepare installs packages and
starts services, and the snapshot proof expects a freshly prepared VM.
