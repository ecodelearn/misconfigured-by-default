# Autostart, systemd --user, local SSH, portals, and GPU isolation: 10 places attack surface hides on a modern Linux desktop

*[Leia em português](./README.md)*

A broad sweep of a Linux desktop machine (systemd + Wayland), triggered by the question "is this a sign of intrusion?" after noticing an undocumented autostart mechanism. None of the ten points below are specific to one distro — most apply to any recent systemd system with a Wayland graphical session. Complements the [firewall / application-control audit](../firewall-application-control/) (ports/egress, not repeated here in detail) and the [systemd attack-surface reduction doc](../../docs/systemd-attack-surface-reduction.md).

## Finding 1: autostart `.desktop` files silently become `systemd --user` units

Minimalist Wayland compositors (Hyprland, Sway and similar) don't read `/etc/xdg/autostart` natively. But session managers like [`uwsm`](https://man.archlinux.org/man/uwsm.1) (Universal Wayland Session Manager) tie [`xdg-desktop-autostart.target`](https://www.freedesktop.org/software/systemd/man/latest/systemd.special.html) to the graphical session's lifecycle. In practice:

```
systemctl --user list-units 'app-*' --all
```

shows an `app-*@autostart.service` unit for every `.desktop` file generated from `/etc/xdg/autostart/*.desktop` **and** `~/.config/autostart/*.desktop`, on every login — with no full GNOME/KDE session required.

This matters because it's a real, non-obvious persistence vector: any malicious `.desktop` file dropped in `~/.config/autostart` runs silently on every login, with no cron job, no dedicated systemd unit, and no `.bashrc` edit needed. In a real audit, existing files were verified as legitimate (package ownership confirmed via `pacman -Qo` or the equivalent package manager), but the mechanism itself is worth documenting since it's easy to miss until someone goes looking.

**Mitigation decision** — don't mask unit-by-unit (that doesn't close the door for a new `.desktop` file), mask the trigger instead:

```
systemctl --user mask xdg-desktop-autostart.target
```

This is different from masking `systemd --user` entirely (which wouldn't even make sense — in uwsm/Hyprland setups, `systemd --user` is the backbone of the whole session). The target here is just the `.desktop → systemd unit` bridge.

**Trade-off worth weighing before applying**: this also blocks automatic autostart of things like a credential keyring (used by CLI tools and browsers to store tokens/passwords). If something starts complaining about a missing token/password after the mask, the fix is to start that service manually via `exec-once` (or equivalent) in the compositor config, not to undo the mask.

## Finding 2: local SSH socket active even with `sshd.service` disabled

On systemd ≥256, [`systemd-ssh-generator`](https://www.freedesktop.org/software/systemd/man/latest/systemd-ssh-generator.html) unconditionally creates `sshd-unix-local.socket` on every boot, **independent** of `sshd.service`'s state. In other words: `sshd.service` can be `disabled`/`inactive` (never responding on network port 22) while an `AF_UNIX` local socket is still actively listening.

It's not network exposure, but it's surface most personal desktops don't use (unless you rely on local SSH access to containers/VMs via Unix socket/VSOCK). Masking the whole family:

```
systemctl mask sshd.service sshd@.service sshdgenkeys.service ssh-access.target sshd-unix-local.socket
systemctl stop sshd-unix-local.socket   # mask alone doesn't stop what's already active
```

**Lesson that repeats across this entire document**: `mask` without `--now`/`stop` doesn't stop an already-active unit — it only prevents future reactivation.

## Finding 3: verify absence, not just presence

Part of a surface audit is confirming that network services you *believe* aren't installed really aren't (`pacman -Qs samba` empty, unit `not-found`, etc.) — closing that loop explicitly avoids reopening the same question in a future audit.

## Finding 4: DNS/resolver — full chain audited, and a config bug (not a security issue) worth documenting

Full chain audited: resolver status, `/etc/resolv.conf`, config drop-ins, who's listening on port 53. A common pattern on systems using `systemd-resolved`: two official systemd stubs (`127.0.0.53` full-stub, `127.0.0.54` *proxy* mode without DNSSEC/cache) — verifiable via `strings` on the binary and against [`man resolved.conf`](https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html), nothing injected by a third party.

**Real finding, but harmless**: a line in `/etc/hosts` with a template variable (e.g. `$hostname`) that was never interpolated by some installer/script — `systemd-resolved` itself logs this as an invalid hostname. Worth recording in an audit so it isn't rediscovered from scratch and mistaken for something malicious, when it's really just an installer that left a placeholder unsubstituted.

## Finding 5: port reconfirmation — nothing new beyond what's already known

`ss -tulnp` should show only what's already mapped (loopback resolver stubs, DHCP client on an ephemeral port, ephemeral browser ports for WebRTC). No new exposed TCP port is the expected result — the value of reconfirming is quickly noticing whether anything new has appeared since the last audit.

## Finding 6: an orphaned root process traced to its exact cause via the journal (methodology)

Finding `dbus-daemon`/keyring processes **running as root**, with `PPid=1` (orphaned, no traceable parent in `/proc`), is a classic "something suspicious" pattern at first glance. Before acting, cross-check the journal for the exact start time:

```
journalctl --since "<time-1min>" --until "<time+1min>"
```

This usually reveals the exact cause, with the PID and command of whoever requested it — for example, a CLI tool run as root (in a separate `sudo -i` session) trying to read a saved token via the D-Bus Secret Service API; since root never had its own D-Bus session, dbus auto-launches a private bus + keyring just to serve that one-off request, and nobody closes it afterward. Benign, but it exposes a common gap: `auditd` is frequently running but **not writing** where tools like `ausearch` expect — worth checking `/var/log/audit/audit.log` separately.

**Methodology lesson**: `PPid=1` alone proves nothing (it's normal orphan-daemon reparenting, not a hiding indicator). The journal of the service that did the *activation* (not the process itself) usually has the `comm=` of whoever requested it, even after the original process has exited.

## Finding 7: desktop portal stack masked with an explicit trade-off decision

[`xdg-document-portal.service`](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Documents.html) (out-of-sandbox file access for Flatpak/Snap) is a safe candidate to mask if `flatpak`/`snap` aren't installed (`which flatpak` empty) — nothing specifically uses that component.

The rest of the stack (`xdg-desktop-portal.service`, `-gtk`, the compositor-specific backend, `xdg-permission-store.service`) usually has a **real, active reverse dependency**: sandboxed Electron/GTK applications depend on it for native open/save file dialogs, and browsers depend on it for screen-sharing in video calls. Check `pacman -Qi xdg-desktop-portal | grep 'Required By'` (or equivalent) before masking — and only mask after a conscious decision to accept losing those functions. It's not network surface (all local D-Bus), so the gain is reduced process/API surface available to anything running under the same UID, not a closed port.

```
systemctl --user mask xdg-document-portal.service                                    # real orphan, if flatpak/snap absent
systemctl --user mask xdg-desktop-portal.service xdg-desktop-portal-gtk.service \
    xdg-desktop-portal-<compositor-backend>.service xdg-permission-store.service     # conscious trade-off
```

## Finding 8: `/dev/nvidia*` at 666 and Compute Mode `Default` — evaluated and deliberately not mitigated (in a single-user case)

`crw-rw-rw-` on `/dev/nvidia0` and friends, plus `nvidia-smi --query-gpu=compute_mode` returning `Default`, is the proprietary driver's **factory default** on Linux desktops — not something altered. `Default` compute mode doesn't guarantee strict GPU-memory isolation between concurrent processes ([official NVIDIA docs on `Default` vs `Exclusive_Process`](https://docs.nvidia.com/deploy/mps/index.html)) — a real risk class, but one NVIDIA itself documents as mainly relevant to shared multi-tenant GPUs (cloud, lab), not single-user desktops.

**When this stops being "acceptable" and becomes "revisit"**: `awk -F: '$3>=1000 && $3<60000' /etc/passwd` — if more than one local login account with a shell exists, the "there's no other user to isolate from" argument no longer holds, and tightening the permission via a custom udev rule (`660 root:video`) starts making sense.

## Finding 9: eBPF LSM — verify directly against the kernel, don't trust `systemctl status` alone

Direct kernel-level audit, without trusting "the service manager says only one program exists":

```
cat /sys/kernel/security/lsm                    # confirms 'bpf' among enabled LSMs
bpftool prog list | grep '^\S*: lsm'             # filters to LSM-type programs only, whole kernel
find /sys/fs/bpf -mindepth 1                     # pinned objects independent of any process
```

What you're looking for: confirming only the expected hooks exist, with no duplicates (a sign of a crash-loop reloading the same hook repeatedly) and no unrecognized third-party program. An empty `find /sys/fs/bpf` is the expected result — something pinned and surviving outside a process's normal lifecycle is the classic eBPF rootkit persistence technique (a pinned program stays active even if the process that loaded it dies, with no PID to trace it back to).

**Extra corroboration, not just "it exists, so I trust it"**: inspecting the maps behind a custom hook (`bpftool map show id <n>`) and checking whether the internal data matches what's already known about the tool (e.g. map capacity matching a known limit from a previous audit) is more reliable than just confirming "a program with this name exists".

## Finding 10: final post-mitigation and post-update verification — mitigation isn't guaranteed to be permanent

After applying mitigations (masks, hardening), re-audit once to confirm nothing got stuck or reappeared. And — a frequently forgotten point — **repeat this verification after system updates**: masking a unit isn't guaranteed to be permanent, because a package update can reinstall/re-enable the unit and silently undo the mask.

Two extra checks always worth running, not just after a one-off mitigation — classic techniques for hiding a malicious process:

```
# process running from a typical location for a script/download-dropped payload
for p in /proc/[0-9]*; do
  readlink "$p/exe" 2>/dev/null | grep -qE '^/(tmp|dev/shm|var/tmp)/' && echo "$p"
done

# binary deleted from disk but still running in memory (hides from "ls", not from /proc)
for p in /proc/[0-9]*; do
  readlink "$p/exe" 2>/dev/null | grep -q '(deleted)' && echo "$p"
done
```

Both empty is the expected result. The signal that a mask "really stuck" and survived updates is none of the masked units reappearing in the active/generated unit listing after a `pacman -Syu`/equivalent — if something reappears, it's a sign the package reinstalled the unit file and undid the mask.

## Reusable checklist

- [ ] `systemctl --user list-units 'app-*' --all` — did any new/unknown `.desktop` in `/etc/xdg/autostart` or `~/.config/autostart` become a unit?
- [ ] `systemctl --user is-enabled xdg-desktop-autostart.target sshd-unix-local.socket xdg-document-portal.service xdg-desktop-portal.service xdg-desktop-portal-gtk.service xdg-permission-store.service` — all `masked` as decided?
- [ ] `systemctl is-enabled sshd.service sshd@.service sshdgenkeys.service ssh-access.target sshd-unix-local.socket` — masked at system level too, if applicable?
- [ ] `ss -tulnp` — no new TCP port exposed beyond the resolver's loopback stubs
- [ ] `resolvectl status` + `cat /etc/hosts` — DNS servers match the expected gateway, no new unintentional `/etc/hosts` entry
- [ ] `ps aux` for any unexpected-named `root` process — before suspecting, cross-check `journalctl --since/--until` at the exact start second to find the `comm=` of whoever activated it (don't trust `PPid` alone, which commonly becomes `1` through normal reparenting)
- [ ] `ls -la /dev/nvidia*` + `awk -F: '$3>=1000 && $3<60000' /etc/passwd` — if a second login account appears, revisit the NVIDIA device permission
- [ ] `bpftool prog list | grep '^\S*: lsm'` — only the expected hooks, no duplicate (crash loop), no third-party program
- [ ] `find /sys/fs/bpf -mindepth 1` — empty, or only objects you recognize; something pinned and untraceable to a live process is a red flag
- [ ] process running from `/tmp`, `/dev/shm`, or `/var/tmp` (`readlink /proc/<pid>/exe`) — typical location for a script/download-dropped payload
- [ ] binary deleted from disk but still running in memory (`readlink /proc/<pid>/exe` ends in `(deleted)`) — hides from `ls`, not from `/proc`
- [ ] Repeat the whole checklist after any major system update — masks and hardening aren't guaranteed permanent

## Sources

- [`man resolved.conf`](https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html) — `127.0.0.53` vs `127.0.0.54` (proxy mode), `DNSStubListenerExtra`
- [`man systemd-ssh-generator`](https://www.freedesktop.org/software/systemd/man/latest/systemd-ssh-generator.html) — `sshd-unix-local.socket` generated unconditionally since systemd 256
- [`man uwsm`](https://man.archlinux.org/man/uwsm.1) — `wayland-session-xdg-autostart@.target`, integration with `xdg-desktop-autostart.target`
- [XDG Desktop Portal — official docs](https://flatpak.github.io/xdg-desktop-portal/docs/) — role of each backend, `xdg-document-portal` specific to sandboxing
- [NVIDIA — Multi-Instance GPU / Compute Mode docs](https://docs.nvidia.com/deploy/mps/index.html) — isolation implications of `Default` vs `EXCLUSIVE_PROCESS`
- [`bpftool-prog(8)`](https://man.archlinux.org/man/bpftool-prog.8) — listing and inspecting loaded BPF programs, including `lsm` type
