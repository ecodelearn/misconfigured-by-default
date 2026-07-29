#!/usr/bin/env bash
# Generic systemd IPC attack-surface audit, complementary to the CVE-specific
# post-fact audits in this repo. Covers two fronts:
#   1. Known CVEs in installed packages (via arch-audit, if available)
#   2. Active sockets from "opt-in enabled by default" families that most
#      personal desktops never use (VM/container, sysext, storage, local ssh)
#
# The reasoning behind Front 2, in one sentence: systemd socket-activates
# several OPTIONAL mini-daemons by default, even if you've never used their
# functionality -- the socket exists and listens since boot, ready to spawn
# the process (usually as root) the moment something connects to it. Each
# family below has its own "real usage signal"; the absence of that signal is
# what makes `mask --now` safe to apply without breaking anything.
#
# See docs/systemd-attack-surface-reduction.md for the full methodology.
# Read-only -- changes nothing. Requires: systemd, pacman.

set -uo pipefail

section() { printf '\n=== %s ===\n' "$1"; }

section "Front 1: known CVEs in installed packages (arch-audit)"
if command -v arch-audit >/dev/null 2>&1; then
    arch-audit
else
    echo "arch-audit not installed. Run: sudo pacman -S arch-audit"
fi

section "Front 2: every active socket right now"
systemctl list-sockets --no-pager 2>&1

section "SocketMode of every loaded socket (0666/0777 = any local user can connect)"
for u in $(systemctl list-sockets --no-pager --no-legend --all 2>/dev/null | awk '{print $2}' | sort -u); do
    mode=$(systemctl cat "$u" 2>/dev/null | grep -i '^SocketMode=' | tail -1)
    [ -n "$mode" ] && echo "$u: $mode"
done

section "VM/container family (machined + importd) — in use?"
echo "Why audit this: systemd-machined is the daemon behind machinectl/nspawn,"
echo "runs as root, and had at least one privilege-escalation CVE via IPC (see"
echo "../CVE-2026-4105-systemd-machined/). Socket-activated by default even if"
echo "you've never run machinectl manually."
systemctl is-active systemd-machined.socket systemd-importd.socket 2>&1
echo "Registered machines / imported images (expected empty if unused):"
ls /run/systemd/machine/ 2>/dev/null
ls /var/lib/machines/ 2>/dev/null || echo "(no read permission — run as root to actually check, or accept the lack of usage evidence)"

section "System extensions family (sysext/confext) — in use?"
echo "Why audit this: a mechanism to overlay /usr or /etc at runtime via a"
echo "mounted image (built for immutability, NixOS/Fedora Silverblue style)."
echo "If you don't use that model, the socket still exists and listens by default."
systemctl is-active systemd-sysext.socket 2>&1
ls -la /etc/extensions /var/lib/extensions 2>&1

section "Disk image/storage family (varlink) — in use?"
echo "Why audit this: exposes privileged disk operations (dissect an image,"
echo "mount) over varlink to whatever calls systemd-dissect/portablectl."
systemctl is-active systemd-storage-block.socket systemd-storage-fs.socket 2>&1
echo "If you don't use systemd-dissect/portablectl/system-image building, this is a mask candidate."

section "Networkless local SSH (systemd-ssh-generator, systemd >=256) — in use?"
echo "Why audit this: creates an AF_UNIX/AF_VSOCK socket that accepts SSH"
echo "authentication locally — meant for accessing containers/VMs without"
echo "needing a network, but it's generated UNCONDITIONALLY, even on machines"
echo "with no containers at all."
systemctl is-active sshd-unix-local.socket 2>&1
echo "Generated unconditionally on every boot since systemd 256, even with sshd.service disabled."
echo "If you don't use SSH via AF_UNIX/AF_VSOCK for local containers/VMs, this is a mask candidate."

section "Session autostart (.desktop -> systemd --user, via uwsm/wayland-session-xdg-autostart) — in use?"
echo "If the graphical session uses uwsm (or any session manager that ties"
echo "xdg-desktop-autostart.target to the session lifecycle), EVERY .desktop"
echo "in /etc/xdg/autostart and ~/.config/autostart becomes a 'systemctl --user'"
echo "unit on its own on every login -- including a malicious .desktop dropped"
echo "by something already running as you, with no cron job or .bashrc edit needed."
systemctl --user is-enabled xdg-desktop-autostart.target 2>&1
echo "Units currently generated from autostart (expected: only what you recognize):"
systemctl --user list-units 'app-*' --all --no-legend 2>/dev/null
echo "If you want NO .desktop to ever become a unit automatically (recommended if"
echo "you don't depend on session autostart for anything critical, e.g. gnome-keyring):"
echo "  systemctl --user mask xdg-desktop-autostart.target"

section "Desktop portals (xdg-desktop-portal and friends) — flatpak/snap in use?"
if command -v flatpak >/dev/null 2>&1; then
    echo "flatpak installed -- xdg-document-portal is likely genuinely in use, don't mask without checking."
else
    echo "flatpak not installed -- xdg-document-portal.service is a solid mask candidate (Flatpak/Snap sandbox specific)."
fi
systemctl --user is-enabled xdg-document-portal.service xdg-desktop-portal.service \
    xdg-desktop-portal-gtk.service xdg-desktop-portal-hyprland.service \
    xdg-permission-store.service 2>&1
echo "WARNING before masking the rest of the stack (xdg-desktop-portal/-gtk/-hyprland/permission-store):"
echo "check 'Required By' for every installed app -- native open/save file dialogs"
echo "in sandboxed Electron/GTK apps and screen sharing in browser video calls"
echo "depend on this. E.g.: pacman -Qi xdg-desktop-portal | grep 'Required By'"

section "NSS/user identity (userdbd) — do NOT mask without checking this first"
systemctl is-active systemd-userdbd.socket 2>&1
echo "'systemd' module referenced in NSS (if it appears below, it's used internally -- don't mask):"
grep systemd /etc/nsswitch.conf 2>&1

section "The same families exist duplicated in the --user instance (not privesc, but still surface)"
echo "The 'systemctl --user' instance runs its own generators and creates the"
echo "same sockets in parallel under /run/user/\$UID/systemd/... -- masking the"
echo "system-level version does NOT mask the --user copy. Risk difference: the"
echo "process on the other end here runs as YOU, not as root, and /run/user/\$UID"
echo "is 0700 (only the owner can access it) -- not privilege escalation, but"
echo "still unnecessary surface a malicious process already running as you could abuse."
echo "See docs/systemd-attack-surface-reduction.md for the full comparison table."
echo
systemctl --user list-sockets --no-pager --all 2>&1 | grep -iE "machined|importd|sysext|storage|ssh" || echo "(none of the tracked families present in the --user instance)"

section "Cross-check: masked in systemd == actually gone from the kernel?"
echo "systemctl can say 'masked' while the unit still left a socket alive (this"
echo "happened with machined in a real audit: mask without --now didn't stop"
echo "what was already active). The real proof is what the kernel shows in"
echo "'ss', not what systemd reports about itself. Cross-check both for every"
echo "unit in the family:"
echo
ss_output=$(ss -l 2>&1)
ss_status=$?
if [ "$ss_status" -ne 0 ]; then
    echo "ERROR: 'ss -l' failed (status $ss_status) -- the result below isn't reliable."
fi
for u in systemd-machined.socket systemd-importd.socket systemd-sysext.socket \
         systemd-storage-block.socket systemd-storage-fs.socket sshd-unix-local.socket; do
    state=$(systemctl show "$u" -p ActiveState --value 2>/dev/null)
    path=$(systemctl cat "$u" 2>/dev/null | grep -i '^ListenStream=' | tail -1 | cut -d= -f2-)
    if [ "$ss_status" -ne 0 ]; then
        live="UNDETERMINED (ss failed)"
    elif [ -z "$path" ]; then
        live="no ListenStream= (not a path socket, skip)"
    elif printf '%s\n' "$ss_output" | grep -qF "$path"; then
        live="STILL LISTENING in the kernel"
    else
        live="not found in ss"
    fi
    printf '%-32s systemctl=%-10s kernel(ss)=%s\n' "$u" "$state" "$live"
done
echo
echo "-- same check for the --user instance --"
for u in systemd-machined.socket systemd-importd.socket systemd-storage-fs.socket; do
    state=$(systemctl --user show "$u" -p ActiveState --value 2>/dev/null)
    path=$(systemctl --user cat "$u" 2>/dev/null | grep -i '^ListenStream=' | tail -1 | cut -d= -f2-)
    if [ "$ss_status" -ne 0 ]; then
        live="UNDETERMINED (ss failed)"
    elif [ -z "$path" ]; then
        live="no ListenStream= (not a path socket, skip)"
    elif printf '%s\n' "$ss_output" | grep -qF "$path"; then
        live="STILL LISTENING in the kernel"
    else
        live="not found in ss"
    fi
    printf '%-32s systemctl--user=%-10s kernel(ss)=%s\n' "$u" "$state" "$live"
done
echo
echo "If 'systemctl' says inactive/masked but 'kernel(ss)' says 'STILL LISTENING',"
echo "the mask didn't really take -- run: sudo systemctl mask --now <unit>"
echo "(or, for the --user instance, no sudo needed: systemctl --user mask --now <unit>)"
echo
echo "Note on false positives when reading 'ss' manually: session app sockets"
echo "(e.g. terminal, browser, status bar) also show up in 'ss -pl' and are"
echo "normal -- they belong to YOUR user (uid 1000) and live under /run/user/1000/"
echo "or in an abstract namespace ('@...'). What matters to audit is specifically"
echo "system sockets (root-owned, under /run/systemd/, /run/dbus/) that show up"
echo "in 'systemctl list-sockets' -- not any unix socket any app happens to open."

section "Done"
echo "For any item flagged 'mask candidate' with no proven usage:"
echo "  sudo systemctl mask --now <unit>"
echo "mask alone does NOT stop an already-active unit -- always use --now or"
echo "confirm 'Active: inactive (dead)' afterward, not just 'Loaded: masked'."
