# Firewall + per-application egress control: 7 ways to be "protected" and not be

*[Leia em português](./README.md)*

Checklist derived from a real audit of a desktop Linux firewall/egress-control stack — UFW (perimeter), an application-layer firewall with interactive prompts (OpenSnitch-class), and a custom eBPF/LSM enforcement daemon. The central lesson repeats across all seven findings: **"the service is running" is not the same as "the service is blocking anything"**. This applies to any equivalent combination (e.g. `nftables` + Portmaster/Little Snitch/OpenSnitch + a custom eBPF LSM).

## Finding 1 (critical): application firewall running in "allow everything" mode

The daemon's config (`/etc/opensnitchd/default-config.json` in the audited case) had:

```json
"DefaultAction": "allow",
"InterceptUnknown": false,
```

With the saved-rules directory **empty** (zero rules). Result: the daemon was active, monitoring via eBPF, logging everything — but **never blocking or prompting anything**. Any new process connected freely. This defeats the entire point of an application firewall (explicit allow-list, deny by default what hasn't been decided).

**Why this goes unnoticed**: the daemon shows `active (running)` in `systemctl status`, has traffic logs, has a working GUI — every signal of "it's working" except the one that actually matters (`DefaultAction`). Distro packages and installers sometimes ship the more permissive default, assuming the user will flip it to "deny" during initial setup — which doesn't happen if nobody checks the config file directly.

**Fix**: `DefaultAction: "deny"`, `InterceptUnknown: true`, restart the daemon. Test live (don't trust the written config alone): trigger a new connection and confirm in the log that it landed in `deny`.

**Expected side effect, not a bug**: with zero pre-existing rules, the first minutes of normal use generate a lot of decision popups — every application that never had a connection decided before will prompt once. Rules with "once" duration (the common default) don't persist — if nobody answers the popup in time, the connection falls to `DefaultAction` (deny), but nothing gets saved permanently; the next attempt prompts again.

### Sub-finding: automation tools (CLI) need a permanent rule

Without a saved rule, CLI calls made by automation (cron, an agent, a script with no human to click the popup) hit `deny` on every new connection. Fixed with permanent-duration rules for the specific binaries used by automation:

```json
{
  "action": "allow",
  "duration": "always",
  "operator": { "type": "simple", "operand": "process.path", "data": "/usr/bin/git", "sensitive": false }
}
```

Rule format confirmed against the [official OpenSnitch Rules wiki](https://github.com/evilsocket/opensnitch/wiki/Rules) before applying — always worth checking the real project's docs instead of assuming a format by analogy with another tool.

## Finding 2: missing "friendly network names" file

An optional file that gives readable names to IP ranges in prompts/logs (instead of showing the raw IP) didn't exist — result: a log warning and less readable prompts. Format confirmed against the project's actual default file ([`daemon/data/network_aliases.json`](https://github.com/evilsocket/opensnitch/blob/master/daemon/data/network_aliases.json)):

```json
{ "AliasName": ["cidr1", "cidr2", ...] }
```

Recreated with the project's own defaults (LAN, MULTICAST) plus the specific ranges relevant to the user's environment — especially useful once `deny` is actually enforced, since your own legitimate servers/services start showing up frequently in the logs and having a name instead of a raw IP helps you recognize what's expected at a glance.

## Finding 3: UFW — nothing to fix, but worth recording as a confirmed baseline

"Known attacker port" rules (NTP, SMTP, NetBIOS, SMB, NetBus, SubSeven, BackOrifice, MSSQL, RDP, VNC, IRC, Metasploit) confirmed present for both IPv4 and IPv6, default policy `deny incoming / allow outgoing`, no unexpected `ALLOW IN` rule. Kernel log (`journalctl -k --grep "UFW BLOCK"`) reviewed: over a thousand entries, **100% normal local traffic** (the local network's own gateway and `fe80::/10` neighbors doing discovery/broadcast) — zero sign of an external attacker.

**Methodology lesson**: the volume of a block log alone says nothing about risk. You have to look at the *origin* of each entry (local network vs. internet) before deciding whether anything deserves investigation.

## Finding 4 (real incident during the fix): custom BPF enforcement map has fixed capacity

When trying to load a large blocklist — in this case the [Spamhaus DROP list](https://www.spamhaus.org/drop/drop.txt) (~1700 CIDR blocks, a curated list of hijacked/organized-crime netblocks) — into a custom eBPF enforcement daemon:

```
net_guard[...]: failed to update blocklist for <block>: No space left on device
```

Always at the same point in the file (around entry ~1026). **Worse than "ignore the rest"**: the process treated this as a fatal error and **exited**; the service manager restarted it (`Restart=on-failure`), the process tried to load the whole file again, failed at the exact same point, exited again — an infinite crash loop (`activating (auto-restart)` forever, never reaching `active (running)`).

**Real risk**: during the loop, enforcement isn't stable — you can't assume it's reliably active in that state, even if older hooks appear to survive between attempts. Confirmed via `bpftool prog list`: an independent hook (loaded before blocklist parsing) never dropped, but the hook that depends on the blocklist only returned to a clean state (new program id, new load timestamp) after the fix.

**Fix**: trim the list to a comfortable margin below the observed limit (BPF map capacity, `max_entries`, is fixed at compile time). Confirmed stable: restart counter at zero, log ending in a normal state, hook with a fresh timestamp matching the successful restart.

**Lesson for any custom tool that loads external data into a BPF map**: map capacity is usually fixed at compile time, and failing to hit the limit can mean a **total process crash**, not graceful degradation (e.g. log and skip the excess entry). Before feeding it a large external list, test the actual size the map can hold — don't assume "more data" is always safe just because the file format is correct. See [`scripts/update-net-guard-blocklist.sh`](../../scripts/update-net-guard-blocklist.sh) in this repo for an example script that deliberately caps the total entry count.

## Finding 5: UFW accepted inbound mDNS/SSDP by its own template default

`/etc/ufw/before.rules` (and its IPv6 counterpart, `before6.rules`) has, by **UFW's own default** — not something a user typically adds — fixed rules that accept multicast traffic regardless of the configured policy:

```
-A ufw-before-input -p udp -d 224.0.0.251 --dport 5353 -j ACCEPT   # mDNS
-A ufw-before-input -p udp -d 239.255.255.250 --dport 1900 -j ACCEPT  # SSDP/UPnP
```

If the service that would answer on these ports (e.g. `avahi-daemon`) is already disabled, nothing responds today — but the port stayed accepted in the firewall, relying only on the absence of a listener to stay undiscoverable. That's fragile: anything that re-enables a listener on those ports in the future inherits the already-open port, without going through an explicit decision. Commenting out the four lines (IPv4 + IPv6) directly in the template files and reloading the firewall makes the block explicit, no longer dependent on "nothing is listening".

## Finding 6: writing straight to the daemon's rule file races its own live-reload

Tools in this class often watch their own saved-rules directory and reload on any detected change — including rewriting the file themselves (delete+recreate) as part of internal normalization. An external script that only does an atomic file replace (`mv`) followed by a permission fix (`chmod`) can collide with that rewrite: the `chmod` lands exactly in the window where the daemon deleted the file to recreate it, and fails with "file not found" — even though the preceding `mv` returned success seconds earlier.

**How to confirm it's the daemon, not a bug in your own script**: compare the number and type of filesystem events produced by an isolated, identical operation (same source, same destination, overwriting an existing file, same filesystem) against the events seen during the real operation, using `inotifywait` on the rules directory:

```bash
inotifywait -m -e create,delete,modify,attrib,moved_to,moved_from \
  --format '%T %e %w%f' --timefmt '%H:%M:%S' /path/to/rules/directory/
```

A plain `mv` that overwrites an existing file on the same filesystem produces **`MOVED_TO` + `ATTRIB`** (2 events) — never separate `DELETE`/`CREATE`, because it's a single atomic `rename()` syscall. If the real operation produces extra events of the form `DELETE`→`CREATE`→`MODIFY`→`ATTRIB` (repeated, in the same instant), that's a sign another process is reacting to the change and rewriting the file on its own.

**Why this is treacherous to diagnose**: the symptom looks like an intermittent permission bug or random file corruption — the script fails on different runs, sometimes cleanly. Without the control test above, it's easy to spend time reviewing your own script's logic (which is correct) instead of suspecting the daemon.

**Mitigation**: tolerate the race with a short, bounded retry (retry the operation for up to a second, in 100-200ms steps) before declaring failure — in practice the daemon finishes rewriting almost instantly and preserves the content. The safer alternative, when the operation isn't urgent, is to stop the daemon, edit the file, and restart it — eliminating the race entirely.

## Finding 7 (real incident, months after Finding 4): the process died silently on suspend/resume, with no crash-loop to warn about it

Months after closing Finding 4, the same eBPF enforcement daemon showed up `inactive (dead)` — no error line, no crash-loop, `NRestarts=0`. What caught it was a periodic enforcement-drift monitor (see [`audits/enforcement-drift-detection/`](../enforcement-drift-detection/)), not an alarm from the service itself.

The daemon's main loop, in C, looked like this:

```c
while (!exiting) {                      /* exiting only becomes 1 inside the SIGINT/SIGTERM handler */
    err = ring_buffer__poll(rb, 100);   /* uses epoll_wait() under the hood */
    if (err == -EINTR) {
        err = 0;
        break;                          /* treats ANY EINTR as a request to exit */
    }
    ...
}
```

**The root cause isn't the signal the process actually handles — it's what `epoll_wait()` does with any signal.** `epoll_wait()` returns `-EINTR` whenever *any* signal delivery interrupts the blocked call, regardless of whether a real handler is installed for that specific signal. The kernel's internal freezer mechanism, used to freeze userspace processes during the suspend/resume cycle (`Freezing user space processes` / `Restarting tasks` in the kernel log), goes through that same path. The code above never distinguished "I received the signal I actually handle" from "a blocked call was interrupted for some reason" — it treated both as "time to exit", and exited with `exit(0)`.

**Why this never turns into a crash-loop (and why it's harder to catch than Finding 4)**: `exit(0)` is success from the service manager's point of view. `Restart=on-failure` only reacts to a non-zero exit code or death by signal — a "clean" exit doesn't count as failure, so the process just stays down, with no automatic restart, no growing restart counter, none of the clues Finding 4 left behind (a permanent `activating (auto-restart)`). The end state — `inactive (dead)`, `NRestarts=0`, log ending with no error message — is indistinguishable from someone deliberately running `systemctl stop`.

**Confirmation that it's a race, not a guaranteed death on every suspend**: cross-referencing the kernel's suspend/resume history against the service's own history, the drops landed at the exact second of `Waking up from system sleep state S3` — but not every suspend cycle killed the process. That's expected of a race: `epoll_wait()` is only actually blocked (and therefore vulnerable to being interrupted) for a fraction of the time — the rest of the time either there's no call in flight, or the return lands outside the freeze window. A daemon that sleeps longer inside the poll call (a bigger timeout, or rarer traffic leaving `poll` parked longer) would have a *larger* exposure window, not a smaller one.

**Fix**: distinguish the two cases. Only the flag set by the real signal handler should decide whether the loop ends; `EINTR` on its own is "try again":

```c
if (err == -EINTR) {
    err = 0;
    continue;   /* let while (!exiting) decide — don't exit on your own */
}
```

**Lesson for any daemon with a manual poll/epoll loop, especially an enforcement daemon that needs to stay up all the time**: `EINTR` means "a blocked system call was interrupted by a signal", never "the signal you're waiting for arrived". It's easy to conflate the two when the only testing is `kill -TERM` by hand — a test `SIGTERM` always lands on the same branch that a "real" `EINTR` would take, so the bug stays invisible through any manual test and only shows up months later, on a system event nobody thought to test (suspend/resume, an NTP timezone jump, a profiling tool's `ptrace`, anything that delivers a signal to the process). Treat `EINTR` as "retry the call", and decide "time to exit" only from your own flag, one that only the handler for the signal you actually care about can set. And, as a separate safety net — not a substitute for the fix — `Restart=on-failure` has a structural blind spot for this class of bug: if the daemon should never terminate on its own outside of receiving a real shutdown signal, `Restart=always` closes that blind spot for free (it restarts even on an unexpected "successful" exit).

## Reusable checklist

- [ ] `ufw status verbose` — correct default policy, no unexpected `ALLOW IN`
- [ ] `journalctl -k --grep "UFW BLOCK"` — are the blocks actually external, or just local-network noise?
- [ ] `grep -n "5353\|1900" /etc/ufw/before*.rules` — mDNS/SSDP commented out if you don't use network discovery (accepted by UFW's own template default, regardless of configured policy)
- [ ] Application firewall config — is `DefaultAction`/equivalent set to "deny" (not "allow")? Is intercept-unknown enabled?
- [ ] Are there permanent rules for automation tools that run with no human to click the popup?
- [ ] Does the network-aliases file exist and match your environment's known ranges?
- [ ] `bpftool prog list | grep -A1 <hook-name>` (or equivalent for any custom BPF-LSM enforcement) — hooks active, load timestamp recent/consistent with boot or last expected restart, no sign of a crash loop
- [ ] `systemctl show <unit> -p NRestarts` for any custom enforcement daemon — a high or growing counter is a crash-loop signal even when `systemctl status` looks fine in a single snapshot
- [ ] Have scripts that write rule files directly (outside the daemon's API/GUI) been tested against its live-reload behavior — race-tolerant retry, or daemon stopped during the edit?
- [ ] Does any custom daemon's poll/epoll loop distinguish `EINTR` from the signal it actually handles (`continue`, not `break`/`exit`), or does any signal — including the kernel freezer on suspend/resume — bring the process down silently?
- [ ] For that same daemon, is `Restart=` set to `always`, not just `on-failure`? A clean exit (`exit(0)`) isn't a failure from systemd's point of view, and this class of bug produces no crash-loop or restart counter to warn you.

## Sources

- [OpenSnitch Wiki — Configurations](https://github.com/evilsocket/opensnitch/wiki/Configurations)
- [OpenSnitch Wiki — Rules](https://github.com/evilsocket/opensnitch/wiki/Rules)
- [`daemon/data/network_aliases.json` — official format](https://github.com/evilsocket/opensnitch/blob/master/daemon/data/network_aliases.json)
- [Spamhaus DROP List](https://www.spamhaus.org/drop/drop.txt) / [Spamhaus DROP FAQ](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/)
- [`epoll_wait(2)` — `EINTR` section](https://man7.org/linux/man-pages/man2/epoll_wait.2.html)
- [Kernel docs — Freezing of Tasks](https://www.kernel.org/doc/html/latest/power/freezing-of-tasks.html)
- [`systemd.service` — `Restart=` semantics](https://www.freedesktop.org/software/systemd/man/systemd.service.html#Restart=)
