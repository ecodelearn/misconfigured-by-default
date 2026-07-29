# SSH on cloud VPS: the config bug that makes you think you're protected when you aren't

*[Leia em português](./ssh-hardening-cloud-servers.md)*

Lessons consolidated from real SSH audits on self-managed cloud/VPS servers (Contabo, Hetzner, DigitalOcean, any provider that ships a base image + cloud-init). The central pattern that keeps recurring: **the main `sshd_config` file can be correct and the server can still be vulnerable anyway**, because of how OpenSSH resolves conflicting directives across files.

## The core lesson: `Include` + "first occurrence wins"

Most VPS images ship with a main `/etc/ssh/sshd_config` containing a line near the top:

```
Include /etc/ssh/sshd_config.d/*.conf
```

And it's common for that line to come **before** manually configured security directives further down in the same file. The detail that breaks this: OpenSSH applies the **first occurrence** of each directive found during parsing — not the last. See [`man sshd_config`](https://man.openbsd.org/sshd_config): *"For each keyword, the first obtained value will be used."*

Practical consequence: if a cloud-init-generated drop-in (typically `/etc/ssh/sshd_config.d/50-cloud-init.conf`) sets `PasswordAuthentication yes` and gets loaded by `Include` *before* a manual `PasswordAuthentication no` line in the main file, **cloud-init's `yes` wins** — silently. An administrator who edits the main file, runs `sshd -t` (which only validates syntax, not precedence conflicts), and assumes they're protected can be completely exposed with no error signal at all.

**How this goes unnoticed**: `grep PasswordAuthentication /etc/ssh/sshd_config` returns `no` — the file "says the right thing". The only reliable way to know what's *actually* in effect is to ask the daemon itself:

```sh
sshd -T | grep -iE "passwordauthentication|permitrootlogin"
```

`sshd -T` (test mode) prints the **effective** configuration, already resolved through the entire `Include` chain, exactly as the daemon interprets it. Never trust reading the main file alone.

## Fix: a drop-in that sorts before cloud-init

The more robust fix isn't editing cloud-init's file (a provider update can recreate it) or just reordering lines in the main file (fragile to future edits) — it's creating your own drop-in with a name that sorts **lexicographically before** cloud-init's file, using the same "first occurrence wins" rule in your favor:

```sh
# /etc/ssh/sshd_config.d/00-hardening.conf
PasswordAuthentication no
PermitRootLogin prohibit-password
AllowTcpForwarding no
PermitTunnel no
GatewayPorts no
```

`00-` sorts before `50-cloud-init.conf` in the `*.conf` glob, so these directives get read first and win. Apply carefully:

```sh
sshd -t                              # validate syntax before reloading
systemctl reload sshd                # reload, not restart — doesn't drop active sessions
sshd -T | grep -iE "passwordauthentication|permitrootlogin"   # confirm the effective config post-reload
```

**Always check**: `passwd -S root` — even with `PasswordAuthentication no` properly applied, a root account with a password set (`P` in the output) is residual risk via other paths (provider emergency console, a misconfigured local VPN).

## The less obvious vector: a reverse SSH tunnel doesn't show up as an "open port" anywhere

An easy scenario to overlook in a perimeter audit: if a client machine (or any automated process on it) runs `ssh -R <port>:localhost:22 root@server`, that opens an **outbound** connection — allowed by any default `allow outgoing` policy, and indistinguishable from a normal SSH login to an application firewall (the prompt shows process+IP+port, not the `-R`/`-L`/`-D` flags). Result: the remote server starts listening on a port that hands back access to the client machine's SSH. If the remote server is compromised, whoever is on it gets a path back to the client machine **without ever needing an `ALLOW IN` rule** — because nothing "came in" from the inbound firewall's point of view; it was traffic inside a session the client itself opened.

Closing that entire class, if forwarding/tunneling isn't deliberately used against that host:

```
AllowTcpForwarding no
PermitTunnel no
GatewayPorts no
```

This doesn't block normal login, `scp`, or `git` over SSH — it only refuses any `-L`/`-R`/`-D` request on the connection, no matter what the client asks for.

## Docker Swarm (or any daemon with a direct bind) vs UFW: the distinction that decides whether you're actually protected

`ss -tulnp` on a VPS running Docker Swarm often shows `dockerd` listening on `*:2377` (Swarm management API), `*:7946` (gossip, tcp+udp), and `*:4789` (VXLAN overlay, udp) — on **all interfaces**, not just localhost. This looks critical at first glance (an unauthenticated Swarm API = RCE if reachable), but the right answer depends on a distinction that's easy to get wrong:

- **A port published by a container via `docker run -p`** uses DNAT in netfilter's `PREROUTING`/`nat` chain, which is processed **before** the `INPUT` chain — where UFW installs its rules. Result: UFW can say `deny incoming` and the published port can still be reachable from outside anyway. This is the classic, well-documented ["Docker bypasses UFW"](https://github.com/chaifeng/ufw-docker) problem.
- **A direct bind by a process in the host's network namespace** (like `dockerd` itself binding Swarm's management ports) goes through the normal `INPUT` chain — and there, UFW's `deny incoming` **actually applies**.

The only way to know which case applies is to test real reachability from outside, not trust `ufw status`:

```sh
timeout 5 bash -c 'cat < /dev/null > /dev/tcp/<IP>/<port>' && echo "REACHABLE" || echo "blocked"
```

**Worth remembering for future audits**: this distinction (direct process bind vs. port published via `-p`/DNAT) is what decides whether UFW protects you or not. Publishing a new container port without checking this is the easiest way to leak something without noticing, even with UFW "active" and the right policy configured.

## Network-based access control (Tailscale/WireGuard `Match Address`) needs to cover the fallback path, not just the happy path

A common protection pattern: using `sshd_config`'s `Match Address` block to restrict `PermitRootLogin prohibit-password` to connections coming only from an overlay network (Tailscale, WireGuard):

```
Match Address 100.64.0.0/10,fd7a:115c:a1e0::/48
    PermitRootLogin prohibit-password
```

The catch: this only sets the value **inside** the `Match` block. Outside it — i.e. for any connection coming from the public internet, which is exactly the path you meant to block — the global directive applies. If that global directive is `PasswordAuthentication yes` (inherited from the same `Include`/cloud-init issue described above), the "only enters via the private network" intent never actually protected the public port. The only way to confirm this is to test live via the path that was supposed to be blocked — authenticate directly over the public IP, outside the overlay network — rather than assuming the existence of the `Match` block already implies effective protection.

## Egress: closing SSH doesn't close "the compromised VPS just connects out"

No `sshd_config` fix prevents any other process on the same VPS from opening outbound connections — a client SSH binary (or anything else) going out doesn't pass through the daemon you just hardened. Closing that side requires egress control equivalent to what you'd apply on a desktop (per-process/eBPF outbound allowlist), but that's **operationally riskier** to apply blindly on a VPS running production services — a poorly calibrated `deny outgoing` breaks real integrations (webhooks, external APIs, messaging gateways) without warning.

Two things help before any egress block:

1. **Static inventory first**: `docker inspect` on each container's environment variables, filtering for URL/host values (without exposing the keys themselves), gives an initial list of where the application talks to on purpose. But that's **not sufficient alone** — APIs whose endpoint is fixed in the provider's SDK (not configurable via env) don't show up in an env-var sweep.
2. **A real traffic observation window** (periodic `ss`/`conntrack`) before any allowlist — a `deny outgoing + allowlist` policy designed from static inventory alone tends to break real integrations on first use.

## The finding that outweighs any sshd setting: tool-using automation running as root

The highest-impact finding in this kind of audit is usually not an `sshd_config` directive — it's the architecture behind it. **Autonomous agents or automation pipelines with tool access (tool-use), processing untrusted external content (crawlers, webhooks, inbound messages), running with root privilege on an internet-exposed machine** is the worst-case prompt-injection surface: a single successful injection into any agent is already total machine compromise, with no privilege-escalation step required — because it already starts as root.

This isn't a vulnerability in a specific product — it's an architectural anti-pattern worth treating as top priority whenever it shows up in an audit:

- A dedicated non-root user per agent/automated process, never a shared root environment.
- Real sandboxing: a container with `--cap-drop=ALL` + `--security-opt=no-new-privileges`, or `DynamicUser=`/`ProtectSystem=strict`/`CapabilityBoundingSet=` if it's a direct systemd unit.
- Per-process egress control (not just per-host) — the same outbound-allowlist principle mentioned above, but applied per UID/cgroup, not just by destination IP.
- Segregated credentials/API keys per agent, not one shared root `.env` for everything running on the machine.

If you audit a machine and find this combination (tool-using automation + root + exposure to untrusted external content), treat it as the audit's critical finding, regardless of anything else on the list — everything else is defense-in-depth around a problem that's already sufficient on its own.

## Reusable checklist

- [ ] `sshd -T | grep -iE "passwordauthentication|permitrootlogin"` on every host — never trust just `grep`-ing the main file; `Include` can be overridden by a drop-in loaded earlier (first occurrence wins, not the last)
- [ ] `passwd -S root` — does the root account have a password set? Even with `PasswordAuthentication no`, that's residual risk (provider emergency console, local VPN, etc.)
- [ ] Test real external reachability (`timeout 5 bash -c 'cat < /dev/null > /dev/tcp/IP/PORT'` from outside) instead of trusting `ufw status`/`iptables -L` alone — the policy can be correct and something can still leak through another path (container DNAT, direct bind by another daemon)
- [ ] `sshd -T | grep -iE "allowtcpforwarding|permittunnel|gatewayports"` — if forwarding/tunneling isn't deliberately used against that host, lock down all three
- [ ] `docker ps --format '{{.Names}}: {{.Ports}}'` on every Docker host — any port with `0.0.0.0:X->Y` is a candidate to check for external reachability; distinguish a process's direct bind (respects UFW) from a port published via `-p`/DNAT (may not respect it)
- [ ] If a `Match Address`/overlay-network block restricts authentication — explicitly test the fallback path (outside the restricted network), don't assume the block covers everything
- [ ] Any autonomous agent/automated process with tool-use running as root on an exposed machine — treat as top mitigation priority, regardless of anything else on this list

## Sources

- [`man sshd_config`](https://man.openbsd.org/sshd_config) — `Include`, "first occurrence wins" rule, `PermitRootLogin` (`prohibit-password`/`without-password`), `AllowTcpForwarding`, `GatewayPorts`, `PermitTunnel`, `Match`
- [Docker Swarm — network ports used](https://docs.docker.com/engine/swarm/swarm-tutorial/#open-protocols-and-ports-between-the-hosts) — 2377/tcp (management), 7946/tcp+udp (gossip), 4789/udp (VXLAN overlay)
- [Docker and UFW — known bypass via DNAT](https://github.com/chaifeng/ufw-docker) — why a container's published port (`-p`) can bypass UFW's policy even with `deny incoming`, unlike a process's direct host bind
