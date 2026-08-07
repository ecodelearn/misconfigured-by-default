# misconfigured-by-default

*[Leia em português](./README.md)*

Practical Linux/systemd hardening lessons, written from real audits and configuration mistakes fixed the hard way — not course theory, a record of "this looked secure and wasn't, here's why and how to verify it yourself." The point isn't "apply the patch and move on" — it's understanding *why* the problem exists, *how* to mitigate it without relying solely on waiting for an update, and *how* to audit a machine already in use to confirm it wasn't already a target before the fix.

Every finding here is generalized: machine names, IPs, domains, and any environment-specific identifier have been removed or replaced with generic examples. The value isn't "where it came from" — it's the technical pattern. The same class of mistake reappears on any VPS, any Linux desktop with a recent systemd, any Docker stack.

Written in both Portuguese and English (`*.en.md` alongside each main file); not every entry has both versions yet, but that's the goal.

## Index

| Topic | Component | Severity | Status |
|------|-----|------------|--------|
| CVE | [CVE-2026-4105](./CVE-2026-4105-systemd-machined/) — `systemd-machined` | CVSS 6.7 (Medium) | Mitigable via `mask --now` |

## Hardening lessons (not tied to a specific CVE)

- [`docs/systemd-attack-surface-reduction.md`](./docs/systemd-attack-surface-reduction.md) — generic, reusable methodology for mapping and reducing the attack surface of privileged IPC daemons enabled by default in systemd, including how to cross-reference known CVEs via `arch-audit`.
- [`docs/init-system-alternatives.md`](./docs/init-system-alternatives.md) — evaluation of when switching init systems (systemd → runit/dinit/OpenRC) actually reduces this risk class, and when it's just swapping vendors with no real gain.
- [`docs/ssh-hardening-cloud-servers.en.md`](./docs/ssh-hardening-cloud-servers.en.md) / [Português](./docs/ssh-hardening-cloud-servers.md) — the `sshd_config` `Include` precedence bug that makes a server look protected when it isn't, the reverse-SSH-tunnel vector, the Docker Swarm vs UFW gotcha, and why tool-using automation running as root is the worst possible finding in this kind of audit.

## Configuration audits (not CVEs — "it was installed, but was it actually working?")

- [`audits/firewall-application-control/README.en.md`](./audits/firewall-application-control/README.en.md) ([Português](./audits/firewall-application-control/)) — an application firewall running in "allow everything" mode by default config, a fixed-capacity BPF map causing a crash loop when loading a large blocklist, UFW accepting mDNS/SSDP by its own template default, the race between an external script and the daemon's own live-reload when writing a rule straight to its file, and a custom enforcement daemon dying silently (no crash-loop) on the suspend/resume cycle by conflating a spurious kernel-freezer `EINTR` with the real shutdown signal.
- [`audits/desktop-surface-review/README.en.md`](./audits/desktop-surface-review/README.en.md) ([Português](./audits/desktop-surface-review/)) — ten places attack surface hides on a modern Linux desktop: autostart silently becoming a systemd unit, a local SSH socket active even with the service disabled, tracing an orphaned process via the journal, GPU isolation, direct kernel-level verification of eBPF/LSM hooks.
- [`audits/enforcement-drift-detection/README.en.md`](./audits/enforcement-drift-detection/README.en.md) ([Português](./audits/enforcement-drift-detection/)) — the question that comes after fixing everything: how do you know, months later, that it's still fixed? Drift risk tracks **where** a mitigation is stored (package-owned files revert, your own files survive), why indeterminate must never collapse into OK, the differential test that actually proves enforcement, six traps that only surface when running against real machine state, and a third way to regress: incident remediation that fixes only the symptom and leaves the rest of the documented baseline unwatched.

## Architecture studies

- [`research/kubearmor-bpf-lsm/`](./research/kubearmor-bpf-lsm/) — a guided read of [KubeArmor](https://github.com/kubearmor/kubearmor)'s real BPF-LSM enforcement, referencing the exact source commit read.

## Reusable scripts

- [`scripts/systemd-surface-audit.en.sh`](./scripts/systemd-surface-audit.en.sh) ([Português](./scripts/systemd-surface-audit.sh), + `.service`/`.timer`) — read-only audit of systemd's IPC daemon surface, schedulable via `systemctl --user`. Commented to explain the "why" of each check, not just the command.
- [`scripts/update-net-guard-blocklist.en.sh`](./scripts/update-net-guard-blocklist.en.sh) ([Português](./scripts/update-net-guard-blocklist.sh)) — generates a blocklist from the Spamhaus DROP list while respecting a capacity cap (see the crash-loop lesson in [`audits/firewall-application-control/`](./audits/firewall-application-control/)).
- [`CVE-2026-4105-systemd-machined/audit-checklist.en.sh`](./CVE-2026-4105-systemd-machined/audit-checklist.en.sh) ([Português](./CVE-2026-4105-systemd-machined/audit-checklist.sh)) — post-fact audit checklist, with an inline note on what a normal vs. suspicious result looks like in each section.

## General methodology

1. **What the problem is** — technical description, vector, primary sources.
2. **Why it matters here** — not every finding is urgent; the analysis covers whether the component is actually in use.
3. **Mitigation** — reproducible commands, preferring to remove the attack surface over relying solely on waiting for a patch.
4. **Post-fact audit** — how to verify, using what's already available on the system, whether the flaw was exploited before the fix.

## Disclaimer

This repository is for educational and defensive hardening purposes. Examples have been generalized from real audits; no machine-, network-, or organization-specific identifier (hostname, IP, domain, internal service name) appears in any file — where a lesson needed a concrete example, an illustrative scenario was used, not a real identifiable environment.
