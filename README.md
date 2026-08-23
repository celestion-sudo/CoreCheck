# VulnScanX

VulnScanX is a local, open-source Linux security scanner for ELF binaries, configuration files, source code, and host hardening. It uses only the Python standard library at runtime and produces console, JSON, HTML, and SARIF reports.

> Use only on systems and code you own or are authorized to assess. VulnScanX is an audit tool, not an exploitation framework.

## Quick start

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
vulnscanx --help
```

System packages: Python 3.8+ and `binutils` (`readelf`, `objdump`, and `strings`) for binary analysis. Optional host checks use Linux tools such as `sysctl`, `ss`, `find`, `iptables`, and `systemctl`.

## Usage

```bash
vulnscanx .
vulnscanx --engines source vulnscanx-test-sample.c
vulnscanx --engines binary /usr/bin/ssh
vulnscanx -f json -o results.json .
vulnscanx -f sarif -o results.sarif .
vulnscanx --system
vulnscanx --dependencies -f json -o dependency-results.json .
vulnscanx --dataflow vulnscanx-test-sample.c
vulnscanx --container .
vulnscanx --network --network-target 127.0.0.1 --ports 22,80,443
```

The process exits `0` when no high-severity finding exists, `1` when high findings exist, and `2` when critical findings exist. Logs go to stderr so report stdout can be piped safely.

## Engines

- **Binary:** ELF type, NX, PIE, RELRO, stack canaries, FORTIFY_SOURCE, RPATH/RUNPATH, dangerous symbols, embedded secrets, and SUID/SGID bits.
- **Configuration:** SSH, Nginx, Apache, database, environment, and common config files; weak settings, secrets, backups, and permissions.
- **Source:** Pattern-based checks across C/C++, Python, Go, Rust, JavaScript, PHP, and shell for dangerous APIs, injection risks, unsafe deserialization, weak cryptography, and secrets.
- **System:** Linux kernel hardening, critical file permissions, insecure listeners, firewall visibility, account configuration, sudo, and audit logging.
- **Dependency:** Parses `requirements.txt`, `package.json`, `go.mod`, and `Cargo.lock`, then optionally queries OSV for known vulnerabilities and CVE aliases. Dependency checks skip `.git`, virtual environments, vendored code, and build output.
- **Network:** Performs bounded TCP connect checks against an explicitly supplied host and port list. It does not exploit services, fingerprint beyond the port/service name, or scan remote hosts by default.
- **Container:** Reviews Dockerfiles and local Docker image metadata for root execution, floating tags, remote build scripts, remote `ADD`, and build-time secrets. It never starts a container.
- **Data flow:** Uses Python AST analysis and conservative C/C++ propagation to identify common untrusted input reaching execution and memory-sensitive sinks.

Findings include severity, evidence, remediation, CWE, CVSS metadata, and advisory references where available. Dependency database access is opt-in because it requires network access; without `--dependencies`, manifests are discovered but no external request is made. Static checks are deliberately conservative pattern checks and should be reviewed by an engineer.

## Development

```bash
make lint
make test
```

GitHub Actions validates the source scan and JSON/SARIF output. Contributions should include a regression test for new detection behavior. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
