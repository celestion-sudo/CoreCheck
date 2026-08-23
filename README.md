# CoreCheck

CoreCheck is a free Linux security scanner. It checks source code, programs, project dependencies, Docker files, and system settings.

Use it only on computers, networks, and code that you own or are allowed to test.

## Download

Open a terminal and run:

```bash
git clone https://github.com/celestion-sudo/CoreCheck.git
cd CoreCheck
```

CoreCheck needs Python 3.8 or newer. For binary checks, install `binutils`:

```bash
# Ubuntu or Debian
sudo apt install python3 binutils
```

You can run CoreCheck directly. An optional install adds the `vulnscanx` command:

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e .
```

## Quick start

Scan the current project:

```bash
python3 vulnscanx.py .
```

Scan the included intentionally unsafe sample:

```bash
python3 vulnscanx.py --engines source vulnscanx-test-sample.c
```

The sample is for testing the scanner. Do not use it as real application code.

## Common scans

```bash
# Source code
python3 vulnscanx.py --engines source ./my-project

# ELF binary security settings
python3 vulnscanx.py --engines binary /usr/bin/ssh

# Known dependency vulnerabilities and CVEs
python3 vulnscanx.py --dependencies ./my-project

# Linux system settings (usually needs sudo)
sudo python3 vulnscanx.py --system

# Dockerfile or local Docker image
python3 vulnscanx.py --container Dockerfile
python3 vulnscanx.py --container ubuntu:latest

# Tainted input reaching dangerous functions
python3 vulnscanx.py --dataflow ./my-project

# TCP ports on a host you are authorized to test
python3 vulnscanx.py --network --network-target 127.0.0.1 --ports 22,80,443
```

## Save a report

```bash
python3 vulnscanx.py -f json -o results.json .
python3 vulnscanx.py -f html -o results.html .
python3 vulnscanx.py -f sarif -o results.sarif .
```

JSON is useful for scripts, HTML is easy to read in a browser, and SARIF can be uploaded to GitHub Code Scanning. Logs go to the terminal while reports stay clean.

## What it checks

- **Source code:** C/C++, Python, Go, Rust, JavaScript, PHP, and shell patterns such as unsafe functions, command injection, weak cryptography, and hardcoded secrets.
- **Binaries:** NX, PIE, RELRO, stack canaries, FORTIFY_SOURCE, dangerous symbols, library paths, secrets, and SUID/SGID bits.
- **Dependencies:** `requirements.txt`, `package.json`, `go.mod`, and `Cargo.lock` through the OSV vulnerability database. Network access is used only with `--dependencies`.
- **Configuration:** SSH, Nginx, Apache, database, `.env`, YAML, JSON, and common configuration files.
- **Containers:** Dockerfile and local image settings such as root users, floating tags, remote scripts, and build secrets. Containers are never started.
- **System:** Linux kernel hardening, permissions, insecure services, firewall visibility, sudo, accounts, and audit logging.

Findings include severity, evidence, remediation, and available CWE, CVSS, and advisory references. Static checks are conservative and should be reviewed by a security engineer.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No high or critical findings |
| `1` | High-severity findings found |
| `2` | Critical findings found |

## Test the project

```bash
make lint
make test
```

GitHub Actions runs these checks automatically. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

## License

MIT. See [LICENSE](LICENSE).
