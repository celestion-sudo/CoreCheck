# 🔒 VulnScanX

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Linux](https://img.shields.io/badge/platform-linux-lightgrey.svg)](https://www.kernel.org/)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0-green.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

**VulnScanX** is a powerful, open-source vulnerability scanner for Linux systems. It performs deep analysis of binaries, configurations, source code, and system settings to identify security flaws with detailed remediation guidance.

## 🚀 Features

- **🔍 Multi-Engine Scanning**
  - **Binary Security**: ELF hardening analysis (NX, PIE, RELRO, stack canaries, FORTIFY_SOURCE)
  - **Configuration Security**: SSH, Nginx, Apache, database, and general config analysis
  - **Source Code Analysis**: Static analysis for C/C++, Python, Go, Rust, JavaScript, PHP, Shell
  - **System Security**: Kernel hardening, file permissions, services, user security

- **🎯 Deep Vulnerability Analysis**
  - CWE classification for all findings
  - CVSS scoring where applicable
  - Detailed evidence and remediation steps
  - Severity-based prioritization (CRITICAL → INFO)

- **📊 Multiple Report Formats**
  - **Console**: Colored terminal output with severity highlighting
  - **JSON**: Machine-readable for automation and integration
  - **HTML**: Beautiful, self-contained report with visualizations
  - **SARIF**: Native CI/CD integration (GitHub Advanced Security, GitLab)

- **⚡ Performance**
  - Parallel-capable architecture
  - Efficient pattern matching
  - Configurable engine selection

## 📦 Installation

### Prerequisites

```bash
# Debian/Ubuntu
sudo apt-get install binutils python3 python3-pip

# RHEL/CentOS/Fedora
sudo dnf install binutils python3 python3-pip

# Arch
sudo pacman -S binutils python python-pip
```

### From Source

```bash
# Clone the repository
git clone https://github.com/yourusername/vulnscanx.git
cd vulnscanx

# Install (optional - can run directly)
chmod +x vulnscanx.py
sudo ln -s $(pwd)/vulnscanx.py /usr/local/bin/vulnscanx
```

## 🛠️ Usage

### Basic Scanning

```bash
# Scan a binary for security hardening issues
vulnscanx /usr/bin/ssh

# Scan a configuration directory
vulnscanx /etc/ssh/

# Scan source code
vulnscanx /home/user/myproject/

# Run system security audit
vulnscanx --system
```

### Advanced Usage

```bash
# Use specific engines only
vulnscanx --engines binary,config /usr/bin/nginx

# Generate HTML report
vulnscanx -f html -o report.html /etc/

# Generate SARIF for CI/CD
vulnscanx -f sarif -o results.sarif /app/

# Quiet mode (errors only)
vulnscanx -q /usr/bin/

# Verbose debugging
vulnscanx -v /usr/bin/ls
```

### CI/CD Integration

#### GitHub Actions

```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run VulnScanX
        run: |
          python3 vulnscanx.py -f sarif -o vulnscanx.sarif .
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vulnscanx.sarif
```

#### GitLab CI

```yaml
security-scan:
  script:
    - python3 vulnscanx.py -f sarif -o gl-sast-report.json .
  artifacts:
    reports:
      sast: gl-sast-report.json
```

## 📋 What VulnScanX Detects

### Binary Security
| Check | Description | Severity |
|-------|-------------|----------|
| NX (No-Execute) | Stack/heap execution protection | HIGH |
| PIE | Position Independent Executable | MEDIUM |
| RELRO | Relocation Read-Only | HIGH |
| Stack Canary | Stack buffer overflow detection | HIGH |
| FORTIFY_SOURCE | Buffer overflow protection | MEDIUM |
| Dangerous Functions | gets(), strcpy(), system(), etc. | HIGH |
| Hardcoded Secrets | Passwords, keys in strings | CRITICAL |
| SUID/SGID | Privilege escalation risks | MEDIUM |

### Configuration Security
| Check | Description | Severity |
|-------|-------------|----------|
| SSH Root Login | Direct root access via SSH | CRITICAL |
| Password Authentication | Brute-force vulnerable | HIGH |
| Empty Passwords | Unauthenticated access | CRITICAL |
| Weak TLS | Deprecated protocols | HIGH |
| Hardcoded Credentials | Secrets in config files | CRITICAL |
| World-Writable Configs | Any user can modify | CRITICAL |
| Debug Mode | Information disclosure | HIGH |

### Source Code Analysis
| Language | Checks |
|----------|--------|
| C/C++ | gets(), strcpy(), system(), buffer overflows, missing checks |
| Python | eval(), exec(), pickle, subprocess shell, unsafe YAML |
| Go | Command injection, unsafe package, weak random |
| Rust | unsafe blocks, transmute, unwrap() misuse |
| JavaScript | eval(), innerHTML XSS, document.write() |
| PHP | eval(), include injection, SQL injection, XSS |
| Shell | eval, command substitution, insecure curl/wget |

### System Security
| Check | Description |
|-------|-------------|
| Kernel Hardening | ASLR, kptr_restrict, ptrace_scope, syncookies |
| File Permissions | /etc/shadow, /tmp sticky bit, world-writable files |
| Insecure Services | telnet, ftp, rsh detection |
| Network Security | Firewall status, IP forwarding |
| User Security | Empty passwords, passwordless sudo |
| Audit Logging | auditd status check |

## 📊 Report Examples

### Console Output
```
================================================================================
                    VULNSCANX SECURITY SCAN REPORT
================================================================================
Scan Time: 2024-01-15 10:30:45
Total Vulnerabilities: 12

----------------------------------------
SEVERITY SUMMARY
----------------------------------------
  CRITICAL  :    2
  HIGH      :    4
  MEDIUM    :    3
  LOW       :    2
  INFO      :    1

--------------------------------------------------------------------------------
CATEGORY: Binary Hardening (5 findings)
--------------------------------------------------------------------------------

[CRITICAL] BIN-012: Sensitive Information in Binary
  File: /usr/bin/custom-app
  CWE: CWE-798
  Description: Hardcoded password detected...
  Evidence: Pattern match: password=secret123...
  Remediation: Remove hardcoded secrets; load from environment...
```

### HTML Report
Generates a beautiful, self-contained HTML file with:
- Severity summary cards
- Sortable vulnerability table
- Detailed finding cards with evidence
- CWE and CVSS references

## 🔧 Architecture

```
VulnScanX
├── ScanEngine (base)
│   ├── BinarySecurityScanner
│   │   ├── readelf analysis
│   │   ├── string scanning
│   │   └── permission checks
│   ├── ConfigurationScanner
│   │   ├── SSH config analysis
│   │   ├── Web server configs
│   │   └── General config patterns
│   ├── SourceCodeScanner
│   │   ├── C/C++ patterns
│   │   ├── Python patterns
│   │   ├── Go/Rust patterns
│   │   └── Secret detection
│   └── SystemSecurityScanner
│       ├── Kernel parameters
│       ├── File permissions
│       └── Service audit
└── ReportGenerator
    ├── Console (colored)
    ├── JSON (API/Automation)
    ├── HTML (Visual)
    └── SARIF (CI/CD)
```

## 🤝 Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Adding New Checks

1. Add patterns to the appropriate scanner in `vulnscanx.py`
2. Include CWE ID and CVSS score where applicable
3. Provide clear remediation guidance
4. Test with sample files

## 📜 License

MIT License - see [LICENSE](LICENSE) file.

## 🙏 Acknowledgments

- Inspired by tools like checksec, lynis, and bandit
- CWE taxonomy by MITRE
- SARIF specification by OASIS

## 🔗 Links

- [Repository](https://github.com/yourusername/vulnscanx)
- [Issues](https://github.com/yourusername/vulnscanx/issues)
- [Releases](https://github.com/yourusername/vulnscanx/releases)

---

**⚠️ Disclaimer**: VulnScanX is a security research tool. Always ensure you have authorization before scanning systems you don't own.