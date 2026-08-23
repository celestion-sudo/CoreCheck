#!/usr/bin/env python3
"""
VulnScanX - Advanced Linux Vulnerability Scanner
================================================
A powerful, open-source vulnerability scanner for Linux systems.
Performs deep analysis of binaries, configurations, and system components
to identify security flaws with detailed remediation guidance.

Author: Your Name
License: MIT
Repository: https://github.com/yourusername/vulnscanx
"""

import os
import sys
import re
import json
import html
import ast
import hashlib
import subprocess
import argparse
import logging
import stat
import socket
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, asdict
from enum import Enum
import tempfile
import shutil
import urllib.error
import urllib.request

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.StreamHandler(sys.stderr)
    ]
)
logger = logging.getLogger('VulnScanX')


class Severity(Enum):
    """Vulnerability severity levels"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def color(self) -> str:
        colors = {
            Severity.CRITICAL: "\033[91m",  # Red
            Severity.HIGH: "\033[38;5;208m",  # Orange
            Severity.MEDIUM: "\033[93m",  # Yellow
            Severity.LOW: "\033[94m",  # Blue
            Severity.INFO: "\033[96m",  # Cyan
        }
        return colors.get(self, "\033[0m")


@dataclass
class Vulnerability:
    """Represents a discovered vulnerability"""
    id: str
    title: str
    description: str
    severity: Severity
    category: str
    file_path: Optional[str]
    line_number: Optional[int]
    evidence: str
    remediation: str
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    references: List[str] = None

    def __post_init__(self):
        if self.references is None:
            self.references = []

    def to_dict(self) -> Dict:
        return {
            **asdict(self),
            'severity': self.severity.value,
            'timestamp': datetime.now().isoformat()
        }


class ScanEngine:
    """Base class for scan engines"""
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
        self.vulnerabilities: List[Vulnerability] = []

    def scan(self, target: str) -> List[Vulnerability]:
        raise NotImplementedError

    def reset(self):
        self.vulnerabilities = []


class BinarySecurityScanner(ScanEngine):
    """Scans ELF binaries for security issues"""
    
    def __init__(self):
        super().__init__(
            "Binary Security",
            "Analyzes ELF binaries for security hardening features and vulnerabilities"
        )
        self.checks = {
            'NX': self._check_nx,
            'PIE': self._check_pie,
            'RELRO': self._check_relro,
            'Canary': self._check_stack_canary,
            'FORTIFY_SOURCE': self._check_fortify,
            'RPATH': self._check_rpath,
            'RUNPATH': self._check_runpath,
            'Symbols': self._check_symbols,
            'Stripped': self._check_stripped,
        }

    def scan(self, target: str) -> List[Vulnerability]:
        self.reset()
        
        if not os.path.isfile(target):
            return self.vulnerabilities

        # Check if it's an ELF file
        try:
            with open(target, 'rb') as f:
                magic = f.read(4)
                if magic != b'\x7fELF':
                    return self.vulnerabilities
        except Exception:
            return self.vulnerabilities

        logger.info(f"Scanning binary: {target}")

        for check_name, check_func in self.checks.items():
            try:
                check_func(target)
            except Exception as e:
                logger.debug(f"Check {check_name} failed: {e}")

        # Check for known vulnerable patterns
        self._scan_for_vulnerable_functions(target)
        self._check_setuid_setgid(target)

        return self.vulnerabilities

    def _run_readelf(self, target: str, args: List[str]) -> str:
        """Run readelf command"""
        try:
            result = subprocess.run(
                ['readelf'] + args + [target],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.stdout + result.stderr
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return ""

    def _check_nx(self, target: str):
        """Check for NX (No-Execute) bit support"""
        output = self._run_readelf(target, ['-l'])
        if 'GNU_STACK' not in output:
            self.vulnerabilities.append(Vulnerability(
                id="BIN-001",
                title="Missing NX Stack Protection",
                description="The binary does not have NX (No-Execute) protection enabled. "
                           "This allows execution of code on the stack, making stack buffer "
                           "overflow exploits easier to execute.",
                severity=Severity.HIGH,
                category="Binary Hardening",
                file_path=target,
                line_number=None,
                evidence="GNU_STACK program header missing or RWE permissions",
                remediation="Compile with: gcc -Wl,-z,noexecstack or use -z noexecstack linker flag",
                cvss_score=7.5,
                cwe_id="CWE-94"
            ))
        elif 'RWE' in output.split('GNU_STACK')[1].split('\n')[0] if 'GNU_STACK' in output else False:
            self.vulnerabilities.append(Vulnerability(
                id="BIN-002",
                title="Executable Stack Enabled",
                description="The binary has an executable stack (GNU_STACK with RWE permissions). "
                           "This is a security risk as it allows code execution on the stack.",
                severity=Severity.HIGH,
                category="Binary Hardening",
                file_path=target,
                line_number=None,
                evidence="GNU_STACK has Read-Write-Execute permissions",
                remediation="Compile with: gcc -Wl,-z,noexecstack",
                cvss_score=7.5,
                cwe_id="CWE-94"
            ))

    def _check_pie(self, target: str):
        """Check for Position Independent Executable"""
        output = self._run_readelf(target, ['-h'])
        if 'Type:' in output:
            type_line = [l for l in output.split('\n') if 'Type:' in l]
            if type_line and 'DYN' not in type_line[0]:
                self.vulnerabilities.append(Vulnerability(
                    id="BIN-003",
                    title="PIE (Position Independent Executable) Not Enabled",
                    description="The binary is not position-independent. Without PIE, the binary "
                               "is loaded at fixed memory addresses, making it easier for attackers "
                               "to exploit memory corruption vulnerabilities using ROP/JOP attacks.",
                    severity=Severity.MEDIUM,
                    category="Binary Hardening",
                    file_path=target,
                    line_number=None,
                    evidence=f"ELF Type: {type_line[0].strip() if type_line else 'Not DYN'}",
                    remediation="Compile with: gcc -fPIE -pie",
                    cvss_score=5.3,
                    cwe_id="CWE-119"
                ))

    def _check_relro(self, target: str):
        """Check for RELRO (Relocation Read-Only)"""
        output = self._run_readelf(target, ['-d'])
        dynamic = self._run_readelf(target, ['-l'])
        
        has_relro = 'BIND_NOW' in output or 'GNU_RELRO' in dynamic
        full_relro = 'GNU_RELRO' in dynamic and 'BIND_NOW' in output
        
        if not has_relro:
            self.vulnerabilities.append(Vulnerability(
                id="BIN-004",
                title="No RELRO Protection",
                description="RELRO (RELocation Read-Only) is not enabled. Without RELRO, the GOT "
                           "(Global Offset Table) is writable, allowing attackers to overwrite "
                           "function pointers and redirect execution.",
                severity=Severity.HIGH,
                category="Binary Hardening",
                file_path=target,
                line_number=None,
                evidence="No BIND_NOW or GNU_RELRO flags found",
                remediation="Compile with: gcc -Wl,-z,relro,-z,now for full RELRO",
                cvss_score=7.4,
                cwe_id="CWE-123"
            ))
        elif not full_relro:
            self.vulnerabilities.append(Vulnerability(
                id="BIN-005",
                title="Partial RELRO Only",
                description="Only partial RELRO is enabled. While better than no RELRO, the GOT "
                           "is still partially writable. Full RELRO makes the entire GOT read-only "
                           "after relocation.",
                severity=Severity.MEDIUM,
                category="Binary Hardening",
                file_path=target,
                line_number=None,
                evidence="BIND_NOW present but GNU_RELRO missing in program headers",
                remediation="Compile with: gcc -Wl,-z,relro,-z,now",
                cvss_score=5.3,
                cwe_id="CWE-123"
            ))

    def _check_stack_canary(self, target: str):
        """Check for stack canary protection"""
        output = self._run_readelf(target, ['-s'])
        symbols = ['__stack_chk_fail', '__stack_chk_guard']
        
        has_canary = any(sym in output for sym in symbols)
        
        if not has_canary:
            # Check with objdump for canary references
            try:
                objdump = subprocess.run(
                    ['objdump', '-d', target],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                has_canary = 'fs:0x28' in objdump.stdout or '__stack_chk_fail' in objdump.stdout
            except Exception:
                pass

        if not has_canary:
            self.vulnerabilities.append(Vulnerability(
                id="BIN-006",
                title="Stack Canary Protection Missing",
                description="Stack canaries are not present. Stack canaries detect stack buffer "
                           "overflows by placing a secret value on the stack that is checked "
                           "before function return. Without them, stack overflows go undetected.",
                severity=Severity.HIGH,
                category="Binary Hardening",
                file_path=target,
                line_number=None,
                evidence="No stack canary symbols or fs:0x28 references found",
                remediation="Compile with: gcc -fstack-protector-strong (or -fstack-protector-all)",
                cvss_score=7.5,
                cwe_id="CWE-121"
            ))

    def _check_fortify(self, target: str):
        """Check for FORTIFY_SOURCE"""
        output = self._run_readelf(target, ['-s'])
        
        fortified = ['__strcpy_chk', '__memcpy_chk', '__memmove_chk', '__strncpy_chk',
                    '__strcat_chk', '__strncat_chk', '__sprintf_chk', '__snprintf_chk',
                    '__vsprintf_chk', '__vsnprintf_chk', '__fprintf_chk', '__printf_chk']
        
        has_fortify = any(sym in output for sym in fortified)
        
        if not has_fortify:
            self.vulnerabilities.append(Vulnerability(
                id="BIN-007",
                title="FORTIFY_SOURCE Not Enabled",
                description="Buffer overflow protection for commonly used functions is missing. "
                           "FORTIFY_SOURCE detects buffer overflows in functions like memcpy, "
                           "strcpy, sprintf, etc. by adding compile-time and run-time checks.",
                severity=Severity.MEDIUM,
                category="Binary Hardening",
                file_path=target,
                line_number=None,
                evidence="No _chk suffix fortified functions found in symbols",
                remediation="Compile with: gcc -O2 -D_FORTIFY_SOURCE=2 (requires optimization)",
                cvss_score=6.5,
                cwe_id="CWE-120"
            ))

    def _check_rpath(self, target: str):
        """Check for dangerous RPATH/RUNPATH"""
        output = self._run_readelf(target, ['-d'])
        
        rpath_match = re.search(r'\(RPATH\).*?\[(.*?)\]', output)
        if rpath_match:
            rpath = rpath_match.group(1)
            if '$ORIGIN' not in rpath and any(path in rpath for path in ('/tmp', '/home', '.')):
                self.vulnerabilities.append(Vulnerability(
                    id="BIN-008",
                    title="Dangerous RPATH Setting",
                    description=f"The binary has an RPATH set to: {rpath}. This can lead to "
                               "library hijacking if the path is writable by attackers or contains "
                               "relative paths that can be manipulated.",
                    severity=Severity.HIGH,
                    category="Library Loading",
                    file_path=target,
                    line_number=None,
                    evidence=f"RPATH: {rpath}",
                    remediation="Remove RPATH: patchelf --remove-rpath binary, or use $ORIGIN",
                    cvss_score=7.8,
                    cwe_id="CWE-426"
                ))

    def _check_runpath(self, target: str):
        """Check RUNPATH"""
        output = self._run_readelf(target, ['-d'])
        runpath_match = re.search(r'\(RUNPATH\).*?\[(.*?)\]', output)
        if runpath_match:
            runpath = runpath_match.group(1)
            if any(d in runpath for d in ['/tmp', '/home', '.', '~']):
                self.vulnerabilities.append(Vulnerability(
                    id="BIN-009",
                    title="Dangerous RUNPATH Setting",
                    description=f"The binary has a RUNPATH set to: {runpath}. RUNPATH is searched "
                               "before LD_LIBRARY_PATH, which can be exploited for library injection.",
                    severity=Severity.HIGH,
                    category="Library Loading",
                    file_path=target,
                    line_number=None,
                    evidence=f"RUNPATH: {runpath}",
                    remediation="Remove RUNPATH: patchelf --remove-rpath binary",
                    cvss_score=7.8,
                    cwe_id="CWE-426"
                ))

    def _check_symbols(self, target: str):
        """Check for dangerous symbols"""
        output = self._run_readelf(target, ['-s'])
        
        dangerous = {
            'gets': 'gets() is inherently unsafe and was removed in C11. Never use it.',
            'strcpy': 'strcpy() does not check buffer bounds. Use strncpy() or strlcpy() instead.',
            'strcat': 'strcat() does not check buffer bounds. Use strncat() instead.',
            'sprintf': 'sprintf() can overflow buffers. Use snprintf() instead.',
            'vsprintf': 'vsprintf() can overflow buffers. Use vsnprintf() instead.',
            'scanf': 'scanf() with %s can overflow. Use %Ns or fgets() instead.',
            'realpath': 'realpath() has buffer overflow issues in some implementations.',
            'tempnam': 'tempnam() is unsafe for temporary files. Use mkstemp() instead.',
            'mktemp': 'mktemp() is race-condition prone. Use mkstemp() or mkdtemp() instead.',
            'tmpnam': 'tmpnam() is unsafe. Use mkstemp() instead.',
            'getpw': 'getpw() uses static buffer, not thread-safe. Use getpwuid() or getpwnam_r().',
        }
        
        for func, desc in dangerous.items():
            if func in output:
                self.vulnerabilities.append(Vulnerability(
                    id=f"BIN-010-{func}",
                    title=f"Dangerous Function: {func}()",
                    description=f"The binary uses {func}(). {desc}",
                    severity=Severity.HIGH,
                    category="Dangerous Functions",
                    file_path=target,
                    line_number=None,
                    evidence=f"Symbol {func} found in binary",
                    remediation=f"Replace {func}() with safer alternatives as described",
                    cvss_score=7.5,
                    cwe_id="CWE-676"
                ))

    def _check_stripped(self, target: str):
        """Check if binary is stripped"""
        output = self._run_readelf(target, ['-S'])
        if '.symtab' in output or '.strtab' in output:
            self.vulnerabilities.append(Vulnerability(
                id="BIN-011",
                title="Binary Not Stripped",
                description="The binary contains symbol tables and string tables. While not a "
                           "direct vulnerability, this exposes function names and can aid reverse "
                           "engineering and exploit development.",
                severity=Severity.LOW,
                category="Information Disclosure",
                file_path=target,
                line_number=None,
                evidence=".symtab and/or .strtab sections present",
                remediation="Strip binary: strip --strip-all binary (but keep separate debug info)",
                cvss_score=3.7,
                cwe_id="CWE-200"
            ))

    def _scan_for_vulnerable_functions(self, target: str):
        """Scan for known vulnerable function patterns in strings"""
        try:
            strings_output = subprocess.run(
                ['strings', '-n', '8', target],
                capture_output=True,
                text=True,
                timeout=15
            ).stdout

            patterns = {
                r'(?i)(password|passwd|pwd)\s*[=:]\s*\S+': "Hardcoded password detected",
                r'(?i)(api[_-]?key|apikey)\s*[=:]\s*\S+': "Potential API key hardcoded",
                r'(?i)(secret|token)\s*[=:]\s*\S+': "Potential secret/token hardcoded",
                r'(?i)BEGIN\s+(RSA|DSA|EC|OPENSSH)\s+PRIVATE\s+KEY': "Private key embedded in binary",
                r'(?i)https?://[^:]+:[^@]+@': "URL with embedded credentials",
            }

            for pattern, desc in patterns.items():
                matches = re.findall(pattern, strings_output)
                for match in set(matches[:3]):  # Limit to first 3 unique matches
                    self.vulnerabilities.append(Vulnerability(
                        id="BIN-012",
                        title="Sensitive Information in Binary",
                        description=f"{desc}. Hardcoded secrets in binaries can be extracted by "
                                   "anyone with read access to the file.",
                        severity=Severity.CRITICAL,
                        category="Credential Exposure",
                        file_path=target,
                        line_number=None,
                        evidence=f"Pattern match: {str(match)[:50]}...",
                        remediation="Remove hardcoded secrets; load from environment or secure vault",
                        cvss_score=9.1,
                        cwe_id="CWE-798"
                    ))
        except Exception as e:
            logger.debug(f"String scan failed: {e}")

    def _check_setuid_setgid(self, target: str):
        """Check for setuid/setgid bits"""
        try:
            stat_info = os.stat(target)
            mode = stat_info.st_mode
            
            if mode & 0o4000:  # setuid
                self.vulnerabilities.append(Vulnerability(
                    id="BIN-013",
                    title="Setuid Binary Detected",
                    description="This binary has the setuid bit set. Setuid binaries run with "
                               "elevated privileges and are common targets for privilege escalation. "
                               "Ensure this binary follows secure coding practices.",
                    severity=Severity.MEDIUM,
                    category="Privilege Escalation",
                    file_path=target,
                    line_number=None,
                    evidence=f"File mode: {oct(mode)}",
                    remediation="Minimize setuid usage; use capabilities instead if possible",
                    cvss_score=6.7,
                    cwe_id="CWE-250"
                ))
            
            if mode & 0o2000:  # setgid
                self.vulnerabilities.append(Vulnerability(
                    id="BIN-014",
                    title="Setgid Binary Detected",
                    description="This binary has the setgid bit set. Similar to setuid, this "
                               "allows the binary to run with group privileges.",
                    severity=Severity.MEDIUM,
                    category="Privilege Escalation",
                    file_path=target,
                    line_number=None,
                    evidence=f"File mode: {oct(mode)}",
                    remediation="Minimize setgid usage; review group permissions carefully",
                    cvss_score=6.0,
                    cwe_id="CWE-250"
                ))
        except Exception:
            pass


class ConfigurationScanner(ScanEngine):
    """Scans configuration files for security issues"""
    
    SENSITIVE_PATTERNS = {
        'ssh_config': {
            'patterns': {
                r'(?i)PermitRootLogin\s+yes': (
                    "SSH root login permitted",
                    "Permitting root login via SSH allows direct privileged access. "
                    "Attackers targeting root can gain full system control immediately.",
                    Severity.CRITICAL,
                    "CWE-250"
                ),
                r'(?i)PasswordAuthentication\s+yes': (
                    "SSH password authentication enabled",
                    "Password authentication is vulnerable to brute-force attacks. "
                    "Use key-based authentication instead.",
                    Severity.HIGH,
                    "CWE-307"
                ),
                r'(?i)PermitEmptyPasswords\s+yes': (
                    "Empty passwords permitted",
                    "Empty passwords allow anyone to authenticate without credentials.",
                    Severity.CRITICAL,
                    "CWE-287"
                ),
                r'(?i)Protocol\s+1': (
                    "SSH Protocol 1 in use",
                    "SSH protocol 1 has known cryptographic weaknesses and is obsolete.",
                    Severity.CRITICAL,
                    "CWE-327"
                ),
                r'(?i)X11Forwarding\s+yes': (
                    "X11 forwarding enabled",
                    "X11 forwarding can be exploited for session hijacking and keylogging.",
                    Severity.MEDIUM,
                    "CWE-419"
                ),
                r'(?i)ClientAliveInterval\s+0': (
                    "No SSH idle timeout",
                    "Without idle timeouts, abandoned sessions remain open indefinitely.",
                    Severity.LOW,
                    "CWE-384"
                ),
                r'(?i)MaxAuthTries\s+\d+': (
                    "Check MaxAuthTries value",
                    "Review that MaxAuthTries is set to 3 or less to prevent brute force.",
                    Severity.INFO,
                    "CWE-307"
                ),
            }
        },
        'nginx_config': {
            'patterns': {
                r'(?i)ssl_protocols.*TLSv1\.0': (
                    "Weak TLS protocol enabled",
                    "TLS 1.0 has known vulnerabilities (BEAST, POODLE). Use TLS 1.2+ only.",
                    Severity.HIGH,
                    "CWE-326"
                ),
                r'(?i)ssl_prefer_server_ciphers\s+off': (
                    "Server cipher preference disabled",
                    "The server should dictate cipher preferences to ensure strong encryption.",
                    Severity.MEDIUM,
                    "CWE-326"
                ),
                r'(?i)server_tokens\s+on': (
                    "Server tokens enabled",
                    "Revealing server version aids attackers in finding known vulnerabilities.",
                    Severity.LOW,
                    "CWE-200"
                ),
                r'(?i)autoindex\s+on': (
                    "Directory listing enabled",
                    "Autoindex exposes directory contents, potentially revealing sensitive files.",
                    Severity.MEDIUM,
                    "CWE-548"
                ),
                r'(?i)add_header\s+X-Frame-Options': (
                    "X-Frame-Options header check",
                    "Verify X-Frame-Options is set to DENY or SAMEORIGIN to prevent clickjacking.",
                    Severity.INFO,
                    "CWE-1021"
                ),
            }
        },
        'apache_config': {
            'patterns': {
                r'(?i)TraceEnable\s+On': (
                    "HTTP TRACE enabled",
                    "TRACE can be used for cross-site tracing (XST) attacks.",
                    Severity.MEDIUM,
                    "CWE-16"
                ),
                r'(?i)ServerSignature\s+On': (
                    "Server signature enabled",
                    "Revealing Apache version aids attackers in finding known vulnerabilities.",
                    Severity.LOW,
                    "CWE-200"
                ),
                r'(?i)ServerTokens\s+Full': (
                    "Full server tokens enabled",
                    "Reveals detailed server information to potential attackers.",
                    Severity.LOW,
                    "CWE-200"
                ),
            }
        },
        'database_config': {
            'patterns': {
                r'(?i)bind-address\s+0\.0\.0\.0': (
                    "Database bound to all interfaces",
                    "Binding to 0.0.0.0 exposes the database to network attacks. "
                    "Bind to localhost if remote access isn't needed.",
                    Severity.HIGH,
                    "CWE-1327"
                ),
                r'(?i)skip-grant-tables': (
                    "Grant tables skipped",
                    "Authentication is completely disabled. Anyone can access the database.",
                    Severity.CRITICAL,
                    "CWE-287"
                ),
            }
        },
        'general_config': {
            'patterns': {
                r'(?i)password\s*=\s*["\']?\S+["\']?': (
                    "Hardcoded password",
                    "Configuration file contains a hardcoded password. Store credentials "
                    "in environment variables or use a secrets manager.",
                    Severity.CRITICAL,
                    "CWE-798"
                ),
                r'(?i)secret[_-]?key\s*=\s*["\']?\S+["\']?': (
                    "Hardcoded secret key",
                    "Secret keys in config files can be exposed. Use environment variables.",
                    Severity.CRITICAL,
                    "CWE-798"
                ),
                r'(?i)api[_-]?key\s*=\s*["\']?\S+["\']?': (
                    "Hardcoded API key",
                    "API keys in configuration files are easily exposed.",
                    Severity.CRITICAL,
                    "CWE-798"
                ),
                r'(?i)debug\s*=\s*true': (
                    "Debug mode enabled",
                    "Debug mode may expose stack traces, internal paths, and sensitive data.",
                    Severity.HIGH,
                    "CWE-489"
                ),
                r'(?i)disable[_-]?tls\s*=\s*true': (
                    "TLS disabled",
                    "Disabling TLS allows attackers to intercept and modify communications.",
                    Severity.CRITICAL,
                    "CWE-319"
                ),
                r'(?i)chmod\s+777': (
                    "Overly permissive permissions",
                    "777 permissions allow any user to read, write, and execute. "
                    "Use principle of least privilege.",
                    Severity.HIGH,
                    "CWE-732"
                ),
            }
        }
    }

    def __init__(self):
        super().__init__(
            "Configuration Security",
            "Analyzes configuration files for security misconfigurations"
        )

    def scan(self, target: str) -> List[Vulnerability]:
        self.reset()
        
        if os.path.isfile(target):
            self._scan_file(target)
        elif os.path.isdir(target):
            self._scan_directory(target)
        
        return self.vulnerabilities

    def _detect_config_type(self, filepath: str) -> str:
        """Detect configuration file type"""
        filename = os.path.basename(filepath).lower()
        
        if any(x in filename for x in ['ssh', 'sshd', 'ssh_config']):
            return 'ssh_config'
        elif any(x in filename for x in ['nginx', 'nginx.conf']):
            return 'nginx_config'
        elif any(x in filename for x in ['apache', 'httpd', '.htaccess']):
            return 'apache_config'
        elif any(x in filename for x in ['my.cnf', 'postgresql.conf', 'mongo']):
            return 'database_config'
        elif any(ext in filename for ext in ['.conf', '.cfg', '.ini', '.yaml', '.yml', '.json', '.env', '.properties', '.xml']):
            return 'general_config'
        else:
            # Try to detect by content
            try:
                with open(filepath, 'r', errors='ignore') as f:
                    content = f.read(2048)
                    if 'sshd' in content or 'PermitRootLogin' in content:
                        return 'ssh_config'
                    elif 'server {' in content or 'nginx' in content:
                        return 'nginx_config'
                    elif 'VirtualHost' in content or 'Apache' in content:
                        return 'apache_config'
            except Exception:
                pass
            return 'general_config'

    def _scan_file(self, filepath: str):
        """Scan a single configuration file"""
        filename = os.path.basename(filepath).lower()
        config_extensions = {'.conf', '.cfg', '.ini', '.yaml', '.yml', '.json',
                     '.env', '.properties', '.xml', '.cnf', '.config'}
        if not (any(filename.endswith(ext) for ext in config_extensions) or
            filename in {'sshd_config', 'ssh_config', 'nginx.conf', 'httpd.conf'}):
            return

        config_type = self._detect_config_type(filepath)
        
        try:
            with open(filepath, 'r', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
        except Exception as e:
            logger.warning(f"Cannot read {filepath}: {e}")
            return

        # Get patterns for this config type + general patterns
        patterns_to_check = {}
        if config_type in self.SENSITIVE_PATTERNS:
            patterns_to_check.update(self.SENSITIVE_PATTERNS[config_type]['patterns'])
        patterns_to_check.update(self.SENSITIVE_PATTERNS['general_config']['patterns'])

        for pattern, (title, description, severity, cwe) in patterns_to_check.items():
            for line_num, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    # Skip comments for some patterns
                    stripped = line.strip()
                    if stripped.startswith('#') or stripped.startswith(';') or stripped.startswith('//'):
                        continue
                    
                    self.vulnerabilities.append(Vulnerability(
                        id=f"CONF-{hashlib.md5((pattern+filepath).encode()).hexdigest()[:6].upper()}",
                        title=title,
                        description=description,
                        severity=severity,
                        category="Configuration",
                        file_path=filepath,
                        line_number=line_num,
                        evidence=line.strip()[:200],
                        remediation="Review and fix the configuration setting as described",
                        cvss_score=None,
                        cwe_id=cwe
                    ))

        # Additional checks
        self._check_file_permissions(filepath)
        self._check_backup_files(filepath)

    def _scan_directory(self, directory: str):
        """Recursively scan directory for config files"""
        config_extensions = {'.conf', '.cfg', '.ini', '.yaml', '.yml', '.json', 
                           '.env', '.properties', '.xml', '.cnf', '.config'}
        
        for root, _, files in os.walk(directory):
            for filename in files:
                filepath = os.path.join(root, filename)
                if any(filename.endswith(ext) for ext in config_extensions) or \
                   filename in {'sshd_config', 'ssh_config', 'nginx.conf', 'httpd.conf'}:
                    self._scan_file(filepath)

    def _check_file_permissions(self, filepath: str):
        """Check if config file has overly permissive permissions"""
        try:
            stat_info = os.stat(filepath)
            mode = stat_info.st_mode
            perm = stat.S_IMODE(mode)
            
            # Config files should not be world-writable
            if perm & 0o002:
                self.vulnerabilities.append(Vulnerability(
                    id="CONF-PERM-001",
                    title="World-Writable Configuration File",
                    description=f"Configuration file is world-writable ({oct(perm)}). "
                               "Any user can modify system configuration.",
                    severity=Severity.CRITICAL,
                    category="File Permissions",
                    file_path=filepath,
                    line_number=None,
                    evidence=f"Permissions: {oct(perm)}",
                    remediation=f"chmod 644 {filepath} or more restrictive",
                    cvss_score=8.1,
                    cwe_id="CWE-732"
                ))
            
            # Check if readable by others and contains secrets
            if perm & 0o004:
                try:
                    with open(filepath, 'r', errors='ignore') as f:
                        content = f.read()
                        if any(kw in content.lower() for kw in ['password', 'secret', 'key', 'token']):
                            self.vulnerabilities.append(Vulnerability(
                                id="CONF-PERM-002",
                                title="Sensitive Config World-Readable",
                                description="Configuration file containing secrets is world-readable. "
                                           "Any local user can read credentials.",
                                severity=Severity.HIGH,
                                category="File Permissions",
                                file_path=filepath,
                                line_number=None,
                                evidence="File contains secrets and is world-readable",
                                remediation="chmod 640 {filepath} and ensure proper group ownership",
                                cvss_score=7.5,
                                cwe_id="CWE-732"
                            ))
                except Exception:
                    pass
                    
        except Exception:
            pass

    def _check_backup_files(self, filepath: str):
        """Check for backup/swap files that may expose source"""
        backup_patterns = ['~', '.bak', '.backup', '.old', '.orig', '.swp', '.swo', '.save']
        if any(filepath.endswith(p) for p in backup_patterns):
            self.vulnerabilities.append(Vulnerability(
                id="CONF-BAK-001",
                title="Backup File Exposes Configuration",
                description=f"Backup file {os.path.basename(filepath)} may contain sensitive "
                           "configuration that is not properly protected.",
                severity=Severity.MEDIUM,
                category="Information Disclosure",
                file_path=filepath,
                line_number=None,
                evidence=f"Backup file extension found: {filepath}",
                remediation="Remove backup files or secure them properly",
                cvss_score=5.3,
                cwe_id="CWE-530"
            ))


class DependencyScanner(ScanEngine):
    """Find pinned dependencies and optionally check them against OSV."""

    OSV_ENDPOINT = "https://api.osv.dev/v1/querybatch"
    MANIFESTS = {
        "requirements.txt": ("PyPI", "requirements"),
        "package.json": ("npm", "package_json"),
        "go.mod": ("Go", "go_mod"),
        "Cargo.lock": ("crates.io", "cargo_lock"),
    }

    def __init__(self, query_database: bool = False):
        super().__init__(
            "Dependency Security",
            "Checks project dependencies against the OSV vulnerability database"
        )
        self.query_database = query_database

    def scan(self, target: str) -> List[Vulnerability]:
        self.reset()
        manifests = []
        if os.path.isfile(target):
            if os.path.basename(target) in self.MANIFESTS:
                manifests.append(target)
        elif os.path.isdir(target):
            for root, directories, files in os.walk(target):
                directories[:] = [d for d in directories if d not in {
                    ".git", ".venv", "venv", "node_modules", "target", "vendor"
                }]
                manifests.extend(os.path.join(root, name) for name in files
                                 if name in self.MANIFESTS)

        queries = []
        for filepath in sorted(set(manifests)):
            ecosystem, parser = self.MANIFESTS[os.path.basename(filepath)]
            queries.extend(self._parse_manifest(filepath, ecosystem, parser))

        if self.query_database and queries:
            self._query_osv(queries)
        elif queries:
            logger.info("Dependency manifests found; use --dependencies to query OSV")
        return self.vulnerabilities

    def _parse_manifest(self, filepath: str, ecosystem: str, parser: str) -> List[Dict[str, str]]:
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="ignore")
        except OSError as error:
            logger.debug("Cannot read dependency manifest %s: %s", filepath, error)
            return []

        dependencies = []
        if parser == "requirements":
            for line in content.splitlines():
                match = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([^;\s#]+)", line)
                if match:
                    dependencies.append({"name": match.group(1), "version": match.group(2),
                                         "ecosystem": ecosystem, "file": filepath})
        elif parser == "package_json":
            try:
                package = json.loads(content)
                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    for name, version in package.get(section, {}).items():
                        exact = re.match(r"^[=~^]*([0-9][^\s]*)$", str(version))
                        if exact:
                            dependencies.append({"name": name, "version": exact.group(1),
                                                 "ecosystem": ecosystem, "file": filepath})
            except (TypeError, ValueError):
                logger.debug("Invalid package manifest: %s", filepath)
        elif parser == "go_mod":
            for match in re.finditer(r"^\s*([\w./-]+)\s+(v\d[^\s]+)", content, re.MULTILINE):
                dependencies.append({"name": match.group(1), "version": match.group(2),
                                     "ecosystem": ecosystem, "file": filepath})
        elif parser == "cargo_lock":
            blocks = re.split(r"^\[\[package\]\]", content, flags=re.MULTILINE)[1:]
            for block in blocks:
                name = re.search(r"^name\s*=\s*\"([^\"]+)\"", block, re.MULTILINE)
                version = re.search(r"^version\s*=\s*\"([^\"]+)\"", block, re.MULTILINE)
                if name and version:
                    dependencies.append({"name": name.group(1), "version": version.group(1),
                                         "ecosystem": ecosystem, "file": filepath})
        return dependencies

    def _query_osv(self, dependencies: List[Dict[str, str]]):
        payload = {"queries": [{"package": {"name": item["name"],
                                               "ecosystem": item["ecosystem"]},
                                "version": item["version"]} for item in dependencies]}
        request = urllib.request.Request(
            self.OSV_ENDPOINT,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "VulnScanX/1.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                results = json.loads(response.read().decode("utf-8")).get("results", [])
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as error:
            logger.warning("OSV query failed: %s", error)
            return

        for dependency, result in zip(dependencies, results):
            for advisory in result.get("vulns", []):
                self._add_advisory(dependency, advisory)

    def _add_advisory(self, dependency: Dict[str, str], advisory: Dict[str, Any]):
        aliases = advisory.get("aliases", [])
        identifier = aliases[0] if aliases else advisory.get("id", "OSV-UNKNOWN")
        score = self._cvss_score(advisory)
        severity = (Severity.CRITICAL if score >= 9 else Severity.HIGH if score >= 7
                    else Severity.MEDIUM if score >= 4 else Severity.LOW)
        fixed = self._fixed_versions(advisory)
        references = [ref.get("url") for ref in advisory.get("references", []) if ref.get("url")]
        self.vulnerabilities.append(Vulnerability(
            id=f"DEP-{identifier}",
            title=f"Vulnerable dependency: {dependency['name']} {dependency['version']}",
            description=advisory.get("summary") or advisory.get("details", "Known vulnerability"),
            severity=severity,
            category="Dependency Security",
            file_path=dependency["file"],
            line_number=None,
            evidence=f"{dependency['name']} {dependency['version']} matches {identifier}",
            remediation=(f"Upgrade {dependency['name']} to {', '.join(fixed)}"
                         if fixed else f"Upgrade {dependency['name']} to a version that fixes {identifier}"),
            cvss_score=score or None,
            cwe_id=None,
            references=references[:10],
        ))

    @staticmethod
    def _cvss_score(advisory: Dict[str, Any]) -> float:
        scores = []
        for severity in advisory.get("severity", []):
            scores.extend(float(value) for value in re.findall(r"(?:AV:[^/]+/)?(?:[0-9]+(?:\.[0-9]+)?)$", severity.get("score", "")))
        return max(scores, default=0.0)

    @staticmethod
    def _fixed_versions(advisory: Dict[str, Any]) -> List[str]:
        versions = []
        for affected in advisory.get("affected", []):
            for range_info in affected.get("ranges", []):
                for event in range_info.get("events", []):
                    if event.get("fixed"):
                        versions.append(event["fixed"])
        return sorted(set(versions))[:5]


class SourceCodeScanner(ScanEngine):
    """Scans source code files for security issues"""
    
    # Language-specific dangerous patterns
    LANGUAGE_PATTERNS = {
        'c_cpp': {
            'extensions': {'.c', '.cpp', '.cc', '.cxx', '.h', '.hpp'},
            'patterns': {
                r'\bgets\s*\(': (
                    "Dangerous gets() usage",
                    "gets() is inherently unsafe - no bounds checking. Removed in C11.",
                    Severity.CRITICAL,
                    "CWE-242"
                ),
                r'\bstrcpy\s*\(': (
                    "Unsafe strcpy() usage",
                    "strcpy() doesn't check bounds. Use strncpy(), strlcpy(), or strcpy_s().",
                    Severity.HIGH,
                    "CWE-120"
                ),
                r'\bstrcat\s*\(': (
                    "Unsafe strcat() usage",
                    "strcat() can overflow destination buffer. Use strncat() or strlcat().",
                    Severity.HIGH,
                    "CWE-120"
                ),
                r'\bsprintf\s*\(': (
                    "Unsafe sprintf() usage",
                    "sprintf() can overflow. Use snprintf() with size limit.",
                    Severity.HIGH,
                    "CWE-120"
                ),
                r'\bsystem\s*\(': (
                    "system() call detected",
                    "system() executes shell commands and is vulnerable to command injection. "
                    "Use execve() family with argument arrays instead.",
                    Severity.HIGH,
                    "CWE-78"
                ),
                r'\bpopen\s*\(': (
                    "popen() call detected",
                    "popen() invokes shell and is vulnerable to command injection.",
                    Severity.HIGH,
                    "CWE-78"
                ),
                r'\bmalloc\s*\(': (
                    "malloc() without null check",
                    "Always check malloc() return value. NULL dereference causes crashes/DoS.",
                    Severity.MEDIUM,
                    "CWE-690"
                ),
                r'\bfprintf\s*\(.*stderr': (
                    "Error message to stderr",
                    "Review that error messages don't leak sensitive information.",
                    Severity.INFO,
                    "CWE-209"
                ),
                r'\bmemcpy\s*\(': (
                    "memcpy() usage",
                    "Ensure source and destination sizes are properly validated to prevent overflows.",
                    Severity.MEDIUM,
                    "CWE-120"
                ),
                r'\brealloc\s*\(': (
                    "realloc() without null check",
                    "realloc() may return NULL. Check return value to avoid memory leaks.",
                    Severity.MEDIUM,
                    "CWE-401"
                ),
                r'\bfork\s*\(': (
                    "fork() without exec()",
                    "Ensure fork() is followed by exec() to avoid zombie processes and security issues.",
                    Severity.LOW,
                    "CWE-362"
                ),
                r'\bsetuid\s*\(0\)': (
                    "Privilege escalation to root",
                    "Direct setuid(0) is dangerous. Use capabilities or drop privileges properly.",
                    Severity.CRITICAL,
                    "CWE-250"
                ),
                r'\bscanf\s*\(.*%s': (
                    "Unsafe scanf with %s",
                    "scanf %s has no bounds check. Use %Ns with explicit size limit.",
                    Severity.HIGH,
                    "CWE-120"
                ),
                r'\bstrncpy\s*\(': (
                    "strncpy() misuse check",
                    "strncpy() doesn't guarantee null-termination. Ensure proper handling.",
                    Severity.MEDIUM,
                    "CWE-170"
                ),
            }
        },
        'python': {
            'extensions': {'.py'},
            'patterns': {
                r'eval\s*\(': (
                    "Dangerous eval() usage",
                    "eval() executes arbitrary code. Use ast.literal_eval() for literals only.",
                    Severity.CRITICAL,
                    "CWE-95"
                ),
                r'exec\s*\(': (
                    "Dangerous exec() usage",
                    "exec() executes arbitrary Python code. Extremely dangerous with user input.",
                    Severity.CRITICAL,
                    "CWE-95"
                ),
                r'pickle\.loads?\s*\(': (
                    "Unsafe deserialization",
                    "pickle can execute arbitrary code during deserialization. Use json or safe alternatives.",
                    Severity.CRITICAL,
                    "CWE-502"
                ),
                r'yaml\.load\s*\(': (
                    "Unsafe YAML loading",
                    "yaml.load() without Loader=SafeLoader can execute arbitrary code. "
                    "Use yaml.safe_load() or yaml.load(..., Loader=yaml.SafeLoader).",
                    Severity.CRITICAL,
                    "CWE-502"
                ),
                r'subprocess\.\w+.*shell\s*=\s*True': (
                    "Shell=True in subprocess",
                    "shell=True with subprocess is vulnerable to command injection. "
                    "Use shell=False with argument lists.",
                    Severity.CRITICAL,
                    "CWE-78"
                ),
                r'os\.system\s*\(': (
                    "os.system() usage",
                    "os.system() passes commands to shell - vulnerable to injection. "
                    "Use subprocess.run() with argument list.",
                    Severity.HIGH,
                    "CWE-78"
                ),
                r'input\s*\(': (
                    "Python 2 input()",
                    "In Python 2, input() evaluates user input as code. Use raw_input() instead.",
                    Severity.CRITICAL,
                    "CWE-94"
                ),
                r'__import__\s*\(': (
                    "Dynamic import detected",
                    "Dynamic imports can bypass static analysis and load malicious modules.",
                    Severity.MEDIUM,
                    "CWE-114"
                ),
                r'tempfile\.mktemp\s*\(': (
                    "Insecure temp file",
                    "mktemp() is race-condition prone. Use mkstemp() or TemporaryFile().",
                    Severity.MEDIUM,
                    "CWE-377"
                ),
                r'hashlib\.md5\s*\(': (
                    "Weak hash MD5",
                    "MD5 is cryptographically broken. Use SHA-256 or better for security.",
                    Severity.MEDIUM,
                    "CWE-328"
                ),
                r'hashlib\.sha1\s*\(': (
                    "Weak hash SHA1",
                    "SHA1 is deprecated for security purposes. Use SHA-256 or better.",
                    Severity.LOW,
                    "CWE-328"
                ),
                r'requests\.get\s*\(.*verify\s*=\s*False': (
                    "SSL verification disabled",
                    "Disabling SSL verification allows MITM attacks. Always verify certificates.",
                    Severity.HIGH,
                    "CWE-295"
                ),
                r'urllib3\.disable_warnings': (
                    "Warnings disabled",
                    "Disabling warnings may hide important security alerts.",
                    Severity.LOW,
                    "CWE-209"
                ),
                r'DEBUG\s*=\s*True': (
                    "Debug mode enabled",
                    "Debug mode in production exposes sensitive information and enables code execution.",
                    Severity.HIGH,
                    "CWE-489"
                ),
                r'SECRET_KEY\s*=': (
                    "Hardcoded secret key",
                    "Secret keys should be loaded from environment variables or secure vaults.",
                    Severity.CRITICAL,
                    "CWE-798"
                ),
                r'PASSWORD\s*=': (
                    "Hardcoded password",
                    "Passwords in source code are easily exposed. Use environment variables.",
                    Severity.CRITICAL,
                    "CWE-798"
                ),
                r'\.format\s*\(.*\bf__\b': (
                    "Format string vulnerability",
                    "Using user-controlled format strings can lead to information disclosure or crashes.",
                    Severity.HIGH,
                    "CWE-134"
                ),
                r'assert\s+': (
                    "assert in production code",
                    "assert statements are removed with -O optimization. Don't use for security checks.",
                    Severity.MEDIUM,
                    "CWE-617"
                ),
            }
        },
        'shell': {
            'extensions': {'.sh', '.bash', '.zsh', '.ksh'},
            'patterns': {
                r'eval\s+': (
                    "eval usage in shell",
                    "eval executes arguments as shell code - extremely dangerous with variables.",
                    Severity.CRITICAL,
                    "CWE-78"
                ),
                r'`.*?`': (
                    "Backtick command substitution",
                    "Backticks are deprecated. Use $() instead for better nesting and readability.",
                    Severity.LOW,
                    "CWE-78"
                ),
                r'\$\(.*?\)': (
                    "Command substitution",
                    "Review that command substitution doesn't use user-controlled variables.",
                    Severity.MEDIUM,
                    "CWE-78"
                ),
                r'chmod\s+777': (
                    "Overly permissive chmod",
                    "777 grants full access to all users. Violates principle of least privilege.",
                    Severity.HIGH,
                    "CWE-732"
                ),
                r'curl.*?-k|curl.*?--insecure': (
                    "curl with insecure SSL",
                    "-k/--insecure disables SSL certificate verification. Vulnerable to MITM.",
                    Severity.HIGH,
                    "CWE-295"
                ),
                r'wget.*?--no-check-certificate': (
                    "wget without cert check",
                    "--no-check-certificate disables SSL verification. Vulnerable to MITM.",
                    Severity.HIGH,
                    "CWE-295"
                ),
                r'password\s*=': (
                    "Hardcoded password",
                    "Passwords in shell scripts are visible in process lists and history.",
                    Severity.CRITICAL,
                    "CWE-798"
                ),
                r'rm\s+-rf\s+/': (
                    "Dangerous rm -rf /",
                    "This can destroy the entire filesystem. Ensure path is properly validated.",
                    Severity.CRITICAL,
                    "CWE-829"
                ),
                r'sudo\s+': (
                    "sudo usage",
                    "Review sudo usage for privilege escalation risks and proper restrictions.",
                    Severity.INFO,
                    "CWE-250"
                ),
            }
        },
        'javascript': {
            'extensions': {'.js', '.jsx', '.ts', '.tsx'},
            'patterns': {
                r'eval\s*\(': (
                    "eval() usage",
                    "eval() executes arbitrary code. Never use with user input.",
                    Severity.CRITICAL,
                    "CWE-95"
                ),
                r'Function\s*\(': (
                    "Function constructor",
                    "The Function constructor is similar to eval() and executes code.",
                    Severity.CRITICAL,
                    "CWE-95"
                ),
                r'setTimeout\s*\(.*["\']': (
                    "setTimeout with string",
                    "setTimeout/setInterval with strings execute like eval(). Use functions instead.",
                    Severity.CRITICAL,
                    "CWE-95"
                ),
                r'document\.write\s*\(': (
                    "document.write()",
                    "document.write() is dangerous with user content and can lead to XSS.",
                    Severity.HIGH,
                    "CWE-79"
                ),
                r'innerHTML\s*=': (
                    "innerHTML assignment",
                    "innerHTML with user content causes XSS. Use textContent or sanitize with DOMPurify.",
                    Severity.HIGH,
                    "CWE-79"
                ),
                r'localStorage\s*\.\s*setItem': (
                    "localStorage secrets",
                    "localStorage is not encrypted and accessible to JavaScript. Don't store secrets.",
                    Severity.MEDIUM,
                    "CWE-312"
                ),
                r'JSON\.parse\s*\(': (
                    "JSON.parse without try-catch",
                    "JSON.parse throws on invalid JSON. Wrap in try-catch to prevent DoS.",
                    Severity.LOW,
                    "CWE-248"
                ),
            }
        },
        'php': {
            'extensions': {'.php'},
            'patterns': {
                r'eval\s*\(': (
                    "eval() usage",
                    "eval() executes arbitrary PHP code. Extremely dangerous.",
                    Severity.CRITICAL,
                    "CWE-95"
                ),
                r'assert\s*\(': (
                    "assert() with string",
                    "assert() evaluates strings as PHP code in some versions.",
                    Severity.CRITICAL,
                    "CWE-95"
                ),
                r'preg_replace\s*\(.*\/e': (
                    "preg_replace /e modifier",
                    "The /e modifier evaluates replacement as PHP code. Removed in PHP 7.",
                    Severity.CRITICAL,
                    "CWE-95"
                ),
                r'include\s*\(.*\$_': (
                    "Dynamic include with user input",
                    "Including files based on user input leads to LFI/RFI vulnerabilities.",
                    Severity.CRITICAL,
                    "CWE-98"
                ),
                r'require\s*\(.*\$_': (
                    "Dynamic require with user input",
                    "Requiring files based on user input leads to LFI/RFI vulnerabilities.",
                    Severity.CRITICAL,
                    "CWE-98"
                ),
                r'unserialize\s*\(.*\$_': (
                    "Unsafe unserialize",
                    "unserialize() with user input can execute arbitrary code/objects.",
                    Severity.CRITICAL,
                    "CWE-502"
                ),
                r'mysql_query\s*\(': (
                    "Deprecated mysql_query",
                    "mysql_query() is deprecated and vulnerable to SQL injection. Use PDO with prepared statements.",
                    Severity.HIGH,
                    "CWE-89"
                ),
                r'echo\s+\$_[A-Z]+': (
                    "Direct output of user input",
                    "Echoing user input directly causes XSS. Use htmlspecialchars().",
                    Severity.HIGH,
                    "CWE-79"
                ),
                r'move_uploaded_file\s*\(': (
                    "File upload",
                    "File uploads are dangerous. Validate type, size, and store outside web root.",
                    Severity.HIGH,
                    "CWE-434"
                ),
                r'chmod\s*\(.*0777': (
                    "Overly permissive chmod",
                    "777 permissions are dangerous. Use minimal necessary permissions.",
                    Severity.HIGH,
                    "CWE-732"
                ),
                r'phpinfo\s*\(': (
                    "phpinfo() exposed",
                    "phpinfo() reveals server configuration. Remove from production.",
                    Severity.MEDIUM,
                    "CWE-200"
                ),
            }
        },
        'go': {
            'extensions': {'.go'},
            'patterns': {
                r'exec\.Command\s*\(.*\+': (
                    "Command injection risk",
                    "String concatenation in exec.Command can lead to command injection. "
                    "Use argument lists instead.",
                    Severity.HIGH,
                    "CWE-78"
                ),
                r'unsafe\.': (
                    "unsafe package usage",
                    "The unsafe package bypasses Go's type safety. Use with extreme caution.",
                    Severity.MEDIUM,
                    "CWE-758"
                ),
                r'rand\.Seed\s*\(1\)': (
                    "Weak random seed",
                    "Seeding with constant makes random numbers predictable. Use crypto/rand.",
                    Severity.HIGH,
                    "CWE-338"
                ),
                r'math/rand': (
                    "Weak random generator",
                    "math/rand is not cryptographically secure. Use crypto/rand for security.",
                    Severity.MEDIUM,
                    "CWE-338"
                ),
                r'InsecureSkipVerify.*true': (
                    "TLS verification skipped",
                    "Disabling TLS verification allows MITM attacks.",
                    Severity.HIGH,
                    "CWE-295"
                ),
            }
        },
        'rust': {
            'extensions': {'.rs'},
            'patterns': {
                r'unsafe\s*\{': (
                    "unsafe block",
                    "unsafe blocks bypass Rust's safety guarantees. Minimize and audit carefully.",
                    Severity.MEDIUM,
                    "CWE-758"
                ),
                r'transmute\s*<': (
                    "mem::transmute",
                    "transmute reinterprets memory without checks. Extremely dangerous.",
                    Severity.HIGH,
                    "CWE-843"
                ),
                r'forget\s*\(': (
                    "mem::forget",
                    "Forgetting values may leak resources or break safety invariants.",
                    Severity.LOW,
                    "CWE-401"
                ),
                r'unwrap\s*\(': (
                    "unwrap() usage",
                    "unwrap() panics on error. Use proper error handling with ? or match.",
                    Severity.LOW,
                    "CWE-248"
                ),
                r'expect\s*\(': (
                    "expect() usage",
                    "expect() panics with message. Only use for unrecoverable errors.",
                    Severity.LOW,
                    "CWE-248"
                ),
            }
        },
    }

    def __init__(self):
        super().__init__(
            "Source Code Security",
            "Static analysis of source code for security vulnerabilities"
        )

    def scan(self, target: str) -> List[Vulnerability]:
        self.reset()
        
        if os.path.isfile(target):
            self._scan_source_file(target)
        elif os.path.isdir(target):
            self._scan_source_directory(target)
        
        return self.vulnerabilities

    def _detect_language(self, filepath: str) -> Optional[str]:
        """Detect programming language from file extension"""
        ext = Path(filepath).suffix.lower()
        for lang, info in self.LANGUAGE_PATTERNS.items():
            if ext in info['extensions']:
                return lang
        return None

    def _scan_source_file(self, filepath: str):
        """Scan a single source file"""
        lang = self._detect_language(filepath)
        if not lang:
            return

        try:
            with open(filepath, 'r', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
        except Exception as e:
            logger.warning(f"Cannot read {filepath}: {e}")
            return

        patterns = self.LANGUAGE_PATTERNS[lang]['patterns']
        
        for pattern, (title, description, severity, cwe) in patterns.items():
            for line_num, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    # Skip comments
                    stripped = line.strip()
                    if stripped.startswith('//') or stripped.startswith('#') or \
                       stripped.startswith('/*') or stripped.startswith('*') or \
                       stripped.startswith('<!--'):
                        continue
                    
                    self.vulnerabilities.append(Vulnerability(
                        id=f"SRC-{hashlib.md5((pattern+filepath+str(line_num)).encode()).hexdigest()[:6].upper()}",
                        title=title,
                        description=description,
                        severity=severity,
                        category=f"Source Code ({lang})",
                        file_path=filepath,
                        line_number=line_num,
                        evidence=line.strip()[:200],
                        remediation="Fix as described in vulnerability details",
                        cvss_score=None,
                        cwe_id=cwe
                    ))

        # Check for hardcoded secrets
        self._check_secrets(filepath, lines)

    def _check_secrets(self, filepath: str, lines: List[str]):
        """Check for hardcoded secrets in source code"""
        secret_patterns = {
            r'(?i)(password|passwd|pwd)\s*[:=]\s*["\'][^"\']+["\']': "Hardcoded password",
            r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\'][^"\']+["\']': "Hardcoded API key",
            r'(?i)(secret|token)\s*[:=]\s*["\'][^"\']+["\']': "Hardcoded secret/token",
            r'(?i)aws_access_key_id\s*[:=]\s*["\'][^"\']+["\']': "AWS access key",
            r'(?i)aws_secret_access_key\s*[:=]\s*["\'][^"\']+["\']': "AWS secret key",
            r'(?i)private[_-]?key\s*[:=]\s*["\'][^"\']+["\']': "Private key",
            r'(?i)BEGIN\s+(RSA|DSA|EC|OPENSSH)\s+PRIVATE\s+KEY': "Embedded private key",
            r'ghp_[a-zA-Z0-9]{36}': "GitHub personal access token",
            r'gho_[a-zA-Z0-9]{36}': "GitHub OAuth token",
            r'sk-[a-zA-Z0-9]{48}': "OpenAI API key",
            r'AKIA[0-9A-Z]{16}': "AWS Access Key ID",
            r'[0-9a-zA-Z/+]{40}': "Potential generic secret (40 char base64)",
        }

        for pattern, desc in secret_patterns.items():
            for line_num, line in enumerate(lines, 1):
                matches = re.findall(pattern, line)
                for match in matches:
                    # Skip example/test patterns
                    if any(x in line.lower() for x in ['example', 'test', 'dummy', 'placeholder', 'changeme']):
                        continue
                    
                    self.vulnerabilities.append(Vulnerability(
                        id=f"SRC-SECRET-{hashlib.md5((pattern+filepath+str(line_num)).encode()).hexdigest()[:6].upper()}",
                        title=f"Hardcoded Secret: {desc}",
                        description=f"{desc} found in source code. Secrets in code are exposed to "
                                   "anyone with repository access and may appear in git history.",
                        severity=Severity.CRITICAL,
                        category="Secrets Management",
                        file_path=filepath,
                        line_number=line_num,
                        evidence=f"{desc}: {str(match)[:30]}...",
                        remediation="Move secrets to environment variables, use a secrets manager, "
                                   "or encrypt with tools like git-crypt or sealed secrets",
                        cvss_score=9.1,
                        cwe_id="CWE-798"
                    ))

    def _scan_source_directory(self, directory: str):
        """Recursively scan directory for source files"""
        for root, _, files in os.walk(directory):
            for filename in files:
                filepath = os.path.join(root, filename)
                self._scan_source_file(filepath)


class NetworkScanner(ScanEngine):
    """Perform a bounded TCP connect scan against an explicitly chosen host."""

    def __init__(self):
        super().__init__("Network Security", "Checks explicitly authorized TCP endpoints")
        self.enabled = False
        self.host = "127.0.0.1"
        self.ports = list(range(1, 1025))
        self.timeout = 0.25

    def configure(self, host: str, ports: str):
        self.host = host
        selected = set()
        for item in ports.split(','):
            bounds = item.strip().split('-', 1)
            if not bounds or not bounds[0].isdigit():
                raise ValueError(f"Invalid port range: {item}")
            start = int(bounds[0])
            end = int(bounds[-1]) if len(bounds) == 2 and bounds[1].isdigit() else start
            if not 1 <= start <= end <= 65535 or end - start > 4096:
                raise ValueError("Ports must be between 1 and 65535 and ranges cannot exceed 4096 ports")
            selected.update(range(start, end + 1))
        self.ports = sorted(selected)

    def scan(self, target: str) -> List[Vulnerability]:
        self.reset()
        if not self.enabled:
            return self.vulnerabilities
        for port in self.ports:
            try:
                connection = socket.create_connection((self.host, port), timeout=self.timeout)
                connection.close()
                if connection:
                    service = socket.getservbyport(port, 'tcp') if port <= 65535 else 'unknown'
                    self.vulnerabilities.append(Vulnerability(
                        id=f"NET-{port}", title=f"TCP port open: {port}/{service}",
                        description=f"{self.host} accepts TCP connections on port {port}.",
                        severity=Severity.INFO, category="Network Exposure", file_path=None,
                        line_number=None, evidence=f"TCP connect succeeded: {self.host}:{port}",
                        remediation="Confirm this service is required, patched, and restricted by firewall rules.",
                        cvss_score=None, cwe_id="CWE-16"))
            except (OSError, socket.timeout):
                continue
        return self.vulnerabilities


class ContainerScanner(ScanEngine):
    """Inspect Dockerfiles or local image metadata without running containers."""

    def __init__(self):
        super().__init__("Container Security", "Audits Dockerfiles and local image metadata")
        self.enabled = False

    def scan(self, target: str) -> List[Vulnerability]:
        self.reset()
        if not self.enabled:
            return self.vulnerabilities
        paths = []
        if os.path.isfile(target) and os.path.basename(target).lower() == 'dockerfile':
            paths = [target]
        elif os.path.isdir(target):
            paths = [os.path.join(root, name) for root, _, files in os.walk(target)
                     for name in files if name.lower() == 'dockerfile']
        if paths:
            for path in sorted(paths):
                self._scan_dockerfile(path)
        else:
            self._scan_image(target)
        return self.vulnerabilities

    def _scan_dockerfile(self, filepath: str):
        try:
            lines = Path(filepath).read_text(encoding='utf-8', errors='ignore').splitlines()
        except OSError:
            return
        checks = [
            (r'^\s*FROM\s+[^\s:]+:latest\s*$', "Floating latest container tag", Severity.MEDIUM, "Pin the base image to a reviewed immutable tag or digest.", "CWE-1357"),
            (r'^\s*USER\s+root\s*$', "Container runs as root", Severity.HIGH, "Create a dedicated unprivileged user and set USER explicitly.", "CWE-250"),
            (r'(?i)(curl|wget)[^|\n]*\|\s*(sh|bash)', "Remote script executed during build", Severity.HIGH, "Download, verify, and pin artifacts before executing them.", "CWE-829"),
            (r'^\s*ADD\s+https?://', "Remote URL used with ADD", Severity.MEDIUM, "Use a verified artifact with checksum validation instead of remote ADD.", "CWE-829"),
            (r'(?i)(password|secret|token|api[_-]?key)\s*=', "Secret assigned in Dockerfile", Severity.HIGH, "Pass secrets at runtime through a secret manager, never image layers.", "CWE-798"),
        ]
        for line_number, line in enumerate(lines, 1):
            for pattern, title, severity, remediation, cwe in checks:
                if re.search(pattern, line):
                    self.vulnerabilities.append(Vulnerability(
                        id=f"CONT-{hashlib.md5((filepath + str(line_number) + title).encode()).hexdigest()[:8].upper()}",
                        title=title, description=f"{title} detected in the container build instructions.",
                        severity=severity, category="Container Security", file_path=filepath,
                        line_number=line_number, evidence=line.strip()[:200], remediation=remediation,
                        cvss_score=7.5 if severity == Severity.HIGH else 5.0, cwe_id=cwe))

    def _scan_image(self, image: str):
        try:
            result = subprocess.run(['docker', 'image', 'inspect', image], capture_output=True,
                                    text=True, timeout=15, check=False)
            if result.returncode != 0:
                logger.warning("Docker image unavailable: %s", image)
                return
            metadata = json.loads(result.stdout)[0]
            user = metadata.get('Config', {}).get('User', '')
            if not user or user == '0' or user.lower() == 'root':
                self.vulnerabilities.append(Vulnerability(
                    id="CONT-IMG-001", title="Container image defaults to root",
                    description="The image does not configure an unprivileged default user.",
                    severity=Severity.HIGH, category="Container Security", file_path=image,
                    line_number=None, evidence=f"Config.User={user or '<empty>'}",
                    remediation="Set USER to a dedicated non-root account in the image.",
                    cvss_score=7.5, cwe_id="CWE-250"))
        except (OSError, subprocess.TimeoutExpired, ValueError, IndexError) as error:
            logger.warning("Docker inspection failed: %s", error)


class DataFlowScanner(ScanEngine):
    """Track common untrusted inputs into high-risk Python and C/C++ sinks."""

    def __init__(self):
        super().__init__("Data Flow Security", "Tracks untrusted input into dangerous execution sinks")

    def scan(self, target: str) -> List[Vulnerability]:
        self.reset()
        files = [target] if os.path.isfile(target) else [os.path.join(root, name)
                for root, _, names in os.walk(target) for name in names]
        for filepath in files:
            if Path(filepath).suffix.lower() == '.py':
                self._scan_python(filepath)
            elif Path(filepath).suffix.lower() in {'.c', '.cc', '.cpp', '.h', '.hpp'}:
                self._scan_c(filepath)
        return self.vulnerabilities

    def _scan_python(self, filepath: str):
        try:
            tree = ast.parse(Path(filepath).read_text(encoding='utf-8', errors='ignore'))
        except (OSError, SyntaxError):
            return
        tainted = set()
        sources = {'input', 'get', 'getenv'}
        sinks = {'eval', 'exec', 'system', 'popen', 'run', 'Popen', 'call', 'check_call'}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                function = self._call_name(node.value.func)
                if function in sources or function.endswith('.get') and function.startswith(('request', 'os.environ')):
                    tainted.update(target.id for target in node.targets if isinstance(target, ast.Name))
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and node.value.id in tainted:
                tainted.update(target.id for target in node.targets if isinstance(target, ast.Name))
            if isinstance(node, ast.Call) and self._call_name(node.func).split('.')[-1] in sinks:
                if any(isinstance(value, ast.Name) and value.id in tainted for value in node.args):
                    self._add_dataflow(filepath, node.lineno, "Tainted input reaches dangerous execution sink", ast.dump(node)[:200], "CWE-78")

    def _scan_c(self, filepath: str):
        try:
            lines = Path(filepath).read_text(encoding='utf-8', errors='ignore').splitlines()
        except OSError:
            return
        tainted = set()
        for number, line in enumerate(lines, 1):
            assignment = re.search(r'\b(\w+)\s*=\s*(?:getenv|argv|fgets|scanf)\b', line)
            if assignment:
                tainted.add(assignment.group(1))
            if tainted and re.search(r'\b(system|popen|execl|execv|strcpy|sprintf)\s*\([^;]*\b(?:' + '|'.join(map(re.escape, tainted)) + r')\b', line):
                self._add_dataflow(filepath, number, "Tainted input reaches dangerous C/C++ sink", line.strip()[:200], "CWE-78")

    def _add_dataflow(self, filepath, line_number, title, evidence, cwe):
        self.vulnerabilities.append(Vulnerability(
            id=f"FLOW-{hashlib.md5((filepath + str(line_number) + title).encode()).hexdigest()[:8].upper()}",
            title=title, description="A value originating from an untrusted input source reaches a security-sensitive operation.",
            severity=Severity.HIGH, category="Data Flow Security", file_path=filepath,
            line_number=line_number, evidence=evidence, remediation="Validate and constrain input, avoid shell interpretation, and use safe APIs.",
            cvss_score=8.0, cwe_id=cwe))

    @staticmethod
    def _call_name(node):
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = DataFlowScanner._call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ''


class SystemSecurityScanner(ScanEngine):
    """Scans system-level security configurations"""
    
    def __init__(self):
        super().__init__(
            "System Security",
            "Analyzes Linux system security configuration"
        )

    def scan(self, target: str = "/") -> List[Vulnerability]:
        self.reset()
        
        self._check_kernel_hardening()
        self._check_file_permissions()
        self._check_services()
        self._check_network_config()
        self._check_user_security()
        self._check_logging()
        
        return self.vulnerabilities

    def _run_command(self, cmd: List[str], timeout: int = 10) -> str:
        """Run a system command safely"""
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )
            return result.stdout
        except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError):
            return ""

    def _check_kernel_hardening(self):
        """Check kernel security parameters"""
        sysctl_checks = {
            'kernel.randomize_va_space': ('2', "ASLR not fully enabled"),
            'kernel.kptr_restrict': ('2', "Kernel pointer restriction weak"),
            'kernel.dmesg_restrict': ('1', "dmesg not restricted"),
            'kernel.yama.ptrace_scope': ('1', "ptrace not restricted"),
            'fs.protected_hardlinks': ('1', "Hardlink protection disabled"),
            'fs.protected_symlinks': ('1', "Symlink protection disabled"),
            'net.ipv4.tcp_syncookies': ('1', "SYN flood protection disabled"),
            'net.ipv4.ip_forward': ('0', "IP forwarding enabled (router mode)"),
            'net.ipv4.conf.all.accept_redirects': ('0', "ICMP redirects accepted"),
            'net.ipv4.conf.all.send_redirects': ('0', "ICMP redirects sent"),
            'net.ipv4.conf.all.rp_filter': ('1', "Reverse path filtering disabled"),
        }

        for param, (expected, issue) in sysctl_checks.items():
            output = self._run_command(['sysctl', '-n', param]).strip()
            if output and output != expected:
                severity = Severity.HIGH if param.startswith('kernel') else Severity.MEDIUM
                
                self.vulnerabilities.append(Vulnerability(
                    id=f"SYS-{param.replace('.', '_')}",
                    title=f"Kernel Hardening: {issue}",
                    description=f"Sysctl parameter {param} is set to '{output}' (expected '{expected}'). "
                               f"{issue}, which weakens system security.",
                    severity=severity,
                    category="Kernel Hardening",
                    file_path="/etc/sysctl.conf",
                    line_number=None,
                    evidence=f"{param} = {output}",
                    remediation=f"Set {param} = {expected} in /etc/sysctl.conf and run sysctl -p",
                    cvss_score=6.5 if severity == Severity.HIGH else 5.0,
                    cwe_id="CWE-16"
                ))

    def _check_file_permissions(self):
        """Check critical file permissions"""
        critical_files = {
            '/etc/shadow': (0o000, 0o400),
            '/etc/gshadow': (0o000, 0o400),
            '/etc/passwd': (0o644, 0o644),
            '/etc/group': (0o644, 0o644),
            '/etc/ssh/sshd_config': (0o600, 0o644),
            '/tmp': (0o1777, 0o1777),
        }

        for filepath, (min_perm, max_perm) in critical_files.items():
            if os.path.exists(filepath):
                try:
                    stat_info = os.stat(filepath)
                    perm = stat.S_IMODE(stat_info.st_mode)
                    
                    if perm > max_perm:
                        self.vulnerabilities.append(Vulnerability(
                            id=f"SYS-PERM-{hashlib.md5(filepath.encode()).hexdigest()[:6].upper()}",
                            title=f"Overly Permissive: {filepath}",
                            description=f"{filepath} has permissions {oct(perm)}, which is more "
                                       f"permissive than recommended ({oct(max_perm)}).",
                            severity=Severity.HIGH,
                            category="File Permissions",
                            file_path=filepath,
                            line_number=None,
                            evidence=f"Permissions: {oct(perm)}",
                            remediation=f"chmod {oct(max_perm)[2:]} {filepath}",
                            cvss_score=7.5,
                            cwe_id="CWE-732"
                        ))
                except Exception:
                    pass

        # Check for SUID/SGID files
        suid_files = self._run_command([
            'find', '/', '-type', 'f', '(', '-perm', '-4000', '-o',
            '-perm', '-2000', ')', '-print'
        ], timeout=30)
        
        # This is informational - too many SUID files are normal
        suid_count = len([l for l in suid_files.split('\n') if l.strip()])
        if suid_count > 50:  # Arbitrary threshold
            self.vulnerabilities.append(Vulnerability(
                id="SYS-SUID-001",
                title="Excessive SUID/SGID Files",
                description=f"Found {suid_count} SUID/SGID files. Large numbers increase "
                           "the attack surface for privilege escalation.",
                severity=Severity.LOW,
                category="Privilege Escalation",
                file_path=None,
                line_number=None,
                evidence=f"{suid_count} SUID/SGID files found",
                remediation="Audit SUID/SGID files: find / -perm -4000 -type f. Remove unnecessary ones.",
                cvss_score=3.7,
                cwe_id="CWE-250"
            ))

    def _check_services(self):
        """Check running services"""
        # Check for services listening on all interfaces
        listeners = self._run_command(['ss', '-tlnp'], timeout=10)
        
        dangerous_services = {
            'telnet': "Telnet transmits data in plaintext. Use SSH instead.",
            'ftp': "FTP transmits credentials in plaintext. Use SFTP or FTPS.",
            'rsh': "Remote shell services are insecure. Use SSH.",
            'rexec': "Remote execution is insecure. Use SSH.",
            'rlogin': "Remote login is insecure. Use SSH.",
        }

        for service, desc in dangerous_services.items():
            if service in listeners.lower():
                self.vulnerabilities.append(Vulnerability(
                    id=f"SYS-SVC-{service.upper()}",
                    title=f"Insecure Service: {service}",
                    description=desc,
                    severity=Severity.CRITICAL,
                    category="Insecure Services",
                    file_path=None,
                    line_number=None,
                    evidence=f"{service} found in listening services",
                    remediation=f"Disable {service} and use secure alternatives",
                    cvss_score=9.1,
                    cwe_id="CWE-319"
                ))

    def _check_network_config(self):
        """Check network security configuration"""
        # Check firewall status
        iptables = self._run_command(['iptables', '-L', '-n'], timeout=5)
        if 'Chain INPUT' in iptables and len(iptables.split('\n')) < 10:
            self.vulnerabilities.append(Vulnerability(
                id="SYS-FW-001",
                title="Firewall Rules Too Permissive",
                description="iptables has minimal rules configured. The system may accept "
                           "unwanted connections.",
                severity=Severity.MEDIUM,
                category="Network Security",
                file_path=None,
                line_number=None,
                evidence="Minimal iptables rules",
                remediation="Configure proper firewall rules with iptables or ufw",
                cvss_score=5.3,
                cwe_id="CWE-284"
            ))

        # Check if IPv6 is configured but not properly secured
        ipv6 = self._run_command(['sysctl', '-n', 'net.ipv6.conf.all.disable_ipv6'])
        if ipv6.strip() == '0':
            # IPv6 is enabled - check if it's actually needed
            pass  # This is informational only

    def _check_user_security(self):
        """Check user account security"""
        # Check for empty passwords
        try:
            with open('/etc/shadow', 'r') as f:
                for line in f:
                    if ':!!' not in line and ':!' not in line and '::' in line.split(':')[1]:
                        user = line.split(':')[0]
                        self.vulnerabilities.append(Vulnerability(
                            id="SYS-USER-001",
                            title=f"Empty Password: {user}",
                            description=f"User {user} has an empty password. Anyone can log in.",
                            severity=Severity.CRITICAL,
                            category="Authentication",
                            file_path="/etc/shadow",
                            line_number=None,
                            evidence=f"User: {user}",
                            remediation=f"Set password: passwd {user}",
                            cvss_score=9.8,
                            cwe_id="CWE-287"
                        ))
        except PermissionError:
            pass

        # Check for sudoers without password
        sudoers = self._run_command(['grep', '-r', 'NOPASSWD', '/etc/sudoers.d/', '/etc/sudoers'], timeout=5)
        if sudoers.strip():
            self.vulnerabilities.append(Vulnerability(
                id="SYS-SUDO-001",
                title="Passwordless Sudo Configured",
                description="NOPASSWD in sudoers allows privilege escalation without authentication.",
                severity=Severity.HIGH,
                category="Privilege Escalation",
                file_path="/etc/sudoers",
                line_number=None,
                evidence=sudoers.strip()[:200],
                remediation="Remove NOPASSWD from sudoers entries",
                cvss_score=8.4,
                cwe_id="CWE-306"
            ))

    def _check_logging(self):
        """Check logging configuration"""
        # Check if auditd is running
        auditd = self._run_command(['systemctl', 'is-active', 'auditd'], timeout=5)
        if auditd.strip() != 'active':
            self.vulnerabilities.append(Vulnerability(
                id="SYS-LOG-001",
                title="System Auditing Not Active",
                description="auditd is not running. Security events may not be logged, "
                           "hindering incident response and forensics.",
                severity=Severity.MEDIUM,
                category="Logging",
                file_path=None,
                line_number=None,
                evidence="auditd not active",
                remediation="Install and enable auditd: apt install auditd && systemctl enable auditd",
                cvss_score=5.0,
                cwe_id="CWE-778"
            ))


class ReportGenerator:
    """Generates scan reports in multiple formats"""
    
    def __init__(self, vulnerabilities: List[Vulnerability]):
        self.vulnerabilities = vulnerabilities
        self.timestamp = datetime.now()

    def generate_console_report(self) -> str:
        """Generate colored console report"""
        lines = []
        lines.append("=" * 80)
        lines.append(" " * 20 + "VULNSCANX SECURITY SCAN REPORT")
        lines.append("=" * 80)
        lines.append(f"Scan Time: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Total Vulnerabilities: {len(self.vulnerabilities)}")
        lines.append("")

        # Summary by severity
        severity_counts = {s: 0 for s in Severity}
        for v in self.vulnerabilities:
            severity_counts[v.severity] += 1

        lines.append("-" * 40)
        lines.append("SEVERITY SUMMARY")
        lines.append("-" * 40)
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            color = sev.color()
            reset = "\033[0m"
            lines.append(f"  {color}{sev.value:10}{reset}: {severity_counts[sev]:4}")
        lines.append("")

        # Group by category
        categories = {}
        for v in self.vulnerabilities:
            cat = v.category
            if cat not in categories:
                categories[cat] = []
            categories[cat].append(v)

        for category, vulns in sorted(categories.items()):
            lines.append("-" * 80)
            lines.append(f"CATEGORY: {category} ({len(vulns)} findings)")
            lines.append("-" * 80)
            
            for v in sorted(vulns, key=lambda x: (
                {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, 
                 Severity.LOW: 3, Severity.INFO: 4}[x.severity]
            )):
                color = v.severity.color()
                reset = "\033[0m"
                
                lines.append("")
                lines.append(f"{color}[{v.severity.value}]{reset} {v.id}: {v.title}")
                lines.append(f"  File: {v.file_path or 'N/A'}")
                if v.line_number:
                    lines.append(f"  Line: {v.line_number}")
                lines.append(f"  CWE: {v.cwe_id or 'N/A'}")
                if v.cvss_score:
                    lines.append(f"  CVSS: {v.cvss_score}")
                lines.append(f"  Description: {v.description}")
                lines.append(f"  Evidence: {v.evidence[:150]}")
                lines.append(f"  Remediation: {v.remediation}")
                if v.references:
                    lines.append(f"  References: {', '.join(v.references)}")

        lines.append("")
        lines.append("=" * 80)
        lines.append("END OF REPORT")
        lines.append("=" * 80)
        
        return '\n'.join(lines)

    def generate_json_report(self) -> str:
        """Generate JSON report"""
        report = {
            'scanner': 'VulnScanX',
            'version': '1.0.0',
            'timestamp': self.timestamp.isoformat(),
            'summary': {
                'total': len(self.vulnerabilities),
                'critical': sum(1 for v in self.vulnerabilities if v.severity == Severity.CRITICAL),
                'high': sum(1 for v in self.vulnerabilities if v.severity == Severity.HIGH),
                'medium': sum(1 for v in self.vulnerabilities if v.severity == Severity.MEDIUM),
                'low': sum(1 for v in self.vulnerabilities if v.severity == Severity.LOW),
                'info': sum(1 for v in self.vulnerabilities if v.severity == Severity.INFO),
            },
            'vulnerabilities': [v.to_dict() for v in self.vulnerabilities]
        }
        return json.dumps(report, indent=2)

    def generate_html_report(self) -> str:
        """Generate HTML report"""
        escape = html.escape
        severity_colors = {
            Severity.CRITICAL: '#dc2626',
            Severity.HIGH: '#ea580c',
            Severity.MEDIUM: '#ca8a04',
            Severity.LOW: '#2563eb',
            Severity.INFO: '#0891b2',
        }

        vuln_rows = []
        for v in sorted(self.vulnerabilities, key=lambda x: (
            {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, 
             Severity.LOW: 3, Severity.INFO: 4}[x.severity]
        )):
            color = severity_colors.get(v.severity, '#666')
            vuln_rows.append(f"""
            <tr style="border-bottom: 1px solid #e5e7eb;">
                <td style="padding: 12px; color: {color}; font-weight: bold;">{v.severity.value}</td>
                <td style="padding: 12px; font-family: monospace; font-size: 0.9em;">{escape(v.id)}</td>
                <td style="padding: 12px;">{escape(v.title)}</td>
                <td style="padding: 12px; font-family: monospace; font-size: 0.85em;">{escape(str(v.file_path or 'N/A'))}{escape(f':{v.line_number}' if v.line_number else '')}</td>
                <td style="padding: 12px;">{escape(str(v.cwe_id or 'N/A'))}</td>
            </tr>
            """)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VulnScanX Security Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f3f4f6; color: #1f2937; line-height: 1.6; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        .header {{ background: linear-gradient(135deg, #1e3a5f 0%, #0f172a 100%); color: white; padding: 40px; border-radius: 12px; margin-bottom: 24px; }}
        .header h1 {{ font-size: 2.5em; margin-bottom: 8px; }}
        .header p {{ opacity: 0.9; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 16px; margin-bottom: 24px; }}
        .card {{ background: white; padding: 24px; border-radius: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); text-align: center; }}
        .card.critical {{ border-top: 4px solid #dc2626; }}
        .card.high {{ border-top: 4px solid #ea580c; }}
        .card.medium {{ border-top: 4px solid #ca8a04; }}
        .card.low {{ border-top: 4px solid #2563eb; }}
        .card.info {{ border-top: 4px solid #0891b2; }}
        .card .number {{ font-size: 2.5em; font-weight: bold; margin: 8px 0; }}
        .card.critical .number {{ color: #dc2626; }}
        .card.high .number {{ color: #ea580c; }}
        .card.medium .number {{ color: #ca8a04; }}
        .card.low .number {{ color: #2563eb; }}
        .card.info .number {{ color: #0891b2; }}
        table {{ width: 100%; background: white; border-radius: 12px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
        th {{ background: #f9fafb; padding: 16px; text-align: left; font-weight: 600; color: #6b7280; font-size: 0.875em; text-transform: uppercase; letter-spacing: 0.05em; }}
        td {{ padding: 16px; }}
        tr:hover {{ background: #f9fafb; }}
        .details {{ background: white; margin: 16px 0; padding: 24px; border-radius: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
        .details h3 {{ margin-bottom: 12px; color: #1e3a5f; }}
        .details pre {{ background: #f3f4f6; padding: 16px; border-radius: 8px; overflow-x: auto; font-size: 0.875em; }}
        .footer {{ text-align: center; padding: 40px; color: #6b7280; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 VulnScanX Security Report</h1>
            <p>Generated on {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')} | {len(self.vulnerabilities)} vulnerabilities found</p>
        </div>
        
        <div class="summary">
            <div class="card critical">
                <div>CRITICAL</div>
                <div class="number">{sum(1 for v in self.vulnerabilities if v.severity == Severity.CRITICAL)}</div>
            </div>
            <div class="card high">
                <div>HIGH</div>
                <div class="number">{sum(1 for v in self.vulnerabilities if v.severity == Severity.HIGH)}</div>
            </div>
            <div class="card medium">
                <div>MEDIUM</div>
                <div class="number">{sum(1 for v in self.vulnerabilities if v.severity == Severity.MEDIUM)}</div>
            </div>
            <div class="card low">
                <div>LOW</div>
                <div class="number">{sum(1 for v in self.vulnerabilities if v.severity == Severity.LOW)}</div>
            </div>
            <div class="card info">
                <div>INFO</div>
                <div class="number">{sum(1 for v in self.vulnerabilities if v.severity == Severity.INFO)}</div>
            </div>
        </div>

        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>ID</th>
                    <th>Title</th>
                    <th>Location</th>
                    <th>CWE</th>
                </tr>
            </thead>
            <tbody>
                {''.join(vuln_rows)}
            </tbody>
        </table>

        <div class="details">
            <h3>Detailed Findings</h3>
            {' '.join([f'''
            <div style="margin-bottom: 24px; padding: 16px; border-left: 4px solid {severity_colors.get(v.severity, '#666')}; background: #f9fafb; border-radius: 0 8px 8px 0;">
                <h4 style="color: {severity_colors.get(v.severity, '#666')};">[{escape(v.severity.value)}] {escape(v.id)}: {escape(v.title)}</h4>
                <p><strong>Description:</strong> {escape(v.description)}</p>
                <p><strong>File:</strong> {escape(str(v.file_path or 'N/A'))}{escape(f':{v.line_number}' if v.line_number else '')}</p>
                <p><strong>Evidence:</strong> <code>{escape(v.evidence[:200])}</code></p>
                <p><strong>Remediation:</strong> {escape(v.remediation)}</p>
                {f'<p><strong>CVSS Score:</strong> {v.cvss_score}</p>' if v.cvss_score else ''}
                {f'<p><strong>CWE:</strong> {v.cwe_id}</p>' if v.cwe_id else ''}
            </div>
            ''' for v in sorted(self.vulnerabilities, key=lambda x: ({Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}[x.severity]))])}
        </div>

        <div class="footer">
            <p>Generated by VulnScanX v1.0.0 | Open Source Vulnerability Scanner</p>
            <p><a href="https://github.com/yourusername/vulnscanx">github.com/yourusername/vulnscanx</a></p>
        </div>
    </div>
</body>
</html>"""

    def generate_sarif(self) -> str:
        """Generate SARIF format for CI/CD integration"""
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "VulnScanX",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/yourusername/vulnscanx",
                        "rules": []
                    }
                },
                "results": []
            }]
        }

        rules = {}
        for v in self.vulnerabilities:
            rule_id = v.id
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": v.title,
                    "shortDescription": {"text": v.title},
                    "fullDescription": {"text": v.description},
                    "defaultConfiguration": {
                        "level": "error" if v.severity in (Severity.CRITICAL, Severity.HIGH) else 
                                "warning" if v.severity == Severity.MEDIUM else "note"
                    },
                    "properties": {
                        "tags": [v.category, v.cwe_id or "security"],
                        "security-severity": str(v.cvss_score or "5.0")
                    }
                }
            
            result = {
                "ruleId": rule_id,
                "message": {"text": v.description},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": v.file_path or "unknown"},
                        "region": {
                            "startLine": v.line_number or 1,
                            "snippet": {"text": v.evidence[:200]}
                        }
                    }
                }]
            }
            sarif["runs"][0]["results"].append(result)

        sarif["runs"][0]["tool"]["driver"]["rules"] = list(rules.values())
        return json.dumps(sarif, indent=2)


class VulnScanX:
    """Main scanner orchestrator"""
    
    VERSION = "1.0.0"
    
    def __init__(self):
        self.engines: List[ScanEngine] = [
            BinarySecurityScanner(),
            ConfigurationScanner(),
            SourceCodeScanner(),
            DependencyScanner(),
            NetworkScanner(),
            ContainerScanner(),
            DataFlowScanner(),
            SystemSecurityScanner(),
        ]
        self.all_vulnerabilities: List[Vulnerability] = []

    def scan(self, target: str, engines: Optional[List[str]] = None) -> List[Vulnerability]:
        """Run scan with selected engines"""
        self.all_vulnerabilities = []
        
        selected_engines = self.engines
        if engines:
            aliases = {
                'binary': 'binary security',
                'config': 'configuration security',
                'source': 'source code security',
                'dependency': 'dependency security',
                'dependencies': 'dependency security',
                'network': 'network security',
                'container': 'container security',
                'dataflow': 'data flow security',
                'flow': 'data flow security',
                'system': 'system security',
            }
            requested = {
                aliases.get(engine.strip().lower(), engine.strip().lower())
                for engine in engines
            }
            selected_engines = [
                engine for engine in self.engines
                if engine.name.lower() in requested
            ]

            unknown = requested - {engine.name.lower() for engine in self.engines}
            if unknown:
                raise ValueError(
                    "Unknown engine(s): " + ', '.join(sorted(unknown)) +
                    ". Choose binary, config, source, dependency, network, container, dataflow, or system."
                )

        for engine in selected_engines:
            logger.info(f"Running {engine.name} engine...")
            try:
                vulns = engine.scan(target)
                self.all_vulnerabilities.extend(vulns)
                logger.info(f"  Found {len(vulns)} issues")
            except Exception as e:
                logger.error(f"Engine {engine.name} failed: {e}")

        # Sort by severity
        severity_order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, 
                         Severity.LOW: 3, Severity.INFO: 4}
        self.all_vulnerabilities.sort(key=lambda v: severity_order[v.severity])
        
        return self.all_vulnerabilities

    def generate_report(self, format: str = 'console', output_file: Optional[str] = None) -> str:
        """Generate report in specified format"""
        generator = ReportGenerator(self.all_vulnerabilities)
        
        if format == 'console':
            report = generator.generate_console_report()
        elif format == 'json':
            report = generator.generate_json_report()
        elif format == 'html':
            report = generator.generate_html_report()
        elif format == 'sarif':
            report = generator.generate_sarif()
        else:
            raise ValueError(f"Unknown format: {format}")

        if output_file:
            with open(output_file, 'w') as f:
                f.write(report)
            logger.info(f"Report saved to {output_file}")

        return report


def main():
    parser = argparse.ArgumentParser(
        description='VulnScanX - Advanced Linux Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s /usr/bin/ls                    # Scan a binary
  %(prog)s /etc/ssh                       # Scan configuration directory
  %(prog)s /home/user/project           # Scan source code
  %(prog)s --system                     # Run system security scan
  %(prog)s -f html -o report.html /app  # Generate HTML report
  %(prog)s --engines binary,config /bin # Scan with specific engines

Scan Engines:
  binary      - ELF binary hardening and vulnerability analysis
  config      - Configuration file security misconfigurations
  source      - Static source code analysis
    dependency  - Dependency checks against the OSV vulnerability database
    network     - Bounded TCP scan of an explicitly authorized host
    container   - Dockerfile or local image security checks
    dataflow    - Tainted-input analysis for Python and C/C++
  system      - Linux system security configuration

Report Formats:
  console     - Colored terminal output (default)
  json        - Machine-readable JSON
  html        - Rich HTML report with visualizations
  sarif       - SARIF for CI/CD integration (GitHub/GitLab)
        """
    )
    
    parser.add_argument('target', nargs='?', default='.',
                       help='Target file or directory to scan (default: current directory)')
    parser.add_argument('-e', '--engines', 
                       help='Comma-separated list of engines to use (default: all)')
    parser.add_argument('-f', '--format', choices=['console', 'json', 'html', 'sarif'],
                       default='console', help='Output format (default: console)')
    parser.add_argument('-o', '--output', help='Output file path')
    parser.add_argument('--system', action='store_true',
                       help='Run system security scan (ignores target)')
    parser.add_argument('--dependencies', action='store_true',
                       help='Query OSV for vulnerable dependencies in project manifests')
    parser.add_argument('--network', action='store_true',
                       help='Enable a TCP scan of --network-target (explicit authorization required)')
    parser.add_argument('--network-target', default='127.0.0.1',
                       help='Host for --network (default: 127.0.0.1)')
    parser.add_argument('--ports', default='1-1024',
                       help='TCP ports/ranges for --network (default: 1-1024)')
    parser.add_argument('--container', action='store_true',
                       help='Enable Dockerfile or local image inspection without running containers')
    parser.add_argument('--dataflow', action='store_true',
                       help='Enable AST/data-flow analysis for Python and C/C++')
    parser.add_argument('-q', '--quiet', action='store_true',
                       help='Suppress non-error output')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Enable verbose/debug output')
    parser.add_argument('--version', action='version', version=f'%(prog)s {VulnScanX.VERSION}')

    args = parser.parse_args()

    # Configure logging
    if args.quiet:
        logging.getLogger().setLevel(logging.ERROR)
    elif args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    scanner = VulnScanX()

    if args.dependencies:
        dependency_engine = next(
            engine for engine in scanner.engines if isinstance(engine, DependencyScanner)
        )
        dependency_engine.query_database = True

    network_engine = next(engine for engine in scanner.engines if isinstance(engine, NetworkScanner))
    if args.network:
        network_engine.enabled = True
        network_engine.configure(args.network_target, args.ports)
    container_engine = next(engine for engine in scanner.engines if isinstance(engine, ContainerScanner))
    container_engine.enabled = args.container

    # Determine engines
    engines = None
    if args.engines:
        engines = [e.strip() for e in args.engines.split(',')]
        if args.dependencies and 'dependency' not in [engine.lower() for engine in engines]:
            engines.append('dependency')
        if args.network and 'network' not in [engine.lower() for engine in engines]:
            engines.append('network')
        if args.container and 'container' not in [engine.lower() for engine in engines]:
            engines.append('container')
        if args.dataflow and 'dataflow' not in [engine.lower() for engine in engines]:
            engines.append('dataflow')
    elif args.dataflow:
        engines = ['dataflow']
    elif args.container:
        engines = ['container']
    elif args.network:
        engines = ['network']

    # Determine target
    target = '/'
    if args.system:
        target = '/'
        engines = ['system'] if not engines else engines
    else:
        target = args.target

    # Validate target
    image_target = args.container and not os.path.exists(target)
    if not os.path.exists(target) and not image_target:
        logger.error(f"Target does not exist: {target}")
        sys.exit(1)

    # Run scan
    logger.info(f"VulnScanX v{VulnScanX.VERSION}")
    logger.info(f"Scanning: {target}")
    if engines:
        logger.info(f"Engines: {', '.join(engines)}")

    try:
        vulnerabilities = scanner.scan(target, engines)
    except ValueError as error:
        logger.error(str(error))
        sys.exit(2)

    # Generate report
    report = scanner.generate_report(args.format, args.output)
    
    if args.format == 'console' and not args.output:
        print(report)
    elif args.format != 'console' and not args.output:
        print(report)

    # Exit code based on severity
    critical = sum(1 for v in vulnerabilities if v.severity == Severity.CRITICAL)
    high = sum(1 for v in vulnerabilities if v.severity == Severity.HIGH)
    
    if critical > 0:
        sys.exit(2)
    elif high > 0:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == '__main__':
    main()