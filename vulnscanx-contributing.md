# Contributing to VulnScanX

Thank you for your interest in contributing to VulnScanX! This document provides guidelines for contributing.

## How to Contribute

### Reporting Bugs

1. Check if the bug has already been reported in [Issues](../../issues)
2. Open a new issue with:
   - Clear description of the bug
   - Steps to reproduce
   - Expected vs actual behavior
   - System information (OS, Python version)
   - Sample file that triggers the issue (if applicable)

### Suggesting Enhancements

1. Open an issue describing:
   - The enhancement idea
   - Why it would be useful
   - Possible implementation approach

### Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Add tests if applicable
5. Update documentation
6. Commit with clear messages (`git commit -m 'Add feature: description'`)
7. Push to your fork (`git push origin feature/amazing-feature`)
8. Open a Pull Request

## Development Setup

```bash
git clone https://github.com/yourusername/vulnscanx.git
cd vulnscanx
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt  # if available
```

## Code Style

- Follow PEP 8
- Use type hints where practical
- Add docstrings for functions and classes
- Keep functions focused and under 50 lines when possible

## Adding New Checks

When adding new vulnerability checks:

1. **Choose the right engine**: Binary, Config, Source, or System
2. **Include metadata**:
   - Unique ID (format: `ENG-###`)
   - CWE ID
   - CVSS score (if applicable)
   - Clear title and description
   - Specific evidence
   - Actionable remediation

3. **Example vulnerability**:
```python
Vulnerability(
    id="BIN-999",
    title="New Security Check",
    description="Detailed explanation of the vulnerability...",
    severity=Severity.HIGH,
    category="Category Name",
    file_path=target,
    line_number=None,
    evidence="What was found",
    remediation="How to fix it",
    cvss_score=7.5,
    cwe_id="CWE-XXX"
)
```

## Testing

Test your changes with:
```bash
# Test on sample files
python3 vulnscanx.py -v /path/to/test/files

# Verify all engines work
python3 vulnscanx.py --engines binary,config,source,system /

# Check report generation
python3 vulnscanx.py -f html -o test.html /path/to/test
```

## License

By contributing, you agree that your contributions will be licensed under the MIT License.