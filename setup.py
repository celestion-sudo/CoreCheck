#!/usr/bin/env python3
"""Packaging metadata for VulnScanX."""

from pathlib import Path
from setuptools import setup

root = Path(__file__).parent
setup(
    name="vulnscanx",
    version="1.0.0",
    description="A local Linux vulnerability and security hardening scanner",
    long_description=(root / "README.md").read_text(encoding="utf-8"),
    long_description_content_type="text/markdown",
    py_modules=["vulnscanx"],
    python_requires=">=3.8",
    entry_points={"console_scripts": ["vulnscanx=vulnscanx:main"]},
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: POSIX :: Linux",
        "Topic :: Security",
    ],
)
