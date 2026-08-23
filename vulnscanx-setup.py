#!/usr/bin/env python3
"""
Setup script for VulnScanX
"""

import os

from setuptools import setup

readme_path = "README.md" if os.path.exists("README.md") else "vulnscanx-readme.md"
with open(readme_path, "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="vulnscanx",
    version="1.0.0",
    author="Your Name",
    author_email="your.email@example.com",
    description="Advanced Linux Vulnerability Scanner",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/vulnscanx",
    py_modules=["vulnscanx"],
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "Topic :: System :: Systems Administration",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: POSIX :: Linux",
    ],
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "vulnscanx=vulnscanx:main",
        ],
    },
    keywords="security vulnerability scanner linux elf binary static-analysis",
    project_urls={
        "Bug Reports": "https://github.com/yourusername/vulnscanx/issues",
        "Source": "https://github.com/yourusername/vulnscanx",
    },
)