"""
setup.py for SupplyGuard.

Install with:
    pip install -e .

This installs the `supply-guard` CLI command.
"""

from setuptools import setup, find_packages

with open("README.md", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="supply-guard",
    version="0.1.0",
    description="Detect malicious dependency updates in CI/CD pipelines",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="SupplyGuard Contributors",
    license="MIT",
    python_requires=">=3.9",

    packages=find_packages(exclude=["tests*"]),

    # No required third-party dependencies — uses stdlib only.
    # Optional extras for config file support and LLM backends:
    extras_require={
        "yaml":      ["pyyaml>=6.0"],
        "openai":    ["openai>=1.0"],
        "anthropic": ["anthropic>=0.25"],
        "all":       ["pyyaml>=6.0", "openai>=1.0", "anthropic>=0.25"],
    },

    entry_points={
        "console_scripts": [
            "supply-guard=supply_guard.cli:main",
        ],
    },

    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Software Development :: Build Tools",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],

    keywords="security supply-chain dependencies ci cd scanning",
    project_urls={
        "Bug Reports": "https://github.com/socpankaj/SupplyGuard/issues",
        "Source":      "https://github.com/socpankaj/SupplyGuard",
    },
)
