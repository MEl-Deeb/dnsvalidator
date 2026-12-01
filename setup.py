"""Package setup for DNSValidator."""

from pathlib import Path

from setuptools import find_packages, setup

BASE_DIR = Path(__file__).resolve().parent


# Fallback dependency pins, used only if the requirements files are unavailable
# (for example when setup.py is executed from an incomplete source tree).
# Keep these in sync with requirements.txt / test-requirements.txt.
RUNTIME_FALLBACK = [
    "requests>=2.31.0",
    "dnspython>=2.6.1",
    "colorclass>=2.2.2",
    "netaddr>=0.10.1",
]
TEST_FALLBACK = ["pytest>=7.4"] + RUNTIME_FALLBACK


def read_file(name: str, fallback: str = "") -> str:
    path = BASE_DIR / name
    if not path.is_file():
        return fallback
    return path.read_text(encoding="utf-8")


def dependencies(name: str, fallback=()):
    text = read_file(name)
    if not text:
        return list(fallback)
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(stripped)
    return lines or list(fallback)


# Read version without importing package (avoids importing runtime deps at build time).
version_ns = {}
exec((BASE_DIR / "dnsvalidator" / "lib" / "core" / "__version__.py").read_text(encoding="utf-8"), version_ns)

setup(
    name="DNSValidator",
    # SPDX license expression (GPLv3, matching the bundled LICENSE file).
    license="GPL-3.0-only",
    license_files=("LICENSE",),
    description="Maintains a list of DNS servers useful for brute forcing.",
    long_description=read_file("README.md", "DNSValidator: validate public DNS resolvers against trusted baselines."),
    long_description_content_type="text/markdown",
    # Original upstream authors are credited here and in the runtime banner.
    author="vortexau and codingo",
    version=version_ns["__version__"],
    author_email="",
    url="https://github.com/MEl-Deeb/dnsvalidator",
    project_urls={
        "Source": "https://github.com/MEl-Deeb/dnsvalidator",
        "Upstream": "https://github.com/vortexau/dnsvalidator",
        "Credits": "https://github.com/vortexau/dnsvalidator/blob/master/CREDITS.md",
    },
    classifiers=[
        "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    packages=find_packages(exclude=("tests", "tests.*")),
    package_data={"dnsvalidator": ["*.txt"]},
    entry_points={"console_scripts": ["dnsvalidator = dnsvalidator.dnsvalidator:main"]},
    python_requires=">=3.8",
    install_requires=dependencies("requirements.txt", RUNTIME_FALLBACK),
    extras_require={"test": dependencies("test-requirements.txt", TEST_FALLBACK)},
    include_package_data=True,
)
