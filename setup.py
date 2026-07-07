"""Legacy setuptools entrypoint for environments that still invoke setup.py.

The canonical project metadata lives in ``pyproject.toml`` and the package is
built by ``poetry-core``. This file is intentionally small and mirrors the
runtime metadata needed by older tooling that has not fully migrated to PEP 517.
"""

from __future__ import annotations

from pathlib import Path

from setuptools import find_packages, setup


ROOT = Path(__file__).parent
README = ROOT / "README.md"


setup(
    name="idu-service-auth",
    version="0.1.0",
    description=(
        "Async Keycloak client_credentials token client for service-to-service "
        "authentication."
    ),
    long_description=README.read_text(encoding="utf-8") if README.exists() else "",
    long_description_content_type="text/markdown",
    author="IDU lab",
    author_email="idu@itmo.ru",
    packages=find_packages(exclude=("tests", "tests.*", "examples", "examples.*")),
    include_package_data=True,
    package_data={"idu_service_auth": ["py.typed"]},
    python_requires=">=3.11",
    install_requires=[
        "aiohttp>=3.14,<4.0",
    ],
    keywords=[
        "asyncio",
        "keycloak",
        "machine-to-machine",
        "oauth2",
        "service-auth",
    ],
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Framework :: AsyncIO",
        "Intended Audience :: Developers",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.12",
        "Typing :: Typed",
    ],
)
