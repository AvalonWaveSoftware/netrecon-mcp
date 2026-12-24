"""Verify the runtime MCP dependency remains capped below version 2."""

import tomllib
from pathlib import Path


def test_mcp_runtime_dependency_cap():
    root = Path(__file__).resolve().parents[1]
    with (root / "pyproject.toml").open("rb") as pyproject:
        project = tomllib.load(pyproject)["project"]

    dependencies = project["dependencies"]
    mcp_requirements = [dependency for dependency in dependencies if dependency.startswith("mcp")]
    assert len(mcp_requirements) == 1
    assert len(dependencies) == 5
    assert set(dependencies) == {
        "mcp>=1.26.0,<2", "uvicorn>=0.30", "cryptography>=42.0",
        "PyJWT[crypto]>=2.8,<3", "httpx>=0.27",
    }

    specifiers = set(mcp_requirements[0][len("mcp"):].split(","))
    assert {">=1.26.0", "<2"} <= specifiers

    minimum = tuple(int(part) for part in ">=1.26.0"[2:].split("."))
    upper_bound = tuple(int(part) for part in "<2"[1:].split("."))
    assert (1, 26, 0) >= minimum
    assert not (2, 0, 0) < upper_bound

    assert all(not dependency.startswith("mcp")
               for dependency in project["optional-dependencies"]["dev"])
