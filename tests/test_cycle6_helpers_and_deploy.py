"""Build k deployment regression checks."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_quadlets_keep_mutual_exclusion_and_default_ordering():
    for name, other in (("netrecon-mcp.container", "netrecon-mcp-host.service"),
                        ("netrecon-mcp-host.container", "netrecon-mcp.service")):
        unit = (ROOT / "deploy" / name).read_text()
        assert f"Conflicts={other}" in unit
        assert "DefaultDependencies=false" not in unit
        assert "ExecStartPre=" not in unit
