"""The public template and the settings reference must describe every setting accurately."""

from __future__ import annotations

import re
from pathlib import Path

from dotenv import dotenv_values

from relay_shell.config import Settings


def test_template_covers_settings_and_matches_defaults(clean_env: None) -> None:
    template = Path(__file__).resolve().parents[1] / ".env.example"
    # Parse data only; never source the template or load a private .env.
    values = dotenv_values(template, interpolate=False)
    prefix = str(Settings.model_config["env_prefix"])
    expected = {prefix + name.upper() for name in Settings.model_fields}
    # Edge variables belong to the installer/Caddy rather than Settings.
    edge = {
        "RELAY_SHELL_EDGE_DOMAIN",
        "RELAY_SHELL_EDGE_ACME_EMAIL",
        "RELAY_SHELL_EDGE_CLIENT_CIDRS",
        "RELAY_SHELL_EDGE_UPSTREAM",
        "RELAY_SHELL_EDGE_ACME_CA",
    }
    assert set(values) == expected | edge
    configured = Settings(
        _env_file=None,
        **{name: values[prefix + name.upper()] for name in Settings.model_fields},
    )
    assert configured.model_dump() == Settings(_env_file=None).model_dump()


def test_settings_reference_lists_every_setting_with_its_default(clean_env: None) -> None:
    guide = Path(__file__).resolve().parents[1] / "docs/deployment.md"
    section = guide.read_text(encoding="utf-8").split("\n### 8c. Settings reference\n", 1)[1]
    section = section.split("\n### ", 1)[0]
    rows = re.findall(r"^\| `([A-Z0-9_]+)` \| (?:`([^`]*)`|empty)", section, re.MULTILINE)
    assert sorted(name for name, _ in rows) == sorted(n.upper() for n in Settings.model_fields)
    documented = Settings(_env_file=None, **{name.lower(): default for name, default in rows})
    assert documented.model_dump() == Settings(_env_file=None).model_dump()
