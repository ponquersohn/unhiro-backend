"""What the platform dialog tells people a credential needs."""

import json
from pathlib import Path

import pytest

from app.api.schemas.platforms import AllPlatformRequests, config_schema
from app.integrations.registry import PlatformRegistry

DEFINITIONS = dict(PlatformRegistry().iterate_platforms())
ADDABLE = [name for name in AllPlatformRequests if name != "system"]


@pytest.mark.parametrize("platform_type", ADDABLE)
def test_every_platform_says_what_access_it_needs(platform_type):
    shown = DEFINITIONS[platform_type].to_dict()
    assert shown["guide"].startswith("## Set up")
    assert any(item["required"] for item in shown["access"])
    assert all(item["name"] and item["purpose"] for item in shown["access"])


@pytest.mark.parametrize("platform_type", ADDABLE)
def test_platform_text_does_not_point_at_repository_files(platform_type):
    text = json.dumps([DEFINITIONS[platform_type].to_dict(), config_schema(platform_type)], default=str)
    assert ".md" not in text and "docs/" not in text


def test_entra_permissions_match_the_documentation():
    page = (Path(__file__).parents[1] / "docs/required-permissions.md").read_text()
    section = page.split("## Microsoft Entra ID poll")[1].split("\n## ")[0]
    documented = {line.split("`")[1]: "| Yes |" in line for line in section.splitlines() if line.startswith("| `")}
    assert {a.name: a.required for a in DEFINITIONS["entraid"].access} == documented
