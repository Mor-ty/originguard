import tomllib
from pathlib import Path

import originguard

PROJECT = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]


def test_version_matches_project_file():
    assert originguard.__version__ == PROJECT["version"]


def test_core_has_no_runtime_dependencies():
    """Every dependency is code our users must trust. Adding one should be a decision."""
    assert PROJECT["dependencies"] == []
