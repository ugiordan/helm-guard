"""Static parser for Helm charts.

Tier 1: Structured YAML (Chart.yaml, values.yaml, Chart.lock, values.schema.json)
Tier 2: Unrendered template files
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from ruamel.yaml import YAML


@dataclass
class TemplateFile:
    """A Helm template file with its raw text content."""
    path: str
    content: str


@dataclass
class ChartInfo:
    """Parsed Helm chart data across all tiers."""
    chart_yaml: dict[str, Any]
    values_yaml: dict[str, Any]
    values_schema: dict[str, Any] | None
    chart_lock: dict[str, Any] | None
    template_files: list[TemplateFile]
    has_prov: bool
    chart_dir: str


def _load_yaml(path: Path) -> dict[str, Any] | None:
    """Load a YAML file using round-trip mode to preserve line numbers.

    Returns a ``CommentedMap`` (dict subclass) whose values have ``.lc``
    attributes with source line/column information.  Falls back to an
    empty dict for non-dict documents and ``None`` for missing/broken files.
    """
    if not path.exists() or not path.is_file() or path.is_symlink():
        return None
    yaml = YAML(typ="rt")
    try:
        with open(path) as f:
            data = yaml.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return None


def _load_json(path: Path) -> dict[str, Any] | None:
    """Load a JSON file, returning None if it does not exist or fails."""
    if not path.exists() or not path.is_file() or path.is_symlink():
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


def _find_template_files(chart_dir: Path) -> list[TemplateFile]:
    """Find and read all template files (Tier 2: raw text, no YAML parsing)."""
    templates_dir = chart_dir / "templates"
    if templates_dir.is_symlink() or not templates_dir.is_dir():
        return []

    result = []
    for path in sorted(templates_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            result.append(TemplateFile(path=str(path), content=content))
        except OSError:
            continue
    return result


def read_bundled_file(chart_dir: str, name: str) -> TemplateFile | None:
    """Read a literal file from the chart, declining uncertain package membership."""
    # Native Windows paths (drive letters, backslashes) escape the chart root
    # when joined by the host Path, even though PurePosixPath treats them as
    # ordinary relative names (CWE-22).
    if "\\" in name or re.match(r"^[A-Za-z]:", name):
        return None
    relative = PurePosixPath(name)
    if (relative.is_absolute() or not relative.parts or relative.as_posix() != name
            or ".." in relative.parts or relative.parts[0] in {"templates", "charts"}
            or name in {"Chart.yaml", "Chart.lock", "values.yaml", "values.schema.json"}):
        return None
    root = Path(chart_dir)
    paths = [root.joinpath(*relative.parts[:end]) for end in range(1, len(relative.parts) + 1)]
    ignore_file = root / ".helmignore"
    try:
        if any(path.is_symlink() for path in paths) or not paths[-1].is_file():
            return None
        if ignore_file.is_symlink():
            return None
        if ignore_file.is_file():
            for line in ignore_file.read_text(encoding="utf-8-sig").splitlines():
                pattern = line.strip()
                if not pattern or pattern.startswith("#"):
                    continue
                # Decline rules whose matching differs from simple filepath globs.
                if pattern.startswith("!") or any(char in pattern for char in ("**", "\\", "[")):
                    return None
                directory_only = pattern.endswith("/")
                rooted = pattern.startswith("/")
                pattern = pattern.strip("/")
                for path in paths[:-1] if directory_only else paths:
                    if rooted or "/" in pattern:
                        segments = path.relative_to(root).parts
                        patterns = pattern.split("/")
                        matches = len(segments) == len(patterns) and all(
                            fnmatch.fnmatchcase(segment, glob)
                            for segment, glob in zip(segments, patterns)
                        )
                    else:
                        matches = fnmatch.fnmatchcase(path.name, pattern)
                    if matches:
                        return None
        if paths[-1].stat().st_size > 1024 * 1024:
            return None
        return TemplateFile(str(paths[-1]), paths[-1].read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return None


def parse_chart_dir(path: str | Path) -> ChartInfo:
    """Parse a Helm chart directory into a ChartInfo dataclass.

    Tier 1: Parse Chart.yaml, values.yaml, Chart.lock, values.schema.json as YAML/JSON.
    Tier 2: Read template files as raw text for regex scanning.
    """
    chart_dir = Path(path)

    chart_yaml = _load_yaml(chart_dir / "Chart.yaml") or {}
    values_yaml = _load_yaml(chart_dir / "values.yaml") or {}
    values_schema = _load_json(chart_dir / "values.schema.json")
    chart_lock = _load_yaml(chart_dir / "Chart.lock")

    template_files = _find_template_files(chart_dir)

    # Check for provenance file (.prov)
    has_prov = False
    if chart_dir.is_dir():
        has_prov = any(
            p.suffix == ".prov"
            for p in chart_dir.iterdir()
            if p.is_file()
        )

    return ChartInfo(
        chart_yaml=chart_yaml,
        values_yaml=values_yaml,
        values_schema=values_schema,
        chart_lock=chart_lock,
        template_files=template_files,
        has_prov=has_prov,
        chart_dir=str(chart_dir),
    )
