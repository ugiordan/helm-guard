"""Pinning checks for Helm chart dependencies and image tags."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from helm_guard.checks._common import _finding, register_check, yaml_key_line
from helm_guard.config import ScannerConfig
from helm_guard.parser import ChartInfo

_SEMVER_RANGE_RE = re.compile(r"[~^>=<|]")
_OLM_UNPINNED_CHANNEL_RE = re.compile(
    r"^(stable|fast|alpha|beta|preview|candidate|latest|nightly)$",
    re.IGNORECASE,
)


_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_IMAGE_REFERENCE = re.compile(
    rf"(?:(?:[A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]+)?/)?"
    rf"{_COMPONENT}(?:/{_COMPONENT})*(?::(?P<tag>[\w][\w.-]{{0,127}}))?",
    re.ASCII,
)
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class _Image:
    reference: str
    location: str
    line: int
    split: bool = False


def _image_field(key: str) -> bool:
    key = key.lower().replace("_", "").replace("-", "")
    return key.endswith("image") or key in {"imageoverride", "imageref"}


def _split_image(data: dict, path: str, image_context: bool) -> tuple[_Image | None, set[str]]:
    repository = data.get("repository")
    parts = {"repository", "registry", "tag", "digest"}
    if isinstance(repository, str) and isinstance(data.get("image"), str) and (
        "version" in data or "tag" in data
    ):
        repository = f"{repository.rstrip('/')}/{data['image'].lstrip('/')}"
        parts.update(("image", "version"))
    elif image_context:
        if "repository" not in data:
            repository = data.get("name")
            parts.add("name")
    else:
        return None, set()
    if not isinstance(repository, str) or not repository.strip():
        return None, parts

    field = "repository" if "repository" in data else "name"
    registry = data.get("registry")
    first_segment, slash, _ = repository.partition("/")
    if isinstance(registry, str) and registry and not (
        slash and ("." in first_segment or ":" in first_segment or first_segment == "localhost")
    ):
        repository = f"{registry.rstrip('/')}/{repository}"
    base, separator, _ = repository.partition("@")
    if not separator:
        digest = data.get("digest")
        if isinstance(digest, str) and digest.strip():
            digest = digest.strip()
            if _SHA256.fullmatch(digest):
                # Only the actual template can prove that a separate digest is used.
                return None, parts
            location = f"{path}.digest" if path else "digest"
            return _Image(f"{repository.strip()}@{digest}", location,
                          yaml_key_line(data, "digest"), split=True), parts
        tag_field = "version" if "version" in parts and "tag" not in data else "tag"
        tag = data.get(tag_field)
        if ":" not in base.rsplit("/", 1)[-1]:
            # Numeric tags (tag: 14) load as numbers; normalize to strings so
            # the reference stays scannable. Anything else non-string may be
            # supplied at render time.
            if isinstance(tag, bool) or not isinstance(tag, (str, int, float)):
                return None, parts
            tag = str(tag)
            field = tag_field
            if tag.strip():
                repository = f"{repository}:{tag.strip()}"
    location = f"{path}.{field}" if path else field
    return _Image(repository.strip(), location, yaml_key_line(data, field), split=True), parts


def _iter_configured_images(
    data: Any, path: str = "", image_context: bool = False, depth: int = 0,
) -> Iterator[_Image]:
    if depth >= 64:  # YAML aliases may be recursive.
        return
    if isinstance(data, dict):
        image, consumed = _split_image(data, path, image_context)
        if image is not None:
            yield image
        for key, value in data.items():
            if not isinstance(key, str) or key in consumed or key.lower().startswith("imagepull"):
                continue
            location = f"{path}.{key}" if path else key
            is_image = _image_field(key)
            if is_image and isinstance(value, str):
                yield _Image(value.strip(), location, yaml_key_line(data, key))
            elif isinstance(value, (dict, list)):
                yield from _iter_configured_images(value, location, is_image, depth + 1)
    elif isinstance(data, list):
        for index, value in enumerate(data):
            yield from _iter_configured_images(value, f"{path}[{index}]", image_context, depth + 1)


def _image_findings(chart: ChartInfo, config: ScannerConfig, rule_id: str) -> list[dict]:
    findings = []
    values_path = os.path.join(chart.chart_dir, "values.yaml")
    prefer_floating_rule = config.should_run_check("HLM-PIN-006")
    for image in _iter_configured_images(chart.values_yaml):
        base, separator, digest = image.reference.partition("@")
        parsed = _IMAGE_REFERENCE.fullmatch(base)
        if parsed is None or _SHA256.fullmatch(digest):
            continue
        floating = not separator and parsed["tag"] in (None, "latest")
        use_floating_rule = image.split and floating and prefer_floating_rule
        if (rule_id == "HLM-PIN-006") != use_floating_rule:
            continue
        title = "Floating image tag" if use_floating_rule else "Image without digest pin"
        tag = parsed["tag"]
        # Untagged split references without a digest come from explicit empty strings.
        empty_tag = image.split and floating and tag is None
        if empty_tag:
            if use_floating_rule:
                title = "Empty image tag"
            message = (
                f"Image tag at '{image.location}' is empty and no digest pin is configured. "
                "If the template leaves the image untagged, it can use 'latest'."
            )
        else:
            message = (
                f"Image at '{image.location}' uses '{image.reference}' "
                "without a valid SHA-256 digest."
            )
        findings.append(_finding(
            rule_id, "HIGH" if use_floating_rule else "MEDIUM", title, chart.chart_dir,
            values_path, image.line, message, cwe="CWE-829",
            remediation="Pin the image to its manifest digest using @sha256:<digest>.",
            extra={"path": image.location, "image": image.reference, "tag": "" if empty_tag else tag or "latest"},
        ))
    return findings


def _walk_values_for_channels(
    data: Any,
    path: str = "",
) -> list[tuple[str, str, int]]:
    """Recursively walk values.yaml looking for OLM channel fields.

    Returns list of (dotpath, channel_value, line_number) for keys named
    'channel'.
    """
    results: list[tuple[str, str, int]] = []
    if isinstance(data, dict):
        for key, val in data.items():
            current_path = f"{path}.{key}" if path else key
            if key.lower() == "channel" and isinstance(val, str):
                line = yaml_key_line(data, key)
                results.append((current_path, val, line))
            results.extend(_walk_values_for_channels(val, current_path))
    elif isinstance(data, list):
        for i, item in enumerate(data):
            results.extend(_walk_values_for_channels(item, f"{path}[{i}]"))
    return results


@register_check
def check_dependency_semver_range(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-PIN-001: Chart dependency with SemVer range."""
    findings: list[dict] = []
    deps = chart.chart_yaml.get("dependencies", [])
    if not isinstance(deps, list):
        return findings

    chart_yaml_path = os.path.join(chart.chart_dir, "Chart.yaml")
    for i, dep in enumerate(deps):
        if not isinstance(dep, dict):
            continue
        version = str(dep.get("version", ""))
        name = str(dep.get("name", f"dependency[{i}]"))
        if version and _SEMVER_RANGE_RE.search(version):
            dep_line = yaml_key_line(dep, "version")
            findings.append(_finding(
                rule_id="HLM-PIN-001",
                severity="HIGH",
                title="Chart dependency with SemVer range",
                chart_dir=chart.chart_dir,
                file_path=chart_yaml_path,
                line=dep_line,
                message=f"Dependency '{name}' uses SemVer range '{version}'. Pin to an exact version.",
                cwe="CWE-829",
                remediation=f"Pin dependency '{name}' to an exact version (e.g., version: 1.2.3)",
            ))
    return findings


@register_check
def check_missing_chart_lock(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-PIN-002: Missing Chart.lock when Chart.yaml has dependencies."""
    deps = chart.chart_yaml.get("dependencies", [])
    if not isinstance(deps, list) or not deps:
        return []

    if chart.chart_lock is not None:
        return []

    chart_yaml_path = os.path.join(chart.chart_dir, "Chart.yaml")
    return [_finding(
        rule_id="HLM-PIN-002",
        severity="HIGH",
        title="Missing Chart.lock",
        chart_dir=chart.chart_dir,
        file_path=chart_yaml_path,
        line=1,
        message="Chart has dependencies but no Chart.lock. Run 'helm dependency build' to generate it.",
        cwe="CWE-829",
        remediation="Run 'helm dependency build' to generate Chart.lock",
    )]


@register_check
def check_mutable_image_tag(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-PIN-003: Image without digest pin."""
    return _image_findings(chart, config, "HLM-PIN-003")


@register_check
def check_olm_channel_not_pinned(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-PIN-004: OLM subscription channel not version-pinned."""
    findings = []
    values_path = os.path.join(chart.chart_dir, "values.yaml")

    for dotpath, channel_val, line in _walk_values_for_channels(chart.values_yaml):
        stripped = channel_val.strip()
        if _OLM_UNPINNED_CHANNEL_RE.match(stripped):
            # Skip channels known to not offer versioned alternatives
            # Case-insensitive to match _OLM_UNPINNED_CHANNEL_RE (re.IGNORECASE)
            if stripped.lower() in {c.lower() for c in config.known_unversioned_channels}:
                continue
            findings.append(_finding(
                rule_id="HLM-PIN-004",
                severity="MEDIUM",
                title="OLM subscription channel not version-pinned",
                chart_dir=chart.chart_dir,
                file_path=values_path,
                line=line,
                message=f"Channel at '{dotpath}' is '{channel_val}' without version suffix. Use versioned channels.",
                cwe="CWE-829",
                remediation="Use versioned channels (e.g., stable-v1.3 instead of stable)",
            ))
    return findings


_SEMVER_STRICT_RE = re.compile(r"^\d+\.\d+\.\d+(-[\w.]+)?(\+[\w.]+)?$")


@register_check
def check_pin_005(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-PIN-005: Chart version not following SemVer."""
    if not chart.chart_yaml:
        return []
    version = str(chart.chart_yaml.get("version", ""))
    chart_yaml_path = os.path.join(chart.chart_dir, "Chart.yaml")
    if not version:
        return [_finding(
            rule_id="HLM-PIN-005",
            severity="MEDIUM",
            title="Missing chart version",
            chart_dir=chart.chart_dir,
            file_path=chart_yaml_path,
            line=0,
            message="Chart.yaml has no version field.",
            cwe="CWE-1104",
            remediation="Add a version field following SemVer (e.g., 1.0.0).",
        )]
    if not _SEMVER_STRICT_RE.match(version):
        return [_finding(
            rule_id="HLM-PIN-005",
            severity="MEDIUM",
            title="Chart version not following SemVer",
            chart_dir=chart.chart_dir,
            file_path=chart_yaml_path,
            line=0,
            message=f"Chart version '{version}' does not follow SemVer format.",
            cwe="CWE-1104",
            remediation="Use SemVer format: MAJOR.MINOR.PATCH (e.g., 1.2.3).",
            extra={"version": version},
        )]
    return []


@register_check
def check_pin_006(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-PIN-006: Floating image tag."""
    return _image_findings(chart, config, "HLM-PIN-006")
