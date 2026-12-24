"""Template injection checks for Helm charts (Tier 2: text/regex)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace
from functools import partial

from ruamel.yaml import YAML
from ruamel.yaml.nodes import MappingNode, ScalarNode, SequenceNode

from helm_guard.checks._common import _finding, register_check
from helm_guard.config import ScannerConfig
from helm_guard.manifests import yaml_documents
from helm_guard.parser import ChartInfo, TemplateFile, read_bundled_file
from helm_guard.template_actions import (
    CHART_CONTEXT,
    EvaluatedAction,
    TemplateFlow,
    TplCall,
    Value,
)

# .Values reference
_VALUES_RE = re.compile(r"\.Values\.[a-zA-Z0-9_.]+")

# name: field pattern
_NAME_FIELD_RE = re.compile(r"^\s*name:")

# trunc 63 pattern
_TRUNC_RE = re.compile(r"trunc\s+63")


def _tpl_calls(chart: ChartInfo) -> Iterator[tuple[str, int, TplCall]]:
    loader = partial(read_bundled_file, chart.chart_dir)
    inspected: set[tuple[str | None, Value]] = set()
    active: set[tuple[str | None, Value]] = set()

    def inspect(
        content: str, path: str, context: Value, offset: int = 0, depth: int = 0,
    ) -> Iterator[tuple[str, int, TplCall]]:
        if "tpl" not in content:
            return
        flow = TemplateFlow(loader, context)
        for evaluation in flow.evaluate(content):
            line = offset + evaluation.action.line
            for call in evaluation.calls:
                source = call.source
                identity = (source.path, call.context)
                if source.literal is not None and (depth >= 16 or identity in active):
                    yield path, line, replace(call, source=Value())
                else:
                    yield path, line, call
                    if source.literal is None:
                        continue
                    if source.path is None:
                        yield from inspect(source.literal, path, call.context, line - 1, depth + 1)
                    elif identity not in inspected:
                        active.add(identity)
                        yield from inspect(source.literal, source.path, call.context, depth=depth + 1)
                        active.remove(identity)
                        inspected.add(identity)
    for template in chart.template_files:
        yield from inspect(template.content, template.path, CHART_CONTEXT)


def _injection_templates(chart: ChartInfo) -> Iterator[TemplateFile]:
    yield from chart.template_files
    visited = {template.path for template in chart.template_files}
    for _, _, call in _tpl_calls(chart):
        source = call.source
        if source.path is not None and source.literal is not None and source.path not in visited:
            visited.add(source.path)
            yield TemplateFile(source.path, source.literal)


@register_check
def check_tpl_function(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-INJ-001: Untrusted or unresolved tpl source."""
    findings = []
    for path, line, call in _tpl_calls(chart):
        source = call.source
        if source.literal is not None:
            continue
        if source.source is not None:
            severity = "CRITICAL"
            message = f"'{source.source}' can supply the template text evaluated by tpl."
        else:
            severity = "HIGH"
            message = "Could not verify that the template text evaluated by tpl is chart-authored."
        findings.append(_finding(
            "HLM-INJ-001", severity, "Untrusted or unresolved tpl source", chart.chart_dir,
            path, line, message,
            cwe="CWE-94",
            remediation="Use chart-authored template text and pass configurable values as data.",
        ))
    return findings


def _scripts_in_yaml(node: object) -> list[ScalarNode]:
    """Find script fields and the command-string argument of literal shell invocations."""
    scripts = []
    nodes = [node]
    visited = set()
    while nodes:
        current = nodes.pop()
        if id(current) in visited:
            continue
        visited.add(id(current))
        if isinstance(current, SequenceNode):
            nodes.extend(current.value)
            continue
        if not isinstance(current, MappingNode):
            continue
        fields = {}
        for key, value in current.value:
            if isinstance(key, ScalarNode):
                fields[key.value] = value
            nodes.append(value)
        script = fields.get("script")
        if isinstance(script, ScalarNode):
            scripts.append(script)
        command = fields.get("command")
        if not isinstance(command, SequenceNode) or not command.value:
            continue
        executable = command.value[0]
        if not isinstance(executable, ScalarNode) or executable.value.rsplit("/", 1)[-1] not in {
            "sh", "bash", "ash", "dash", "ksh", "zsh",
        }:
            continue
        args = fields.get("args")
        arguments = command.value[1:] + (args.value if isinstance(args, SequenceNode) else [])
        for index, flag in enumerate(arguments[:-1]):
            if not isinstance(flag, ScalarNode) or not re.fullmatch(r"-[A-Za-z]+", flag.value):
                break
            if "c" in flag.value:
                script = arguments[index + 1]
                if isinstance(script, ScalarNode):
                    scripts.append(script)
                break
    return scripts


def _shell_output_actions(content: str, evaluations: list[EvaluatedAction]) -> set[int]:
    """Replace emitters with markers and map their YAML offsets to the original actions."""
    pieces = []
    markers = {}
    length = 0
    previous = 0
    for evaluation in evaluations:
        action = evaluation.action
        literal = content[previous:action.start]
        pieces.append(literal)
        length += len(literal)
        if evaluation.output is not None:
            markers[length] = action.start
            pieces.append("x")
            length += 1
        previous = action.end
    pieces.append(content[previous:])
    spans: list[tuple[int, int]] = []
    for offset, document in yaml_documents("".join(pieces)):
        try:
            node = YAML(typ="safe").compose(document)
            spans.extend((offset + script.start_mark.index, offset + script.end_mark.index)
                         for script in _scripts_in_yaml(node))
        except Exception:
            # Untrusted charts: ruamel raises RecursionError and other parser
            # internals on pathological input; other documents stay scannable.
            continue
    return {original for marker, original in markers.items()
            if any(start <= marker < end for start, end in spans)}


@register_check
def check_values_in_shell_without_quote(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-INJ-002: Values interpolated into shell source."""
    findings = []
    loader = partial(read_bundled_file, chart.chart_dir)
    inspected: set[tuple[str, Value]] = set()

    def inspect_script(action: EvaluatedAction, path: str, offset: int = 0, depth: int = 0) -> None:
        output = action.output
        if output is None:
            return
        if output.source is not None and not output.namespace_validated:
            findings.append(_finding(
                "HLM-INJ-002", "HIGH", "Values interpolated into shell source", chart.chart_dir,
                path, offset + action.action.line, f"'{output.source}' is interpolated into shell source.",
                cwe="CWE-78", remediation=(
                    "Pass values as separate process arguments, or as environment variables "
                    "expanded with shell quoting in a static script."
                ),
            ))

        def inspect_call(call: TplCall) -> None:
            source = call.source
            if source.literal is None or depth >= 16:
                return
            if source.path is not None:
                if (source.path, call.context) in inspected:
                    return
                inspected.add((source.path, call.context))
            nested_offset = 0 if source.path is not None else offset + action.action.line - 1
            for nested in TemplateFlow(loader, call.context).evaluate(source.literal):
                inspect_script(nested, source.path or path, nested_offset, depth + 1)

        for call in action.calls:
            inspect_call(call)
        if output.tpl is not None and all(call != output.tpl for call in action.calls):
            # tpl output captured in a variable and emitted here.
            inspect_call(output.tpl)

    for template in chart.template_files:
        evaluations = list(TemplateFlow(loader).evaluate(template.content))
        shell_actions = _shell_output_actions(template.content, evaluations)
        for action in evaluations:
            if action.action.start in shell_actions:
                inspect_script(action, template.path)
    return findings


@register_check
def check_values_in_name_without_trunc(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-INJ-003: Values in resource name without length control."""
    findings = []
    for tmpl in chart.template_files:
        for lineno, line in enumerate(tmpl.content.splitlines(), start=1):
            # Only check lines with name: field
            if not _NAME_FIELD_RE.search(line):
                continue
            # Check if .Values is used in the name
            if not _VALUES_RE.search(line):
                continue
            # Skip if trunc 63 is present
            if _TRUNC_RE.search(line):
                continue
            # Skip lines with include/template calls (they likely handle truncation)
            if "include" in line or "template" in line:
                continue
            # Skip deeply indented name: fields (likely configMapRef.name,
            # secretRef.name, port name, etc., not K8s metadata names)
            indent = len(line) - len(line.lstrip())
            if indent > 8:
                continue
            findings.append(_finding(
                rule_id="HLM-INJ-003",
                severity="MEDIUM",
                title="Values in resource name without length control",
                chart_dir=chart.chart_dir,
                file_path=tmpl.path,
                line=lineno,
                message=(
                    "'.Values.*' used in 'name:' field without 'trunc 63'. "
                    "K8s names must be <= 63 characters."
                ),
                cwe="CWE-20",
                remediation='Use {{ .Values.name | trunc 63 | trimSuffix "-" }}',
            ))
    return findings


_LOOKUP_RE = re.compile(r"\{\{-?\s*(?:\$?\w+\s*:=\s*)?lookup\b")
# Match sprig env/expandenv function calls, not "env" as a dict key or YAML key.
# Sprig calls look like: {{ env "HOME" }} or {{ expandenv "$PATH" }}
# False positive: dict "env" (list ...) where "env" is a string argument
_ENV_RE = re.compile(r'\{\{-?\s*(?:\$?\w+\s*:=\s*)?(?:env|expandenv)\s+["\'$]')
_ENV_PIPE_RE = re.compile(r'\|\s*(?:env|expandenv)\b')
_FILES_VALUES_RE = re.compile(r"\.Files\.(?:Get|Glob)\s+.*\.Values")
_HARDCODED_IMAGE_RE = re.compile(r"image:\s*[\"']?([a-zA-Z0-9][\w.-]*\.[a-zA-Z]{2,}/\S+)")
# Full closed Go template comment for stripping
_GO_COMMENT_FULL_RE = re.compile(r'\{\{-?\s*/\*.*?\*/\s*-?\}\}', re.DOTALL)


@register_check
def check_inj_004(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-INJ-004: lookup function in templates."""
    findings = []
    for tmpl in _injection_templates(chart):
        for i, line in enumerate(tmpl.content.splitlines(), 1):
            cleaned_line = _GO_COMMENT_FULL_RE.sub('', line)
            if _LOOKUP_RE.search(cleaned_line):
                findings.append(_finding(
                    "HLM-INJ-004", "LOW", "lookup function in template",
                    chart.chart_dir, tmpl.path, i,
                    "Template uses the lookup function which queries the live cluster "
                    "API during rendering. This causes different behavior between "
                    "helm template (returns empty) and helm install (queries cluster). "
                    "On Helm < 3.2.0, CVE-2020-11013 allowed cluster access during "
                    "dry-run. On modern Helm, this is a design concern: templates "
                    "should produce consistent output regardless of cluster state.",
                    cwe="CWE-200",
                    remediation="Consider alternatives to lookup. If needed for CRD checks, "
                    "document the usage and ensure skipCrdCheck is available as a fallback.",
                ))
    return findings


@register_check
def check_inj_005(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-INJ-005: env or expandenv function in templates."""
    findings = []
    for tmpl in _injection_templates(chart):
        for i, line in enumerate(tmpl.content.splitlines(), 1):
            cleaned_line = _GO_COMMENT_FULL_RE.sub('', line)
            if _ENV_RE.search(cleaned_line) or _ENV_PIPE_RE.search(cleaned_line):
                findings.append(_finding(
                    "HLM-INJ-005", "HIGH", "env/expandenv function in template",
                    chart.chart_dir, tmpl.path, i,
                    "Template uses env/expandenv which leaks host environment "
                    "variables into rendered manifests. CI/CD secrets, tokens, "
                    "and credentials may be exposed.",
                    cwe="CWE-200",
                    remediation="Remove env/expandenv calls. Pass values explicitly via values.yaml.",
                ))
    return findings


@register_check
def check_inj_006(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-INJ-006: .Files.Get or .Files.Glob with Values input."""
    findings = []
    for tmpl in _injection_templates(chart):
        for i, line in enumerate(tmpl.content.splitlines(), 1):
            if _FILES_VALUES_RE.search(line):
                findings.append(_finding(
                    "HLM-INJ-006", "HIGH", ".Files access with user-controlled path",
                    chart.chart_dir, tmpl.path, i,
                    "Template reads files using a path derived from .Values. "
                    "An attacker can craft values to read arbitrary files from "
                    "the chart directory.",
                    cwe="CWE-22",
                    remediation="Hardcode file paths in .Files.Get calls. Do not use .Values for file path construction.",
                ))
    return findings


@register_check
def check_inj_007(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-INJ-007: Hardcoded container registry in template."""
    findings = []
    for tmpl in chart.template_files:
        for i, line in enumerate(tmpl.content.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            match = _HARDCODED_IMAGE_RE.search(stripped)
            if match and ".Values" not in stripped and "{{" not in stripped:
                image = match.group(1).rstrip("\"'")
                findings.append(_finding(
                    "HLM-INJ-007", "MEDIUM", "Hardcoded container registry in template",
                    chart.chart_dir, tmpl.path, i,
                    f"Template hardcodes image '{image}' instead of using .Values. "
                    "This bypasses the values.yaml image configuration, preventing "
                    "users from redirecting to trusted registries.",
                    cwe="CWE-829",
                    remediation="Use {{ .Values.image.repository }}:{{ .Values.image.tag }} pattern.",
                    extra={"image": image},
                ))
    return findings


_GETHOSTBYNAME_RE = re.compile(r"\{\{-?\s*.*\bgetHostByName\b")


@register_check
def check_inj_008(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-INJ-008: getHostByName function in templates."""
    findings = []
    for tmpl in _injection_templates(chart):
        for i, line in enumerate(tmpl.content.splitlines(), 1):
            if line.strip().startswith("#"):
                continue
            cleaned_line = _GO_COMMENT_FULL_RE.sub('', line)
            if _GETHOSTBYNAME_RE.search(cleaned_line):
                findings.append(_finding(
                    "HLM-INJ-008", "HIGH", "getHostByName function in template",
                    chart.chart_dir, tmpl.path, i,
                    "Template uses getHostByName which performs DNS lookups during "
                    "rendering. CVE-2023-25165 demonstrated this enables exfiltration "
                    "of chart data via DNS queries to attacker-controlled servers.",
                    cwe="CWE-200",
                    remediation="Remove getHostByName calls. Use static hostnames or ConfigMap-based resolution.",
                ))
    return findings


# Filesystem-probing sprig functions
_FS_SPRIG_FUNCS = {"osBase", "osClean", "osDir", "osExt", "osIsAbs"}
# Pattern: match function call inside {{ ... }} but not as a substring of another identifier
_FS_SPRIG_RE = re.compile(
    r"\{\{[^}]*\b(" + "|".join(_FS_SPRIG_FUNCS) + r")\b[^}]*\}\}"
)


@register_check
def check_inj_009(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-INJ-009: Filesystem-probing sprig function in template."""
    findings = []
    for tmpl in _injection_templates(chart):
        for i, line in enumerate(tmpl.content.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            # Strip Go template comments first
            cleaned_line = _GO_COMMENT_FULL_RE.sub('', line)
            match = _FS_SPRIG_RE.search(cleaned_line)
            if match:
                func_name = match.group(1)
                findings.append(_finding(
                    "HLM-INJ-009", "LOW",
                    f"Filesystem-probing function '{func_name}' in template",
                    chart.chart_dir, tmpl.path, i,
                    f"Template uses sprig function '{func_name}' which probes "
                    f"filesystem paths during rendering. While not directly "
                    f"exploitable, these functions leak information about the "
                    f"build host filesystem layout.",
                    cwe="CWE-200",
                    remediation=f"Remove '{func_name}' calls. Use static path handling instead.",
                    extra={"function": func_name},
                ))
    return findings
