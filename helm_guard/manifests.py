"""Inspection of Kubernetes resources in unrendered template files."""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass

from ruamel.yaml import YAML

from helm_guard.include_resolution import (
    DefineBody,
    UNRESOLVED_MARKER,
    project_include,
    resolve_literal,
    standalone_include,
)
from helm_guard.template_actions import EvaluatedAction, TemplateFlow, Value, string_literal


@dataclass(frozen=True)
class Manifest:
    body: dict
    path: str
    line: int
    origin_path: str | None = None
    origin_line: int | None = None

    @property
    def kind(self) -> str:
        return str(self.body.get("kind", ""))

    @property
    def api_version(self) -> str:
        return str(self.body.get("apiVersion", ""))

    @property
    def group(self) -> str:
        group, separator, _ = self.api_version.partition("/")
        return group if separator else ""

    @property
    def metadata(self) -> dict:
        metadata = self.body.get("metadata")
        return metadata if isinstance(metadata, dict) else {}

    @property
    def name(self) -> str:
        return str(self.metadata.get("name") or self.metadata.get("generateName") or "")

    @property
    def namespace(self) -> str | None:
        namespace = self.metadata.get("namespace")
        return namespace if isinstance(namespace, str) and namespace else None

    @property
    def namespace_line(self) -> int:
        if self.origin_line is not None:
            return self.origin_line
        metadata_location = getattr(self.metadata, "lc", None)
        object_location = getattr(self.body, "lc", None)
        if metadata_location is None or object_location is None:
            return self.line
        try:
            return self.line + metadata_location.key("namespace")[0] - object_location.line
        except (KeyError, TypeError):
            return self.line


_DOCUMENT_START = re.compile(r"(?m)^---(?=[ \t\r\n]|$)")
_VALUES_FIELD = re.compile(r"\$?\.Values(?:\.[\w]+)+", re.ASCII)
_QUOTES = {"quote": '"', "squote": "'"}


def _static_scalar(evaluation: EvaluatedAction, values: dict) -> str | None:
    tokens = evaluation.action.tokens
    quote = ""
    if len(tokens) == 1:
        token = tokens[0]
    elif len(tokens) == 2 and tokens[0] in _QUOTES:
        token = tokens[1]
        quote = _QUOTES[tokens[0]]
    elif len(tokens) == 3 and tokens[1] == "|" and tokens[2] in _QUOTES:
        token = tokens[0]
        quote = _QUOTES[tokens[2]]
    else:
        return None

    source = token.removeprefix("$")
    if (_VALUES_FIELD.fullmatch(token) and evaluation.output is not None
            and evaluation.output.source == source and evaluation.output.definite):
        resolved: str | None = resolve_literal(Value(source=source), values)
    else:
        resolved = resolve_literal(Value(literal=string_literal(token)), values)
    return f"{quote}{resolved}{quote}" if resolved is not None else None


def _mask_document(
    document: str,
    offset: int,
    evaluations: list[EvaluatedAction],
    marker: str,
    values: dict,
) -> str:
    fragments = []
    previous = 0
    for evaluation in evaluations:
        start = evaluation.action.start - offset
        end = evaluation.action.end - offset
        fragments.append(document[previous:start])
        if evaluation.output is not None:
            fragments.append(_static_scalar(evaluation, values) or marker)
        fragments.append("\n" * document[start:end].count("\n"))
        previous = end
    fragments.append(document[previous:])
    return "".join(fragments)


def _standalone_controls(document: str, offset: int, controls: list) -> bool:
    for control in controls:
        before = document[:control.start - offset].rpartition("\n")[2]
        after = document[control.end - offset:].partition("\n")[0]
        if before.strip() or after.strip():
            return False
    return True


def _project_documents(
    document: str, offset: int, evaluations: list[EvaluatedAction], marker: str, values: dict,
) -> Iterator[str]:
    controls = [entry.action for entry in evaluations if entry.action.tokens and entry.output is None]
    if not controls:
        yield _mask_document(document, offset, evaluations, marker, values)
        return

    opening, closing = controls[0], controls[-1]
    if opening.tokens[0] == "if" and closing.tokens == ("end",) and len(controls) in (2, 3):
        if len(controls) == 2:
            # An if wrapping the whole resource cannot mix fields from different branches.
            before = document[:opening.start - offset].removeprefix("---")
            after = document[closing.end - offset:]
            if not before.strip() and not after.strip():
                yield _mask_document(document, offset, evaluations, marker, values)
                return
        elif controls[1].tokens[0] == "else" and _standalone_controls(document, offset, controls):
            # Parse each arm independently, leaving blank lines where the other arm appeared.
            lines = _mask_document(document, offset, evaluations, marker, values).split("\n")
            for earlier, later in ((opening, controls[1]), (controls[1], closing)):
                start = document.count("\n", 0, earlier.end - offset) + 1
                end = document.count("\n", 0, later.start - offset)
                yield "\n".join(lines[:start] + [""] * (end - start) + lines[end:])
            return

    # Unsupported control shapes (field-level if, range, with, else-if chains,
    # nested conditionals): parse once with control actions masked and branch
    # content included. Duplicate keys across branches make the document
    # unparseable, which skips it. A finding describes the chart source, not a
    # branch that runs.
    yield _mask_document(document, offset, evaluations, marker, values)


def _resources(
    body: object, path: str, base_line: int, marker: str,
    origin: tuple[str, int] | None = None, depth: int = 0,
) -> Iterator[Manifest]:
    if not isinstance(body, dict) or depth >= 64:
        return

    def resolve(value: object) -> str:
        if (isinstance(value, str) and marker not in value
                and not value.startswith(UNRESOLVED_MARKER) and "{{" not in value):
            return value
        return ""

    for field in ("kind", "apiVersion"):
        value = body.get(field)
        # Require a resource-shaped document, but keep templated identities unresolved.
        if not isinstance(value, str) or not value:
            return
        body[field] = resolve(value)
    if body.get("apiVersion") == "v1" and body.get("kind") == "List":
        items = body.get("items")
        if isinstance(items, list):
            for item in items:
                yield from _resources(item, path, base_line, marker, origin, depth + 1)
    else:
        metadata = body.get("metadata")
        if isinstance(metadata, dict):
            for field in ("name", "generateName", "namespace"):
                if field in metadata:
                    metadata[field] = resolve(metadata[field])
        line_offset = getattr(getattr(body, "lc", None), "line", 0)
        yield Manifest(
            body, path, base_line + line_offset,
            origin_path=origin[0] if origin else None,
            origin_line=origin[1] if origin else None,
        )


def _parse_resources(
    document: str, path: str, line: int, marker: str,
    origin: tuple[str, int] | None = None,
) -> list[Manifest]:
    try:
        body = YAML(typ="rt").load(document)
    except Exception:
        # Untrusted charts: ruamel raises YAMLError, RecursionError, and other
        # parser internals on pathological input. The document is skipped.
        return []
    return list(_resources(body, path, line, marker, origin))


def _shared_branch_resource(first: list[Manifest], second: list[Manifest]) -> Manifest | None:
    if len(first) != 1 or len(second) != 1:
        return None
    left, right = first[0], second[0]
    if not left.namespace or (left.namespace, left.namespace_line) != (right.namespace, right.namespace_line):
        return None
    if left.kind != right.kind:
        left.body["kind"] = ""
    if left.api_version != right.api_version:
        left.body["apiVersion"] = ""
    if left.name != right.name:
        left.metadata.pop("name", None)
        left.metadata.pop("generateName", None)
    return left


def yaml_documents(content: str) -> Iterator[tuple[int, str]]:
    start = 0
    ends = [marker.start() for marker in _DOCUMENT_START.finditer(content)]
    for end in [*ends, len(content)]:
        if start != end:
            yield start, content[start:end]
        start = end


def manifests_from_yaml(
    content: str, path: str, values: dict,
    registry: dict[str, "DefineBody"] | None = None,
) -> Iterator[Manifest]:
    """Parse recoverable YAML structure without executing templates.

    With a define registry, ``include`` calls whose dict-literal bindings
    resolve statically are expanded into standalone synthetic documents
    carrying the call site as their origin. Host documents process exactly
    as without the registry.
    """
    evaluations = list(TemplateFlow(lambda _: None, values=values).evaluate(content))
    starts = [entry.action.start for entry in evaluations]
    marker = UNRESOLVED_MARKER
    while marker in content:
        marker += "x"
    budget = [0]

    def expanded_manifests(document_evaluations: list) -> Iterator[Manifest]:
        if registry is None:
            return
        for evaluation in document_evaluations:
            if not standalone_include(evaluation.action.tokens):
                continue
            for call in evaluation.includes:
                expanded = project_include(
                    call.name, call.context, registry, values,
                    active=frozenset(), budget=budget,
                )
                if expanded is None:
                    continue
                for _, sub_document in yaml_documents(expanded):
                    yield from _parse_resources(
                        sub_document, registry[call.name].path, 1, marker,
                        origin=(path, evaluation.action.line),
                    )

    line = 1
    for offset, document in yaml_documents(content):
        source_line = line
        line += document.count("\n")
        end = offset + len(document)
        first = bisect_left(starts, offset)
        last = bisect_left(starts, end)
        document_evaluations = evaluations[first:last]
        straddled = ((first and evaluations[first - 1].action.end > offset)
                     or (first != last and evaluations[last - 1].action.end > end))
        if not straddled:
            projections = [
                _parse_resources(projected, path, source_line, marker)
                for projected in _project_documents(
                    document, offset, document_evaluations, marker, values,
                )
            ]
            if len(projections) == 1:
                yield from projections[0]
            elif len(projections) == 2:
                shared = _shared_branch_resource(*projections)
                if shared is not None:
                    yield shared
        yield from expanded_manifests(document_evaluations)
