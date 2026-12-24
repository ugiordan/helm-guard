"""Static resolution of identity fields through include call contexts."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from helm_guard.parser import TemplateFile
from helm_guard.template_actions import string_literal, template_actions
from helm_guard.template_actions import TemplateFlow, Value, truthy, walk_values
from helm_guard.template_actions import _MISSING

_OPENERS = frozenset({"define", "block", "if", "with", "range"})
_PLAIN_FIELD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")
_IDENTITY_KEY = re.compile(r"(?m)^[ \t]*(kind|apiVersion|name|namespace|generateName):")
_MAX_DEPTH = 16
_MAX_PROJECTED = 256 * 1024
_TOTAL_BUDGET = 2 * 1024 * 1024
UNRESOLVED_MARKER = "helm-guard-unresolved"


@dataclass(frozen=True)
class DefineBody:
    name: str
    text: str
    path: str
    line: int


def build_registry(files: Iterable[TemplateFile]) -> dict[str, DefineBody]:
    """Collect the body of every named template definition in the chart.

    Duplicate names follow Helm's last-definition-wins behavior. A define
    body spans from the end of its ``define`` action to the start of the
    matching ``end`` action; nested blocks do not close it prematurely.
    """
    registry: dict[str, DefineBody] = {}
    for file in files:
        stack: list[tuple[str, object]] = []
        for action in template_actions(file.content):
            tokens = action.tokens
            if not tokens:
                continue
            first = tokens[0]
            if first in _OPENERS:
                stack.append((first, action))
            elif first == "else":
                if len(tokens) > 1 and tokens[1] in {"if", "with"}:
                    if stack:
                        stack.pop()
                    stack.append((tokens[1], action))
            elif first == "end" and stack:
                kind, opening = stack.pop()
                if kind != "define" or len(opening.tokens) < 2:  # type: ignore[attr-defined]
                    continue
                name = string_literal(opening.tokens[1])  # type: ignore[attr-defined]
                if name is None:
                    continue
                registry[name] = DefineBody(
                    name=name,
                    text=file.content[opening.end:action.start],  # type: ignore[attr-defined]
                    path=file.path,
                    line=opening.line,  # type: ignore[attr-defined]
                )
    return registry


def resolve_literal(value: Value, values: dict) -> str | None:
    """Resolve a Value to a plain string, or None when it cannot be known.

    Literals must be plain YAML-scalar material; ``.Values`` source chains
    must reach a string leaf through dicts only. Booleans, lists, nested
    dicts, and unknown provenance decline.
    """
    if value.fields is not None or value.chart_context:
        return None
    if value.literal is not None:
        return value.literal if _PLAIN_FIELD.fullmatch(value.literal) else None
    source = value.source
    if not source or not source.startswith(".Values.") or not value.definite:
        return None
    node = walk_values(source, values)
    return node if isinstance(node, str) and _PLAIN_FIELD.fullmatch(node) else None


def resolve_truthy(value: Value, values: dict) -> bool | None:
    """Go-template truthiness including values.yaml lookups; None when unknown."""
    if value is None or value.fields is not None or value.chart_context:
        return None
    if value.boolean is not None or value.literal is not None:
        return truthy(value)
    source = value.source
    if not source or not source.startswith(".Values.") or not value.definite:
        return None
    node = walk_values(source, values)
    if node is _MISSING:
        return False  # Go renders <no value>, which is falsy
    if node is None:
        return False
    if isinstance(node, bool):
        return node
    if isinstance(node, str):
        return node != ""
    if isinstance(node, (int, float)):
        return node != 0
    if isinstance(node, (dict, list)):
        return len(node) > 0
    return None


_SINGLE_OPERAND = re.compile(r"\$[A-Za-z0-9_]*(?:\.[\w]+)*|\.[\w.]*")


def standalone_include(tokens: tuple[str, ...]) -> bool:
    """True when the action is exactly ``include "name" <context operand>``.

    Expression contexts (``printf``, wrapping pipelines, nested calls) render
    the include's output inside a string, never as a standalone resource, so
    only the plain shape may expand.
    """
    if len(tokens) < 3 or tokens[0] != "include" or string_literal(tokens[1]) is None:
        return False
    rest = tokens[2:]
    if "|" in rest:
        return False
    if rest[0] == "(":
        if rest[-1] != ")":
            return False
        depth = 0
        for index, token in enumerate(rest):
            depth += (token == "(") - (token == ")")
            if depth == 0 and index != len(rest) - 1:
                return False
        rest = rest[1:-1]
    if len(rest) == 1:
        return _SINGLE_OPERAND.fullmatch(rest[0]) is not None
    return rest[0] == "dict"


def project_include(
    name: str,
    context: Value,
    registry: dict[str, DefineBody],
    values: dict,
    *,
    active: frozenset[str],
    budget: list[int],
) -> str | None:
    """Project a define body with statically bound context, or None on decline.

    Returns the projected template text (callers split it into YAML
    documents). Declines on: unknown template, recursion, depth, size or
    budget caps, and an undecidable branch containing identity-relevant
    lines. Unresolved scalars become ``marker``-style text and never
    guess a value.
    """
    define = registry.get(name)
    if define is None or name in active or len(active) >= _MAX_DEPTH:
        return None
    budget[0] += len(define.text)
    if budget[0] > _TOTAL_BUDGET:
        return None
    flow = TemplateFlow(lambda _: None, context, values=values)
    evaluations = list(flow.evaluate(define.text))
    marker = UNRESOLVED_MARKER
    while marker in define.text:
        marker += "x"
    projected = _project_body(
        define.text, evaluations, values, registry, active | {name}, budget, marker,
    )
    if projected is None or len(projected) > _MAX_PROJECTED:
        return None
    return projected


def _project_body(
    text: str,
    evaluations: list,
    values: dict,
    registry: dict[str, DefineBody],
    active: frozenset[str],
    budget: list[int],
    marker: str,
) -> str | None:
    fragments: list[str] = []
    frames: list[dict] = []
    previous = 0

    def blanked() -> bool:
        return any(frame["blank"] for frame in frames)

    def undecided() -> bool:
        return any(frame["truth"] is None for frame in frames)

    def region(piece: str) -> str | None:
        if blanked():
            # An undecidable branch that would carry identity fields cannot
            # be guessed; decline the whole expansion.
            if undecided() and _IDENTITY_KEY.search(piece):
                return None
            return "\n" * piece.count("\n")
        return piece

    for evaluation in evaluations:
        action = evaluation.action
        tokens = action.tokens
        emitted = region(text[previous:action.start])
        if emitted is None:
            return None
        fragments.append(emitted)
        padding = "\n" * text[action.start:action.end].count("\n")
        head = tokens[0] if tokens else ""
        if head in {"if", "with", "range"}:
            truth = resolve_truthy(evaluation.condition, values) if evaluation.condition is not None else None
            frames.append({"truth": truth, "blank": truth is not True, "dead": False})
        elif head == "else":
            frame = frames[-1] if frames else None
            if len(tokens) > 1 and tokens[1] in {"if", "with"} and frame is not None:
                frames.pop()
                if frame["truth"] is True or frame["dead"]:
                    # An earlier arm matched; later arms never run.
                    frames.append({"truth": True, "blank": True, "dead": True})
                elif frame["truth"] is None:
                    # Whether this arm runs depends on an unknown earlier arm.
                    frames.append({"truth": None, "blank": True, "dead": False})
                else:
                    truth = resolve_truthy(evaluation.condition, values) if evaluation.condition is not None else None
                    frames.append({"truth": truth, "blank": truth is not True, "dead": False})
            elif frame is not None:
                if frame["truth"] is True or frame["dead"]:
                    frame.update({"truth": True, "blank": True, "dead": True})
                elif frame["truth"] is None:
                    frame.update({"truth": None, "blank": True})
                else:
                    frame["blank"] = False
            fragments.append(padding)
        elif head == "end":
            if frames:
                frames.pop()
            fragments.append(padding)
        elif evaluation.includes and not blanked() and standalone_include(tokens):
            # Standalone includes splice their documents; includes inside
            # larger expressions or pipelines render into strings and stay
            # markers.
            call = evaluation.includes[0]
            expanded = project_include(
                call.name, call.context, registry, values, active=active, budget=budget,
            )
            # A nested expansion that declines leaves unbounded unknown content:
            # the whole projection declines rather than guessing around it.
            if expanded is None:
                return None
            fragments.append(expanded)
            fragments.append("\n" * text[action.start:action.end].count("\n"))
        elif evaluation.output is not None and tokens and not blanked():
            resolved = resolve_literal(evaluation.output, values)
            fragments.append(resolved if resolved is not None else marker)
            fragments.append(padding)
        else:
            fragments.append(padding)
        previous = action.end

    emitted = region(text[previous:])
    if emitted is None:
        return None
    fragments.append(emitted)
    return "".join(fragments)
