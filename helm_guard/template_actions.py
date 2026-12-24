"""Static inspection of Go template actions; never execute chart code."""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace

from helm_guard.parser import TemplateFile

_TOKEN = re.compile(
    r'"(?:\\.|[^"\\])*"|`[^`]*`|\'(?:\\.|[^\'\\])*\'|}}|:=|[=(),|]|[^\s{}=(),|]+|[{}]',
    re.DOTALL,
)
_OPEN = re.compile(r"{{(?:-(?=\s))?")
_COMMENT_END = re.compile(r"\*/(?:\s+-)?}}")
_NAMESPACE_PATTERNS = {
    r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$",
    r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$",
    r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$",
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$",
}
_MAX_VALUE_DEPTH = 64
_STRING_FUNCTIONS = {
    "abbrev", "b64dec", "b64enc", "cat", "coalesce", "default", "first", "get", "indent",
    "index", "join", "last", "lower", "nindent", "print", "printf", "println", "quote",
    "replace", "required", "repeat", "squote", "substr", "toJson", "toString", "toYaml",
    "trim", "trimAll", "trimPrefix", "trimSuffix", "trunc", "upper", "urlquery",
}


@dataclass(frozen=True)
class Action:
    start: int
    end: int
    line: int
    tokens: tuple[str, ...]


def template_actions(content: str) -> Iterator[Action]:
    lines = [0, *(match.end() for match in re.finditer("\n", content))]
    end = 0
    while opening := _OPEN.search(content, end):
        start = opening.start()
        body = opening.end()
        while body < len(content) and content[body].isspace():
            body += 1
        if content.startswith("/*", body):
            closing = _COMMENT_END.search(content, body + 2)
            if closing is None:
                return
            end = closing.end()
            yield Action(start, end, bisect_right(lines, start), ())
            continue
        tokens: list[str] = []
        for token in _TOKEN.finditer(content, body):
            value = token[0]
            if value == "}}":
                end = token.end()
                if tokens and tokens[-1] == "-" and content[token.start() - 2].isspace():
                    tokens.pop()
                yield Action(start, end, bisect_right(lines, start), tuple(tokens))
                break
            tokens.append(value)
        else:
            return


@dataclass(frozen=True)
class Value:
    source: str | None = None
    literal: str | None = None
    path: str | None = None
    chart_context: bool = False
    namespace_validated: bool = False
    fields: tuple[tuple[str, "Value"], ...] | None = None
    # Whether `source` is the exact rendered value. Transforms and uncertain
    # branch merges keep the source only as taint for injection checks; exact
    # identity resolution requires a definite value.
    definite: bool = True
    boolean: bool | None = None
    tpl: "TplCall | None" = None
    _hash: int = field(init=False, repr=False, compare=False)
    _depth: int = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        # Cached hash keeps hashing O(1) for nested contexts; crafted charts
        # must not turn identity checks into recursive traversals (CWE-674).
        depth = 0
        if self.fields:
            depth = 1 + max(value._depth for _, value in self.fields)
        object.__setattr__(self, "_depth", depth)
        object.__setattr__(self, "_hash", hash((
            self.source, self.literal, self.path, self.chart_context,
            self.namespace_validated, self.definite, self.boolean, self.tpl, self.fields,
        )))

    def __hash__(self) -> int:
        return self._hash


_MISSING = object()
_UNKNOWN = Value()
CHART_CONTEXT = Value(chart_context=True)


def walk_values(source: str, values: dict | None) -> object:
    """Follow a ``.Values`` dot path to its python value, or ``_MISSING``."""
    if not source.startswith(".Values.") or values is None:
        return _MISSING
    node: object = values
    for key in source[len(".Values."):].split("."):
        if not isinstance(node, dict) or key not in node:
            return _MISSING
        node = node[key]
    return node


def truthy(value: Value) -> bool | None:
    """Go-template truthiness; None when unknown.

    Booleans are their own truth; any non-empty string is truthy (Go),
    including the string "false".
    """
    if value.boolean is not None:
        return value.boolean
    if value.literal is None:
        return None
    return value.literal != ""


@dataclass(frozen=True)
class TplCall:
    source: Value
    context: Value


@dataclass(frozen=True)
class IncludeCall:
    name: str
    context: Value


@dataclass(frozen=True)
class EvaluatedAction:
    action: Action
    output: Value | None
    calls: tuple[TplCall, ...]
    includes: tuple[IncludeCall, ...] = ()
    condition: Value | None = None


@dataclass
class _Scope:
    dot: Value
    root: Value
    variables: dict[str, Value] = field(default_factory=dict)
    guards: dict[str, Value] = field(default_factory=dict)
    fail_guards: dict[str, Value] = field(default_factory=dict)
    terminates: bool = False
    template_boundary: bool = False
    known_false: bool = False
    known_true: bool = False


def string_literal(token: str) -> str | None:
    if token.startswith("`") and token.endswith("`"):
        return token[1:-1]
    if token.startswith('"') and token.endswith('"'):
        try:
            return json.loads(token)
        except ValueError:
            return None
    return None


def _as_data(value: Value) -> Value:
    # Taint only: the value flows from this source but may be transformed.
    return Value(source=value.source, definite=False) if value.source is not None else _UNKNOWN


def _assignment(tokens: tuple[str, ...]) -> tuple[tuple[str, ...], str | None, tuple[str, ...]]:
    for index, token in enumerate(tokens):
        if token in {":=", "="} and all(
            part.startswith("$") or part == "," for part in tokens[:index]
        ):
            names = tuple(part for part in tokens[:index] if part.startswith("$"))
            return names, token, tokens[index + 1:]
    return (), None, tokens


def _loop_assignments(actions: list[Action]) -> dict[int, set[str]]:
    """Collect assignments that may change a range's outer bindings between iterations."""
    loops: dict[int, set[str]] = {}
    blocks: list[bool] = []
    active: list[set[str]] = []
    for action in actions:
        if not action.tokens:
            continue
        first = action.tokens[0]
        if first in {"if", "with", "range", "define", "block"}:
            blocks.append(first == "range")
            if first == "range":
                active.append(loops.setdefault(action.start, set()))
        elif first == "end" and blocks:
            if blocks.pop():
                active.pop()
        if active:
            tokens = action.tokens
            if first == "else":
                tokens = tokens[1:]
            if tokens and tokens[0] in {"if", "with", "range"}:
                tokens = tokens[1:]
            names, operator, _ = _assignment(tokens)
            if operator == "=":
                for loop in active:
                    loop.update(names)
    return loops


class TemplateFlow:
    """Track string provenance and direct output actions through supported constructs."""

    def __init__(
        self, load_file: Callable[[str], TemplateFile | None], context: Value = CHART_CONTEXT,
        values: dict | None = None,
    ):
        self._load_file = load_file
        self._values = values
        self._scopes = [_Scope(context, context, template_boundary=True, known_true=True)]
        self._condition: Value | None = None

    @property
    def _scope(self) -> _Scope:
        return self._scopes[-1]

    def _variable(self, name: str) -> Value:
        for scope in reversed(self._scopes):
            if name in scope.variables:
                return scope.variables[name]
            if scope.template_boundary:
                break
        return _UNKNOWN

    def _guarded(self, token: str, value: Value) -> Value:
        for scope in reversed(self._scopes):
            if token in scope.guards and scope.guards[token] == value:
                return replace(value, namespace_validated=True)
            if token in scope.variables or scope.template_boundary:
                break
        return value

    def _operand(self, token: str) -> Value:
        literal = string_literal(token)
        if literal is not None:
            return Value(literal=literal)
        if token in {"true", "false"}:
            return Value(boolean=token == "true")
        if token == "$":
            return self._scope.root
        if token == ".":
            return self._guarded(token, self._scope.dot)
        if token.startswith("$."):
            context, chain = self._scope.root, token[2:]
        elif token.startswith("."):
            context, chain = self._scope.dot, token[1:]
        elif token.startswith("$"):
            name, dot, chain = token.partition(".")
            context = self._variable(name)
            if not dot:
                return self._guarded(token, context)
        else:
            return _UNKNOWN
        return self._chain(token, context, chain)

    def _chain(self, token: str, context: Value, chain: str) -> Value:
        if context.fields is not None:
            head, dot, rest = chain.partition(".")
            for key, value in context.fields:
                if key != head:
                    continue
                if not rest:
                    return value
                return self._chain(token, value, rest)
            return _UNKNOWN
        values_chain = chain == "Values" or chain.startswith("Values.")
        if context.chart_context and values_chain:
            return self._guarded(token, Value(source="." + chain))
        if values_chain and context.source is None:
            # Unknown context (e.g. a define body before include expansion):
            # chart values remain the taint source, but the value is not
            # definite, so exact identity resolution declines.
            return Value(source="." + chain, definite=False)
        if context.source is not None:
            return self._guarded(token, Value(source=context.source + "." + chain, definite=context.definite))
        return _UNKNOWN

    def _command(
        self, head: str, args: list[Value], calls: list[TplCall], includes: list[IncludeCall],
    ) -> Value:
        if head == "tpl":
            source = args[0] if args else _UNKNOWN
            context = args[1] if len(args) >= 2 else _UNKNOWN
            calls.append(TplCall(source, context))
            # Literal tpl text is chart-authored; the rendered output's
            # provenance is the nested interpolation, inspectable via .tpl.
            if source.literal is not None:
                return Value(tpl=TplCall(source, context))
            return _as_data(source)
        if head.endswith(".Files.Get") and args:
            receiver = head.removesuffix(".Files.Get") or "."
            if self._operand(receiver).chart_context and args[0].literal is not None:
                file = self._load_file(args[0].literal)
                if file is not None:
                    return Value(literal=file.content, path=file.path)
            # Selecting an existing bundle member does not itself supply its bytes.
            return _UNKNOWN
        if head == "dict" and args and len(args) % 2 == 0:
            pairs: list[tuple[str, Value]] = []
            for index in range(0, len(args), 2):
                key = args[index].literal
                if key is None:
                    return _UNKNOWN
                value = args[index + 1]
                if value._depth >= _MAX_VALUE_DEPTH:
                    value = _UNKNOWN
                pairs.append((key, value))
            return Value(fields=tuple(pairs))
        if head == "hasKey" and len(args) >= 2 and args[1].literal is not None:
            if args[0].fields is not None:
                known = any(key == args[1].literal for key, _ in args[0].fields)
                return Value(boolean=known)
            node = walk_values(args[0].source or "", self._values)
            if isinstance(node, dict):
                return Value(boolean=args[1].literal in node)
            return _UNKNOWN
        if head in {"eq", "ne"} and len(args) == 2:
            left, right = args
            if left.literal is not None and right.literal is not None:
                return Value(boolean=(left.literal == right.literal) != (head == "ne"))
            if left.boolean is not None and right.boolean is not None:
                return Value(boolean=(left.boolean == right.boolean) != (head == "ne"))
        if head in {"get", "index"} and len(args) >= 2 and args[0].source is not None:
            key = args[1].literal
            if key is None and args[1].source is not None:
                node = walk_values(args[1].source, self._values)
                key = node if isinstance(node, str) else None
            # A key containing '.' cannot be spliced into a source path
            # without ambiguity against nested dicts; decline it.
            if key is not None and re.fullmatch(r"[\w-]+", key):
                return Value(source=f"{args[0].source}.{key}", definite=args[0].definite)
        if head == "include" and args and args[0].literal is not None:
            includes.append(IncludeCall(args[0].literal, args[1] if len(args) >= 2 else _UNKNOWN))
            return _UNKNOWN
        if head in _STRING_FUNCTIONS:
            for arg in args:
                if arg.source is None:
                    continue
                # quote/squote wrap the value without changing it; every other
                # string function may transform it, leaving taint only.
                if head in {"quote", "squote"}:
                    return arg
                return Value(source=arg.source, definite=False)
            return _UNKNOWN
        return self._operand(head) if not args else _UNKNOWN

    def _pipeline(
        self, tokens: tuple[str, ...], calls: list[TplCall], depth: int = 0,
        includes: list[IncludeCall] | None = None,
    ) -> Value:
        includes = [] if includes is None else includes
        if not tokens:
            return _UNKNOWN
        if depth >= 64:
            if "tpl" in tokens:
                calls.append(TplCall(_UNKNOWN, _UNKNOWN))
            return _UNKNOWN
        value = _UNKNOWN
        previous = None
        index = 0
        while index < len(tokens):
            terms: list[str | Value] = []
            while index < len(tokens) and tokens[index] != "|":
                token = tokens[index]
                index += 1
                if token != "(":
                    terms.append(token)
                    continue
                start = index
                level = 1
                while index < len(tokens) and level:
                    level += (tokens[index] == "(") - (tokens[index] == ")")
                    index += 1
                terms.append(self._pipeline(tokens[start:index - 1], calls, depth + 1, includes))
            if terms and isinstance(terms[0], str):
                args = [self._operand(term) if isinstance(term, str) else term for term in terms[1:]]
                if previous is not None:
                    args.append(previous)
                value = self._command(terms[0], args, calls, includes)
            elif len(terms) == 1 and isinstance(terms[0], Value):
                value = terms[0]
            previous = value
            index += 1
        return value

    def _bind(self, names: tuple[str, ...], operator: str, value: Value) -> None:
        for name in names:
            if not name.startswith("$"):
                continue
            if operator == ":=":
                self._scope.guards.pop(name, None)
                self._scope.fail_guards.pop(name, None)
                self._scope.variables[name] = value
                continue
            if any(scope.known_false for scope in self._scopes):
                # Go only assigns inside a branch that runs; a known-false
                # branch must not corrupt the outer binding.
                continue
            for scope in reversed(self._scopes):
                scope.guards.pop(name, None)
                scope.fail_guards.pop(name, None)
                if name in scope.variables:
                    previous = scope.variables[name]
                    if scope is self._scope or previous == value:
                        scope.variables[name] = value
                    elif all(s.known_true for s in self._scopes):
                        # Definitely executed reassignment replaces the value.
                        scope.variables[name] = value
                    else:
                        # An outer binding may retain its old value on another
                        # path; keep the source only as taint.
                        scope.variables[name] = (
                            _as_data(previous) if previous.source else _as_data(value)
                        )
                    break
                if scope.template_boundary:
                    break

    def _guard(self, tokens: tuple[str, ...]) -> dict[str, Value]:
        if (len(tokens) == 3 and tokens[0] == "regexMatch"
                and string_literal(tokens[1]) in _NAMESPACE_PATTERNS
                and re.fullmatch(r"\$[A-Za-z0-9_]+", tokens[2])):
            return {tokens[2]: replace(self._operand(tokens[2]), namespace_validated=False)}
        return {}

    def evaluate(self, content: str) -> Iterator[EvaluatedAction]:
        actions = list(template_actions(content))
        loop_assignments = _loop_assignments(actions)
        for action in actions:
            tokens = action.tokens
            calls: list[TplCall] = []
            includes: list[IncludeCall] = []
            self._condition = None
            output = None
            if tokens:
                output = self._action(tokens, calls, includes)
            condition = self._condition
            for name in loop_assignments.get(action.start, ()):
                for scope in reversed(self._scopes):
                    scope.guards.pop(name, None)
                    scope.fail_guards.pop(name, None)
                    if name in scope.variables:
                        # Retain proven taint; a literal from before the loop no longer proves
                        # what the next iteration will evaluate.
                        scope.variables[name] = _as_data(scope.variables[name])
                        break
                    if scope.template_boundary:
                        break
            yield EvaluatedAction(action, output, tuple(calls), tuple(includes), condition)

    def _action(self, tokens: tuple[str, ...], calls: list[TplCall],
                includes: list[IncludeCall] | None = None) -> Value | None:
        includes = [] if includes is None else includes
        first = tokens[0]
        if first in {"end", "else"}:
            if len(self._scopes) > 1:
                completed = self._scopes.pop()
                if first == "end" and completed.terminates:
                    self._scope.guards.update(completed.fail_guards)
            if first == "else":
                if len(tokens) > 1 and tokens[1] in {"if", "with"}:
                    self._action(tokens[1:], calls, includes)
                else:
                    # The else arm runs exactly when the if arm did not.
                    self._scopes.append(_Scope(
                        self._scope.dot, self._scope.root,
                        known_true=completed.known_false, known_false=completed.known_true,
                    ))
            return None
        if first == "define":
            self._scopes.append(_Scope(_UNKNOWN, _UNKNOWN, template_boundary=True))
            return None
        if first == "block":
            context = self._pipeline(tokens[2:], calls, includes=includes)
            self._scopes.append(_Scope(context, context, template_boundary=True))
            return None
        if first in {"break", "continue", "template"}:
            self._pipeline(tokens[2:], calls, includes=includes)
            return None
        if first == "fail" and "|" not in tokens:
            self._pipeline(tokens, calls, includes=includes)
            self._scope.terminates = True
            return None

        control = first in {"if", "range", "with"}
        expression = tokens[1:] if control else tokens
        names, operator, expression = _assignment(expression)

        value = self._pipeline(expression, calls, includes=includes)
        if control:
            self._condition = value
            guards = self._guard(expression) if first == "if" else {}
            fail_guards = {}
            if (first == "if" and len(expression) == 6
                    and expression[:2] == ("not", "(") and expression[-1] == ")"):
                fail_guards = self._guard(expression[2:-1])
            dot = self._scope.dot if first == "if" else value
            truth = truthy(value)
            self._scopes.append(_Scope(
                dot, self._scope.root, guards=guards, fail_guards=fail_guards,
                known_false=truth is False, known_true=truth is True,
            ))
        if operator is not None:
            self._bind(names, operator, value)
        return None if control or operator else value
