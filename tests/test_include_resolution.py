"""Tests for static include-context resolution."""

from __future__ import annotations

from helm_guard.include_resolution import build_registry
from helm_guard.parser import TemplateFile
from helm_guard.template_actions import TemplateFlow, truthy


def _file(path: str, content: str) -> TemplateFile:
    return TemplateFile(path=path, content=content)


class TestResolveLiteral:
    @staticmethod
    def _resolve(value, values):
        from helm_guard.include_resolution import resolve_literal
        return resolve_literal(value, values)

    def test_literal_passthrough(self):
        from helm_guard.template_actions import Value
        assert self._resolve(Value(literal="kube-system"), {}) == "kube-system"

    def test_literal_rejected_when_not_plain_field(self):
        from helm_guard.template_actions import Value
        assert self._resolve(Value(literal="kube system"), {}) is None
        assert self._resolve(Value(literal=""), {}) is None

    def test_values_chain_resolves(self):
        from helm_guard.template_actions import Value
        values = {"a": {"b": {"c": "kube-system"}}}
        assert self._resolve(Value(source=".Values.a.b.c"), values) == "kube-system"

    def test_missing_hop_declines(self):
        from helm_guard.template_actions import Value
        assert self._resolve(Value(source=".Values.a.missing"), {"a": {}}) is None
        assert self._resolve(Value(source=".Values.missing"), {}) is None

    def test_non_dict_middle_hop_declines(self):
        from helm_guard.template_actions import Value
        assert self._resolve(Value(source=".Values.a.b.c"), {"a": {"b": "flat"}}) is None

    def test_non_string_leaf_declines(self):
        from helm_guard.template_actions import Value
        values = {"a": {"b": {"c": {"nested": True}, "d": ["x"], "e": True, "f": {"g": 1}}}}
        assert self._resolve(Value(source=".Values.a.b.c"), values) is None
        assert self._resolve(Value(source=".Values.a.b.d"), values) is None
        assert self._resolve(Value(source=".Values.a.b.e"), values) is None
        assert self._resolve(Value(source=".Values.a.b.f"), values) is None

    def test_fields_and_unknown_decline(self):
        from helm_guard.template_actions import CHART_CONTEXT, Value
        assert self._resolve(Value(fields=(("a", Value(literal="x")),)), {}) is None
        assert self._resolve(CHART_CONTEXT, {}) is None
        assert self._resolve(Value(), {}) is None


class TestEvaluatorBindings:
    @staticmethod
    def _evaluate(content: str, context=None):
        from helm_guard.template_actions import CHART_CONTEXT, TemplateFlow
        flow = TemplateFlow(lambda _: None, context or CHART_CONTEXT)
        return list(flow.evaluate(content))

    def test_dict_literal_builds_fields(self):
        from helm_guard.template_actions import Value
        actions = self._evaluate('{{ (dict "ns" .Values.a.ns) }}')
        assert actions[0].output == Value(fields=(("ns", Value(source=".Values.a.ns")),))

    def test_include_action_records_call(self):
        from helm_guard.template_actions import IncludeCall, Value
        actions = self._evaluate('{{ include "x" (dict "ns" "kube-system") }}')
        assert actions[0].includes == (IncludeCall("x", Value(fields=(("ns", Value(literal="kube-system")),)),),)
        assert actions[0].output is not None and actions[0].output.fields is None

    def test_bound_field_access(self):
        from helm_guard.template_actions import Value
        context = Value(fields=(("ns", Value(literal="kube-system")),))
        actions = self._evaluate("{{ .ns }}", context)
        assert actions[0].output == Value(literal="kube-system")

    def test_bare_boolean_literals(self):
        from helm_guard.template_actions import Value, truthy
        assert truthy(Value(boolean=True)) is True
        assert truthy(Value(boolean=False)) is False
        assert truthy(Value(literal="false")) is True  # Go: non-empty string
        assert truthy(Value(literal="")) is False
        assert truthy(Value()) is None

    def test_eq_and_haskey_literals(self):
        from helm_guard.template_actions import Value
        context = Value(fields=(("ns", Value(literal="kube-system")),))
        eq_true = self._evaluate('{{ eq "a" "a" }}')
        eq_false = self._evaluate('{{ eq "a" "b" }}')
        has = self._evaluate('{{ hasKey . "ns" }}', context)
        missing = self._evaluate('{{ hasKey . "other" }}', context)
        assert eq_true[0].output == Value(boolean=True)
        assert eq_false[0].output == Value(boolean=False)
        assert has[0].output == Value(boolean=True)
        assert missing[0].output == Value(boolean=False)

    def test_index_chains_literal_key(self):
        actions = self._evaluate('{{ $name := "odm" }}{{ index .Values.operator $name }}')
        assert actions[1].output is not None
        assert actions[1].output.source == ".Values.operator.odm"

    def test_index_chains_values_resolved_key(self):
        values = {"operator": {"type": "odm", "odm": {"olm": {}}}}
        from helm_guard.template_actions import TemplateFlow
        flow = TemplateFlow(lambda _: None, values=values)
        actions = list(flow.evaluate(
            '{{- $t := .Values.operator.type -}}{{ index .Values.operator $t }}'
        ))
        assert actions[1].output is not None
        assert actions[1].output.source == ".Values.operator.odm"

    def test_haskey_on_values_source(self):
        values = {"operator": {"odm": {"olm": {"createNamespace": True}}}}
        from helm_guard.template_actions import TemplateFlow
        flow = TemplateFlow(lambda _: None, values=values)
        actions = list(flow.evaluate('{{ hasKey .Values.operator.odm.olm "createNamespace" }}'))
        assert actions[0].output is not None and actions[0].output.boolean is True
        actions = list(flow.evaluate('{{ hasKey .Values.operator.odm.olm "missing" }}'))
        assert actions[0].output is not None and actions[0].output.boolean is False


class TestProjectInclude:
    @staticmethod
    def _project(name, context, registry, values, active=frozenset(), budget=None):
        from helm_guard.include_resolution import project_include
        return project_include(
            name, context, registry, values,
            active=active, budget=budget if budget is not None else [0],
        )

    @staticmethod
    def _registry():
        lib = TemplateFile(path="templates/_lib.tpl", content=(
            '{{- define "lib.ns" -}}\napiVersion: v1\nkind: Namespace\nmetadata:\n'
            '  name: {{ .name }}\n  namespace: {{ .namespace }}\n{{- end -}}\n'
            '{{- define "lib.og" -}}\napiVersion: operators.coreos.com/v1\nkind: OperatorGroup\n'
            'metadata:\n  name: {{ .name }}\n  namespace: {{ .namespace }}\n{{- end -}}\n'
            '{{- define "lib.sub" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n  name: {{ .name }}\n'
            '  namespace: {{ .namespace }}\n{{- end -}}\n'
            '{{- define "lib.wrapper" -}}\n{{- $create := true -}}\n'
            '{{- if $create }}\n{{ include "lib.ns" . }}\n---\n{{- end }}\n'
            '{{ include "lib.og" . }}\n---\n{{ include "lib.sub" . }}\n{{- end -}}\n'
            '{{- define "lib.recursive" -}}\n{{ include "lib.recursive" . }}\n{{- end -}}\n'
        ))
        return build_registry([lib])

    @staticmethod
    def _context():
        from helm_guard.template_actions import Value
        return Value(fields=(
            ("name", Value(source=".Values.dep.name")),
            ("namespace", Value(source=".Values.dep.namespace")),
        ))

    def test_projection_resolves_identity_fields(self):
        values = {"dep": {"name": "operator", "namespace": "kube-system"}}
        projected = self._project("lib.sub", self._context(), self._registry(), values)
        assert projected is not None
        assert "kind: Subscription" in projected
        assert "name: operator" in projected
        assert "namespace: kube-system" in projected

    def test_projection_multi_doc_wrapper(self):
        from helm_guard.manifests import yaml_documents
        values = {"dep": {"name": "operator", "namespace": "kube-system"}}
        projected = self._project("lib.wrapper", self._context(), self._registry(), values)
        assert projected is not None
        docs = [document for _, document in yaml_documents(projected)]
        kinds = [line for doc in docs for line in doc.splitlines() if line.startswith("kind:")]
        assert kinds == ["kind: Namespace", "kind: OperatorGroup", "kind: Subscription"]

    def test_projection_cycle_declines(self):
        values = {"dep": {"name": "operator", "namespace": "kube-system"}}
        assert self._project("lib.recursive", self._context(), self._registry(), values) is None

    def test_projection_undecidable_identity_branch_declines(self):
        from helm_guard.parser import TemplateFile as TF
        from helm_guard.include_resolution import build_registry
        content = (
            '{{- define "lib.conditional" -}}\nkind: Subscription\n'
            '{{- if .Values.missing }}\nnamespace: {{ .Values.missing }}\n{{- end }}\n'
            "name: fixed\n{{- end -}}\n"
        )
        registry = build_registry([TF(path="templates/_lib.tpl", content=content)])
        assert self._project("lib.conditional", self._context(), registry, {}) is None

    def test_projection_undecidable_non_identity_branch_masked(self):
        from helm_guard.parser import TemplateFile as TF
        from helm_guard.include_resolution import build_registry
        content = (
            '{{- define "lib.optional" -}}\nkind: Subscription\n'
            '{{- with .version }}\nstartingCSV: {{ $.name }}.{{ . }}\n{{- end }}\n'
            "name: fixed\n{{- end -}}\n"
        )
        registry = build_registry([TF(path="templates/_lib.tpl", content=content)])
        projected = self._project("lib.optional", self._context(), registry, {})
        assert projected is not None
        assert "startingCSV" not in projected
        assert "name: fixed" in projected

    def test_projection_known_false_branch_blanked(self):
        from helm_guard.parser import TemplateFile as TF
        from helm_guard.include_resolution import build_registry
        content = (
            '{{- define "lib.branches" -}}\nkind: Subscription\n'
            '{{- if false }}\nname: from-if\n{{- else }}\nname: from-else\n{{- end }}\n'
            "namespace: kube-system\n{{- end -}}\n"
        )
        registry = build_registry([TF(path="templates/_lib.tpl", content=content)])
        projected = self._project("lib.branches", self._context(), registry, {})
        assert projected is not None
        assert "from-else" in projected
        assert "from-if" not in projected

    def test_projection_expression_context_include_masks(self):
        from helm_guard.parser import TemplateFile as TF
        from helm_guard.include_resolution import build_registry
        content = (
            '{{- define "lib.name" -}}\nfixedname\n{{- end -}}\n'
            '{{- define "lib.outer" -}}\nkind: Subscription\n'
            'name: {{ printf "prefix-%s" (include "lib.name" .) }}\n'
            "namespace: kube-system\n{{- end -}}\n"
        )
        registry = build_registry([TF(path="templates/_lib.tpl", content=content)])
        projected = self._project("lib.outer", self._context(), registry, {})
        assert projected is not None
        assert "fixedname" not in projected
        assert "helm-guard-unresolved" in projected

    def test_projection_budget_decline(self):
        from helm_guard.include_resolution import _MAX_PROJECTED
        from helm_guard.parser import TemplateFile as TF
        from helm_guard.include_resolution import build_registry
        big = "x" * (_MAX_PROJECTED + 1)
        content = '{{- define "lib.big" -}}\n' + big + "\n{{- end -}}\n"
        registry = build_registry([TF(path="templates/_lib.tpl", content=content)])
        assert self._project("lib.big", self._context(), registry, {}) is None


    def test_string_false_condition_is_truthy(self):
        """Go treats any non-empty string as truthy; only booleans are falsy."""
        flow = TemplateFlow(lambda _: None)
        actions = list(flow.evaluate('{{ $s := "safe" }}{{ if "false" }}{{ $s = .Values.payload }}{{ end }}{{ tpl $s . }}'))
        conditions = [e for e in actions if e.condition is not None]
        assert truthy(conditions[0].condition) is True

    def test_definite_reassignment_in_true_branch(self):
        """A definitely-executed reassignment must replace the old source."""
        flow = TemplateFlow(
            lambda _: None, values={"initialNs": "kube-system", "actualNs": "team-a"},
        )
        actions = list(flow.evaluate(
            "{{ $ns := .Values.initialNs }}{{ if true }}{{ $ns = .Values.actualNs }}{{ end }}{{ $ns }}"
        ))
        assert actions[-1].output is not None
        assert actions[-1].output.source == ".Values.actualNs"

    def test_uncertain_reassignment_is_not_resolved_as_previous(self):
        """A branch that may not run must not leave the previous exact source."""
        flow = TemplateFlow(
            lambda _: None, values={"initialNs": "kube-system", "actualNs": "team-a"},
        )
        actions = list(flow.evaluate(
            "{{ $ns := .Values.initialNs }}{{ if .Values.maybe }}{{ $ns = .Values.actualNs }}{{ end }}{{ $ns }}"
        ))
        assert actions[-1].output is not None
        from helm_guard.include_resolution import resolve_literal
        assert resolve_literal(actions[-1].output, {"initialNs": "kube-system", "actualNs": "team-a", "maybe": True}) is None

    def test_dotted_index_key_declines(self):
        """A dotted key cannot be spliced into a .Values path; taint stays on the base."""
        flow = TemplateFlow(
            lambda _: None,
            values={"targets": {"team.a": "team-a", "team": {"a": "kube-system"}}},
        )
        actions = list(flow.evaluate('{{ index .Values.targets "team.a" }}'))
        output = actions[0].output
        assert output is not None
        assert output.source == ".Values.targets"
        assert output.definite is False
    def test_plain_index_key_still_resolves(self):
        flow = TemplateFlow(lambda _: None, values={"targets": {"team-a": "ok"}})
        actions = list(flow.evaluate('{{ index .Values.targets "team-a" }}'))
        assert actions[0].output is not None
        assert actions[0].output.source == ".Values.targets.team-a"


class TestBuildRegistry:
    def test_registry_extracts_simple_define(self):
        from helm_guard.include_resolution import build_registry
        content = (
            '{{- define "lib.subscription" -}}\n'
            "apiVersion: operators.coreos.com/v1alpha1\n"
            "kind: Subscription\n"
            "{{- end -}}\n"
        )
        registry = build_registry([_file("templates/_lib.tpl", content)])
        assert list(registry) == ["lib.subscription"]
        body = registry["lib.subscription"]
        assert body.name == "lib.subscription"
        assert body.path == "templates/_lib.tpl"
        assert body.line == 1
        assert "kind: Subscription" in body.text

    def test_registry_handles_nested_blocks(self):
        from helm_guard.include_resolution import build_registry
        content = (
            '{{- define "lib.wrapper" -}}\n'
            "kind: ConfigMap\n"
            '{{- if .labels }}\n'
            "labels: fixed\n"
            '{{- else if .annotations }}\n'
            "annotations: fixed\n"
            "{{- end }}\n"
            '{{- with .data }}\n'
            "data: fixed\n"
            "{{- end }}\n"
            "{{- end }}\n"
            "after: true\n"
        )
        registry = build_registry([_file("templates/_lib.tpl", content)])
        body = registry["lib.wrapper"]
        assert body.text.endswith("{{- end }}\n")
        assert "after: true" not in body.text

    def test_registry_last_definition_wins(self):
        from helm_guard.include_resolution import build_registry
        content = (
            '{{- define "lib.duplicate" -}}\nfirst\n{{- end -}}\n'
            '{{- define "lib.duplicate" -}}\nsecond\n{{- end -}}\n'
        )
        registry = build_registry([_file("templates/_lib.tpl", content)])
        assert "second" in registry["lib.duplicate"].text

    def test_registry_reads_tpl_files_and_multiple_files(self):
        from helm_guard.include_resolution import build_registry
        first = '{{- define "lib.a" -}}\nA\n{{- end -}}\n'
        second = '{{ define "lib.b" }}\nB\n{{ end }}\n'
        registry = build_registry([
            _file("templates/_a.tpl", first),
            _file("templates/sub/_b.yaml", second),
        ])
        assert set(registry) == {"lib.a", "lib.b"}
        assert registry["lib.b"].path == "templates/sub/_b.yaml"
