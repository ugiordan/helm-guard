"""Tests for Phase 2 checks: hooks, OLM, provenance."""

import tempfile
from pathlib import Path

import pytest

from helm_guard.checks import run_checks
from helm_guard.config import ScannerConfig
from helm_guard.parser import ChartInfo, TemplateFile, parse_chart_dir

FIXTURES = Path(__file__).parent / "fixtures"


def _run(fixture: str | Path, **config_kwargs) -> list[dict]:
    config = ScannerConfig(**config_kwargs)
    chart = parse_chart_dir(FIXTURES / fixture)
    return run_checks(chart, config)


def _rule_ids(findings: list[dict]) -> list[str]:
    return [f["rule_id"] for f in findings]


def _write_olm_chart(
    chart_dir: Path, template: str, values: str = "{}\n", *, name: str = "operator",
) -> Path:
    (chart_dir / "Chart.yaml").write_text(f"apiVersion: v2\nname: {name}\nversion: 1.0.0\n")
    (chart_dir / "values.yaml").write_text(values)
    template_path = chart_dir / "templates" / f"{name}.yaml"
    template_path.parent.mkdir()
    template_path.write_text(template)
    return template_path


# --- Hook checks ---


class TestHookChecks:
    def test_hook_001_no_security_context(self):
        findings = _run("test-chart-phase2")
        hook001 = [f for f in findings if f["rule_id"] == "HLM-HOOK-001"]
        assert len(hook001) >= 1
        # hook-job.yaml has a hook but no securityContext
        assert any("hook-job.yaml" in f["file"] for f in hook001)

    def test_hook_001_with_security_context_clean(self):
        findings = _run("test-chart-phase2")
        hook001 = [f for f in findings if f["rule_id"] == "HLM-HOOK-001"]
        # hook-clean.yaml has both hook and securityContext, should not be flagged
        assert not any("hook-clean.yaml" in f["file"] for f in hook001)

    def test_hook_001_severity(self):
        findings = _run("test-chart-phase2")
        hook001 = [f for f in findings if f["rule_id"] == "HLM-HOOK-001"]
        assert all(f["severity"] == "HIGH" for f in hook001)

    def test_hook_002_before_creation_delete(self):
        findings = _run("test-chart-phase2")
        hook002 = [f for f in findings if f["rule_id"] == "HLM-HOOK-002"]
        assert len(hook002) >= 1
        assert any("hook-delete.yaml" in f["file"] for f in hook002)
        assert hook002[0]["severity"] == "MEDIUM"

    def test_hook_002_succeeded_policy_clean(self):
        findings = _run("test-chart-phase2")
        hook002 = [f for f in findings if f["rule_id"] == "HLM-HOOK-002"]
        # hook-clean.yaml uses hook-succeeded policy, should NOT be flagged
        assert not any("hook-clean.yaml" in f["file"] for f in hook002)

    def test_hook_001_no_hooks_clean_chart(self):
        findings = _run("clean-chart")
        assert "HLM-HOOK-001" not in _rule_ids(findings)
        assert "HLM-HOOK-002" not in _rule_ids(findings)


# --- OLM checks ---


class TestOLMChecks:
    def test_olm_001_automatic_install_plan(self):
        findings = _run("test-chart-phase2")
        olm001 = [f for f in findings if f["rule_id"] == "HLM-OLM-001"]
        assert len(olm001) >= 1
        assert olm001[0]["severity"] == "HIGH"
        assert "Automatic" in olm001[0]["message"]

    def test_olm_001_clean_chart(self):
        findings = _run("clean-chart")
        assert "HLM-OLM-001" not in _rule_ids(findings)

    def test_olm_001_template_fallback(self):
        """OLM-001 should also detect hardcoded installPlanApproval in templates."""
        chart = ChartInfo(
            chart_yaml={},
            values_yaml={},
            values_schema=None,
            chart_lock=None,
            template_files=[
                TemplateFile(
                    path="templates/subscription.yaml",
                    content=(
                        "apiVersion: operators.coreos.com/v1alpha1\n"
                        "kind: Subscription\n"
                        "spec:\n"
                        "  installPlanApproval: Automatic\n"
                        "  channel: stable\n"
                    ),
                ),
            ],
            has_prov=False,
            chart_dir="/tmp/test",
        )
        config = ScannerConfig()
        findings = run_checks(chart, config)
        olm001 = [f for f in findings if f["rule_id"] == "HLM-OLM-001"]
        assert len(olm001) >= 1

    def test_olm_002_community_catalog(self):
        findings = _run("test-chart-phase2")
        olm002 = [f for f in findings if f["rule_id"] == "HLM-OLM-002"]
        assert len(olm002) >= 1
        assert olm002[0]["severity"] == "MEDIUM"
        assert "community-operators" in olm002[0]["message"]

    def test_olm_002_clean_chart(self):
        findings = _run("clean-chart")
        assert "HLM-OLM-002" not in _rule_ids(findings)

    def test_privileged_namespace_checks_ignore_unused_namespace_value(self):
        """The Job templates do not use the fixture's operator.namespace value."""
        findings = _run("test-chart-phase2")
        assert not {"HLM-NS-001", "HLM-OLM-003"}.intersection(_rule_ids(findings))

    def test_olm_003_clean_chart(self):
        findings = _run("clean-chart")
        assert "HLM-OLM-003" not in _rule_ids(findings)

    def test_olm_003_finding_survives_unrelated_conditional_block(self, tmp_path):
        """A field-level if must not hide the whole object from the scanner."""
        _write_olm_chart(tmp_path, """apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: operator
  namespace: openshift-operators
  {{- if .Values.labels }}
  labels:
    tier: operator
  {{- end }}
""", "labels: true\n")
        assert [
            (f["rule_id"], f["kind"], f["namespace"], f["line_start"], f["severity"])
            for f in self._namespace_findings(tmp_path)
        ] == [("HLM-OLM-003", "Subscription", "openshift-operators", 5, "HIGH")]

    def test_optional_namespace_from_values_is_resolved_inside_conditional(self, tmp_path):
        _write_olm_chart(tmp_path, """apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg
  {{- if .Values.ns }}
  namespace: {{ .Values.ns }}
  {{- end }}
""", "ns: kube-system\n")
        assert [
            (f["rule_id"], f["kind"], f["namespace"], f["line_start"], f["severity"])
            for f in self._namespace_findings(tmp_path)
        ] == [("HLM-NS-001", "ConfigMap", "kube-system", 6, "LOW")]

    @pytest.mark.parametrize("block", [
        "{{- range .Values.targets }}",
        "{{- with .Values.config }}",
    ], ids=["range", "with"])
    def test_loop_block_resource_is_checked(self, tmp_path, block):
        values = "targets: [{name: a}]\nconfig: {name: a}\n"
        _write_olm_chart(tmp_path, f"""{block}
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .name }}
  namespace: kube-system
{{{{- end }}}}
""", values)
        assert [
            (f["rule_id"], f["kind"], f["namespace"], f["line_start"], f["severity"])
            for f in self._namespace_findings(tmp_path)
        ] == [("HLM-NS-001", "ConfigMap", "kube-system", 6, "LOW")]

    def test_else_if_chain_label_variants_report_shared_namespace(self, tmp_path):
        _write_olm_chart(tmp_path, """apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg
  namespace: kube-system
  {{- if .Values.a }}
  labels:
    tier: a
  {{- else if .Values.b }}
  labels:
    tier: b
  {{- end }}
""", "a: false\nb: true\n")
        assert [
            (f["rule_id"], f["kind"], f["namespace"], f["line_start"], f["severity"])
            for f in self._namespace_findings(tmp_path)
        ] == [("HLM-NS-001", "ConfigMap", "kube-system", 5, "LOW")]

    @staticmethod
    def _namespace_findings(chart_dir: Path, **config_kwargs) -> list[dict]:
        findings = [
            f for f in _run(chart_dir, **config_kwargs)
            if f["rule_id"] in {"HLM-NS-001", "HLM-OLM-003"}
        ]
        return sorted(findings, key=lambda f: f["line_start"])

    def test_namespace_checks_use_separate_rules_for_olm_install_objects(self, tmp_path):
        _write_olm_chart(tmp_path, """apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: auth-reader, namespace: kube-system}
---
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata: {name: operator, namespace: kube-system}
""", "webhook:\n  namespace: kube-system\n")
        findings = self._namespace_findings(tmp_path)
        assert [
            (f["rule_id"], f["kind"], f["namespace"], f["line_start"], f["severity"])
            for f in findings
        ] == [
            ("HLM-NS-001", "RoleBinding", "kube-system", 3, "LOW"),
            ("HLM-OLM-003", "Subscription", "kube-system", 7, "HIGH"),
        ]
        assert self._namespace_findings(tmp_path, privileged_namespaces=["operator-ns"]) == []

    @pytest.mark.parametrize(("chart_name", "api_version", "kind", "expected_kind"), [
        ("catalog-installer", '{{ "operators.coreos.com/v1alpha1" }}', '{{ "Subscription" }}', "Subscription"),
        ("operator-bundle", "{{ .Values.resource.apiVersion | quote }}",
         "{{ quote .Values.resource.kind }}", "ClusterServiceVersion"),
    ])
    def test_olm_003_resolves_literal_and_values_based_identity(
        self, tmp_path, chart_name, api_version, kind, expected_kind,
    ):
        filename = _write_olm_chart(tmp_path, f"""{{{{- if .Values.enabled }}}}
apiVersion: {api_version}
kind: {kind}
metadata:
  name: {{{{ include "operator.fullname" . }}}}
  namespace: {{{{ .Values.resource.namespace }}}}
{{{{- end }}}}
""", """enabled: true
resource:
  apiVersion: operators.coreos.com/v1alpha1
  kind: ClusterServiceVersion
  namespace: restricted
""", name=chart_name)
        findings = self._namespace_findings(tmp_path, privileged_namespaces=["restricted"])
        assert [
            (f["rule_id"], f["severity"], f["kind"], f["namespace"], f["file"], f["line_start"])
            for f in findings
        ] == [
            ("HLM-OLM-003", "HIGH", expected_kind, "restricted", str(filename), 6),
        ]

    @pytest.mark.parametrize(("api_version", "kind", "identity_resolved"), [
        ('"operators.coreos.com/{{ include "dynamic.version" . }}"', "Subscription", False),
        ("operators.coreos.com/v1alpha1", '{{ include "dynamic.kind" . }}', False),
        ('{{ "example.org/v1" }}', "Subscription", True),
        ("operators.coreos.com/v1alpha1", "{{ .Values.resource.kind }}", False),
    ])
    def test_namespace_check_reports_known_placement_with_templated_identity(
        self, tmp_path, api_version, kind, identity_resolved,
    ):
        _write_olm_chart(tmp_path, f"""apiVersion: {api_version}
kind: {kind}
metadata: {{name: sample, namespace: kube-system}}
""")
        findings = self._namespace_findings(tmp_path)
        assert len(findings) == 1
        finding = findings[0]
        assert (finding["rule_id"], finding["severity"], finding["line_start"]) == ("HLM-NS-001", "LOW", 3)
        assert finding["identity_resolved"] is identity_resolved

    @pytest.mark.parametrize("alternative_kind", ["CatalogSource", "Subscription"])
    def test_namespace_checks_report_shared_placement_once_and_check_next_document(
        self, tmp_path, alternative_kind,
    ):
        _write_olm_chart(tmp_path, """{{ if .Values.legacy }}
apiVersion: operators.coreos.com/v1alpha1
kind: """ + alternative_kind + """
{{ else }}
apiVersion: example.org/v1
kind: Subscription
{{ end }}
metadata: {name: ambiguous, namespace: kube-system}
---
apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata: {name: verified, namespace: kube-system}
""")
        findings = self._namespace_findings(tmp_path)
        assert [(f["rule_id"], f["resource_name"], f["line_start"]) for f in findings] == [
            ("HLM-NS-001", "ambiguous", 8),
            ("HLM-OLM-003", "verified", 12),
        ]

    @pytest.mark.parametrize(("namespace", "expected"), [
        ("{{ .Values.targetNamespace }}", []),
        ("{{ .Values.targetNamespace | quote }}", ["null"]),
    ])
    def test_olm_003_respects_yaml_quoting_for_known_template_values(self, tmp_path, namespace, expected):
        _write_olm_chart(tmp_path, f"""apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: sample
  namespace: {namespace}
""", 'targetNamespace: "null"\n')
        findings = self._namespace_findings(tmp_path, privileged_namespaces=["null"])
        assert [f["namespace"] for f in findings] == expected

    def test_olm_003_resolves_subscription_through_dict_include(self, tmp_path):
        operator_yaml = """{{- $dep := .Values.dependencies.agent -}}
{{ include "chart.subscription" (dict
  "name" $dep.olm.name
  "namespace" $dep.olm.namespace
  "root" $
) }}
"""
        host = _write_olm_chart(tmp_path, operator_yaml, """dependencies:
  agent:
    olm:
      name: agent-operator
      namespace: openshift-operators
""")
        lib = tmp_path / "templates" / "_lib.tpl"
        lib.write_text(
            '{{- define "chart.subscription" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n  name: {{ .name }}\n  namespace: {{ .namespace }}\n'
            "{{- end -}}\n"
        )
        findings = self._namespace_findings(tmp_path)
        assert [
            (f["rule_id"], f["severity"], f["kind"], f["namespace"], f["resource_name"],
             f["identity_resolved"], f["template"])
            for f in findings
        ] == [
            ("HLM-OLM-003", "HIGH", "Subscription", "openshift-operators", "agent-operator",
             True, str(lib)),
        ]
        assert findings[0]["file"] == str(host)
        assert findings[0]["line_start"] == 2

    def test_ns_001_resolves_include(self, tmp_path):
        host = _write_olm_chart(tmp_path, (
            '{{ include "lib.configmap" (dict "name" .Values.app.name '
            '"namespace" .Values.app.namespace) }}\n'
        ), "app:\n  name: cm\n  namespace: default\n")
        (tmp_path / "templates" / "_lib.tpl").write_text(
            '{{- define "lib.configmap" -}}\napiVersion: v1\nkind: ConfigMap\nmetadata:\n'
            '  name: {{ .name }}\n  namespace: {{ .namespace }}\n{{- end -}}\n'
        )
        findings = self._namespace_findings(tmp_path)
        assert [
            (f["rule_id"], f["severity"], f["kind"], f["namespace"], f["line_start"])
            for f in findings
        ] == [("HLM-NS-001", "LOW", "ConfigMap", "default", 1)]
        assert findings[0]["file"] == str(host)

    def test_include_under_unknown_host_conditional_still_expands(self, tmp_path):
        _write_olm_chart(tmp_path, (
            '{{- if .Values.missing }}\n'
            '{{ include "chart.subscription" (dict "name" "op" '
            '"namespace" "openshift-operators") }}\n'
            "{{- end }}\n"
        ))
        (tmp_path / "templates" / "_lib.tpl").write_text(
            '{{- define "chart.subscription" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n  name: {{ .name }}\n  namespace: {{ .namespace }}\n'
            "{{- end -}}\n"
        )
        assert [
            (f["rule_id"], f["severity"], f["namespace"], f["line_start"])
            for f in self._namespace_findings(tmp_path)
        ] == [("HLM-OLM-003", "HIGH", "openshift-operators", 2)]

    def test_unresolvable_binding_skips_expansion(self, tmp_path):
        _write_olm_chart(tmp_path, (
            '{{- $dep := .Values.dependencies.agent -}}\n'
            '{{ include "chart.subscription" (dict "name" $dep.olm.name '
            '"namespace" $dep.olm.missing) }}\n'
        ), "dependencies:\n  agent:\n    olm:\n      name: op\n      namespace: x\n")
        (tmp_path / "templates" / "_lib.tpl").write_text(
            '{{- define "chart.subscription" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n  name: {{ .name }}\n  namespace: {{ .namespace }}\n'
            "{{- end -}}\n"
        )
        assert self._namespace_findings(tmp_path) == []

    def test_marker_collision_in_projected_text(self, tmp_path):
        _write_olm_chart(tmp_path, (
            '{{ include "chart.subscription" (dict "name" .Values.name '
            '"namespace" .Values.ns) }}\n'
        ), "name: op\nns: openshift-operators\n")
        (tmp_path / "templates" / "_lib.tpl").write_text(
            '{{- define "chart.subscription" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n  name: {{ .name }}\n  namespace: {{ .namespace }}\n'
            '  annotations:\n    note: helm-guard-unresolved\n{{- end -}}\n'
        )
        findings = self._namespace_findings(tmp_path)
        assert [
            (f["rule_id"], f["kind"], f["namespace"], f["resource_name"])
            for f in findings
        ] == [("HLM-OLM-003", "Subscription", "openshift-operators", "op")]

    def test_expression_context_include_is_not_expanded(self, tmp_path):
        """An include inside a printf renders into a string, not a resource."""
        _write_olm_chart(tmp_path, (
            '{{ printf "x-%s" (include "chart.subscription" (dict "name" "op" '
            '"namespace" "openshift-operators")) }}\n'
        ))
        (tmp_path / "templates" / "_lib.tpl").write_text(
            '{{- define "chart.subscription" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n  name: {{ .name }}\n  namespace: {{ .namespace }}\n'
            "{{- end -}}\n"
        )
        assert self._namespace_findings(tmp_path) == []

    def test_piped_host_include_is_not_expanded(self, tmp_path):
        """A piped include reformats output; the object is not standalone."""
        _write_olm_chart(tmp_path, (
            '{{ include "chart.subscription" (dict "name" "op" '
            '"namespace" "openshift-operators") | nindent 4 }}\n'
        ))
        (tmp_path / "templates" / "_lib.tpl").write_text(
            '{{- define "chart.subscription" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n  name: {{ .name }}\n  namespace: {{ .namespace }}\n'
            "{{- end -}}\n"
        )
        assert self._namespace_findings(tmp_path) == []

    def test_transformed_namespace_is_not_resolved_as_exact(self, tmp_path):
        """trimPrefix changes the value; taint provenance must not become exact."""
        tmpl = '{{ include "lib.sub" (dict "namespace" .Values.nsBase) }}'
        lib = (
            '{{- define "lib.sub" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n'
            '  namespace: {{ .namespace | trimPrefix "kube-" }}\n'
            "{{- end -}}\n"
        )
        _write_olm_chart(tmp_path, tmpl, "nsBase: kube-system\n")
        (tmp_path / "templates" / "_lib.tpl").write_text(lib)
        assert self._namespace_findings(
            tmp_path, privileged_namespaces=["system", "kube-system"],
        ) == []

    def test_quoted_namespace_still_resolves(self, tmp_path):
        """quote/squote wrap the value without changing it; resolution stands."""
        tmpl = '{{ include "lib.sub" (dict "namespace" .Values.nsBase) }}'
        lib = (
            '{{- define "lib.sub" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n'
            '  namespace: {{ .namespace | quote }}\n'
            "{{- end -}}\n"
        )
        _write_olm_chart(tmp_path, tmpl, "nsBase: kube-system\n")
        (tmp_path / "templates" / "_lib.tpl").write_text(lib)
        findings = self._namespace_findings(tmp_path)
        assert [(f["rule_id"], f["namespace"]) for f in findings] == [("HLM-OLM-003", "kube-system")]

    def test_origin_line_is_include_line(self, tmp_path):
        host = _write_olm_chart(tmp_path, (
            '{{ include "chart.subscription" (dict "name" "op" '
            '"namespace" "openshift-operators") }}\n'
        ))
        (tmp_path / "templates" / "_lib.tpl").write_text(
            '{{- define "chart.subscription" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
            'kind: Subscription\nmetadata:\n  name: {{ .name }}\n  namespace: {{ .namespace }}\n'
            "{{- end -}}\n"
        )
        finding, = self._namespace_findings(tmp_path)
        assert (finding["file"], finding["line_start"]) == (str(host), 1)


# --- Provenance checks ---


class TestProvenanceChecks:
    def test_prov_001_no_prov_file(self):
        # PROV-001 is disabled by default. Run with empty skip list.
        # PROV-001 is INFO severity, so we need min_severity=INFO to see it.
        findings = _run("test-chart-phase2", skip_checks=[], min_severity="INFO")
        prov001 = [f for f in findings if f["rule_id"] == "HLM-PROV-001"]
        assert len(prov001) == 1
        assert prov001[0]["severity"] == "INFO"

    def test_prov_001_disabled_by_default(self):
        findings = _run("test-chart-phase2")
        assert "HLM-PROV-001" not in _rule_ids(findings)

    def test_prov_001_with_prov_file(self):
        """Chart with .prov file should not trigger PROV-001."""
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "Chart.yaml").write_text(
                "apiVersion: v2\nname: signed\nversion: 1.0.0\n"
            )
            (Path(td) / "values.yaml").write_text("replicaCount: 1\n")
            (Path(td) / "signed-1.0.0.tgz.prov").write_text("provenance data")
            chart = parse_chart_dir(td)
            config = ScannerConfig(skip_checks=[])
            findings = run_checks(chart, config)
            assert "HLM-PROV-001" not in [f["rule_id"] for f in findings]
