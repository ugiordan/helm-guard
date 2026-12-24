"""Regression coverage for static chart checks."""

from pathlib import Path

import pytest

from helm_guard.checks import run_checks
from helm_guard.config import ScannerConfig
from helm_guard.parser import parse_chart_dir


def _chart(path: Path, template: str, values: str = "{}\n") -> Path:
    (path / "Chart.yaml").write_text("apiVersion: v2\nname: probe\nversion: 1.0.0\n")
    (path / "values.yaml").write_text(values)
    (path / "templates").mkdir()
    (path / "templates" / "main.yaml").write_text(template)
    return path


def _find(chart, *ids, **config):
    return [
        finding for finding in run_checks(parse_chart_dir(chart), ScannerConfig(**config))
        if finding["rule_id"] in ids
    ]


@pytest.mark.parametrize("source", ["files/status.sh", "assets/config/operator.txt"])
def test_tpl_bundled_source_and_values_context(tmp_path, source):
    chart = _chart(tmp_path, f'data:\n  run: {{{{ tpl (.Files.Get "{source}") . }}}}\n')
    (chart / source).parent.mkdir(parents=True)
    (chart / source).write_text('echo {{ .Release.Name | quote }}\n')
    assert _find(chart, "HLM-INJ-001") == []


@pytest.mark.parametrize(
    ("action", "severities"),
    [
        ('{{ tpl "fixed" .Values }}', []),
        ('{{ tpl (include "fragment" .) . }}', ["HIGH"]),
        ('{{ $text := .Values.text }}{{ tpl $text . }}', ["CRITICAL"]),
        ('{{ tpl\n  .Values.text . }}', ["CRITICAL"]),
        ('{{ printf "%s" (tpl .Values.text .) }}', ["CRITICAL"]),
        ('{{ . | tpl .Values.fragment }}', ["CRITICAL"]),
        ('{{/* {{ tpl .Values.text . }} */}}', []),
    ],
)
def test_tpl_source_provenance(tmp_path, action, severities):
    assert [f["severity"] for f in _find(_chart(tmp_path, action), "HLM-INJ-001")] == severities


def test_tpl_scans_nested_actions_in_bundled_file(tmp_path):
    chart = _chart(tmp_path, '{{ tpl (.Files.Get "files/fragment.txt") . }}\n')
    (chart / "files").mkdir()
    fragment = chart / "files" / "fragment.txt"
    fragment.write_text("{{ tpl .Values.text . }}\n")
    findings = _find(chart, "HLM-INJ-001")
    assert [(f["severity"], f["file"]) for f in findings] == [("CRITICAL", str(fragment))]


@pytest.mark.parametrize("ignored", [False, True])
def test_tpl_reports_unverified_bundled_file(tmp_path, ignored):
    chart = _chart(tmp_path, '{{ tpl (.Files.Get "files/fragment.txt") . }}\n')
    if ignored:
        (chart / "files").mkdir()
        (chart / "files" / "fragment.txt").write_text("fixed")
        (chart / ".helmignore").write_text("files/\n")
    assert [f["severity"] for f in _find(chart, "HLM-INJ-001")] == ["HIGH"]


def test_tpl_applies_sensitive_function_checks_to_bundled_template_text(tmp_path):
    chart = _chart(tmp_path, '{{ tpl (.Files.Get "files/fragment.txt") . }}\n')
    (chart / "files").mkdir()
    fragment = chart / "files" / "fragment.txt"
    fragment.write_text('prefix {{ lookup "v1" "ConfigMap" "operator-ns" "example" }}\n')
    findings = _find(chart, "HLM-INJ-001", "HLM-INJ-004")
    assert [(f["rule_id"], f["file"]) for f in findings] == [("HLM-INJ-004", str(fragment))]


def test_tpl_loop_carried_assignment_is_not_exempt(tmp_path):
    chart = _chart(tmp_path, """{{ $text := "fixed" }}
{{ range .Values.items }}
{{ tpl $text $ }}
{{ $text = .Values.text }}
{{ end }}
""")
    assert [f["severity"] for f in _find(chart, "HLM-INJ-001")] == ["HIGH"]


def test_tpl_binding_reaches_shell_source(tmp_path):
    """tpl output stored in a variable still interpolates values into shell."""
    chart = _chart(tmp_path, "script: |\n  {{ $run := tpl `echo {{ .Values.payload }}` . }}\n  {{ $run }}\n")
    findings = _find(chart, "HLM-INJ-002")
    assert [f["line_start"] for f in findings] == [3]
    assert ".Values.payload" in findings[0]["message"]


def test_include_wrapped_shell_helper_is_scanned(tmp_path):
    """Shell sources inside defines called via include must not lose .Values provenance."""
    chart = _chart(tmp_path,
                   '{{ include "lib.run" . }}\n',
                   )
    (chart / "templates" / "_lib.tpl").write_text(
        '{{- define "lib.run" -}}\ncommand:\n  - sh\n  - -c\n  - echo {{ .Values.payload }}\n{{- end -}}\n'
    )
    findings = _find(chart, "HLM-INJ-002", "payload")
    assert findings and "_lib.tpl" in findings[0]["file"]


def test_else_if_chain_emits_only_first_matching_arm(tmp_path):
    """Helm emits the first true arm; later arms must not create duplicate keys."""
    tmpl = '{{ include "lib.sub" (dict "namespace" .Values.ns) }}'
    lib = (
        '{{- define "lib.sub" -}}\napiVersion: operators.coreos.com/v1alpha1\n'
        'kind: Subscription\nmetadata:\n'
        '{{- if true }}\n  namespace: kube-system\n{{- else if true }}\n  namespace: team-a\n{{- end }}\n'
        "{{- end -}}\n"
    )
    chart = _chart(tmp_path, tmpl, "ns: x\n")
    (chart / "templates" / "_lib.tpl").write_text(lib)
    findings = [
        f for f in run_checks(parse_chart_dir(chart), ScannerConfig(privileged_namespaces=["kube-system", "team-a"]))
        if f["rule_id"] in {"HLM-OLM-003", "HLM-NS-001"}
    ]
    assert [(f["rule_id"], f["namespace"]) for f in findings] == [("HLM-OLM-003", "kube-system")]


def test_pathological_nesting_does_not_crash_the_scan(tmp_path):
    """Deeply nested YAML raises RecursionError inside the parser; it must not escape."""
    chart = _chart(tmp_path, "a:\n" + "".join("  " * i + "- b:\n" for i in range(1, 200)))
    assert _find(chart, "HLM-NS-001") == []


def test_deep_dict_context_does_not_abort_injection_scan(tmp_path):
    """A crafted chart must not crash tpl-context hashing (CWE-674)."""
    chain = '{{ $ctx := dict "next" "leaf" }}'
    for _ in range(600):
        chain += '{{ $ctx = dict "next" $ctx }}'
    chain += '{{ tpl "fixed" $ctx }}'
    chart = _chart(tmp_path, chain)
    assert _find(chart, "HLM-INJ-001") == []


def test_injection_scan_survives_unparseable_deep_document(tmp_path):
    """A RecursionError document must not discard findings from later documents."""
    deep = "a:\n" + "".join("  " * i + "- b:\n" for i in range(1, 300))
    template = deep + "---\nscript: |\n  echo {{ .Values.payload }}\n"
    chart = _chart(tmp_path, template, "payload: p\n")
    findings = _find(chart, "HLM-INJ-002")
    assert [f["line_start"] for f in findings] == [303]


def test_dict_context_nesting_is_bounded():
    """Values nested deeper than the cap degrade to unknown instead of recursing."""
    from helm_guard.template_actions import TemplateFlow
    content = '{{ $c := dict "v" "x" }}'
    for _ in range(100):
        content += '{{ $c := dict "next" $c }}'
    content += "{{ $c }}"
    flow = TemplateFlow(lambda _: None)
    output = list(flow.evaluate(content))[-1].output
    assert output is not None
    depth = 0
    while output is not None and output.fields is not None:
        output = output.fields[0][1]
        depth += 1
    assert depth < 70


def test_tpl_custom_values_field_has_unresolved_provenance(tmp_path):
    chart = _chart(tmp_path, '{{ with (dict "Values" .Values.text) }}{{ tpl .Values $ }}{{ end }}\n')
    assert [f["severity"] for f in _find(chart, "HLM-INJ-001")] == ["CRITICAL"]


def test_tpl_literal_from_custom_dict_is_known_text(tmp_path):
    chart = _chart(tmp_path, '{{ with (dict "Values" "fixed") }}{{ tpl .Values $ }}{{ end }}\n')
    assert _find(chart, "HLM-INJ-001") == []


def test_shell_conditions_never_emit_their_values(tmp_path):
    chart = _chart(tmp_path, """data:
  script: |
    {{- if $.Values.cleanup }}
    echo "$ns"
    {{- end }}
    {{ if .Values.condition }}echo {{ .Values.message | quote }}{{ end }}
""")
    findings = _find(chart, "HLM-INJ-002")
    assert [f["line_start"] for f in findings] == [6]
    assert ".Values.message" in findings[0]["message"]


def test_shell_checks_script_but_not_later_arguments(tmp_path):
    chart = _chart(tmp_path, """command: [sh, -c]
args:
  - 'echo {{ .Values.first }}'
  - '{{ .Values.data }}'
""")
    assert [f["line_start"] for f in _find(chart, "HLM-INJ-002")] == [3]


def test_shell_checks_inline_tpl_output_after_unparseable_document(tmp_path):
    chart = _chart(tmp_path, """unknown: [
---
data:
  script: |
    {{ tpl `echo {{ .text }}` .Values }}
""")
    findings = _find(chart, "HLM-INJ-002")
    assert [f["line_start"] for f in findings] == [5]
    assert ".Values.text" in findings[0]["message"]


def test_shell_namespace_guard_is_scoped_to_the_validated_binding(tmp_path):
    chart = _chart(tmp_path, """script: |
  {{ $ns := .Values.namespace }}
  {{ if regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $ns }}
  echo {{ $ns }}
  {{ if .Values.useOverride }}
  {{ $ns := .Values.namespace | lower }}
  echo {{ $ns }}
  {{ end }}
  {{ else }}
  echo {{ $ns }}
  {{ end }}
""")
    assert [f["line_start"] for f in _find(chart, "HLM-INJ-002")] == [7, 10]


@pytest.mark.parametrize("conditional_fail", [False, True])
def test_shell_early_fail_guard_requires_unconditional_validation(tmp_path, conditional_fail):
    failure = '{{ if .Values.enforce }}{{ fail "invalid namespace" }}{{ end }}'
    if not conditional_fail:
        failure = '{{ fail "invalid namespace" }}'
    chart = _chart(tmp_path, """script: |
  {{ $ns := .Values.namespace }}
  {{ if not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $ns) }}
  """ + failure + """
  {{ end }}
  echo {{ $ns }}
""")
    assert [f["line_start"] for f in _find(chart, "HLM-INJ-002")] == (
        [6] if conditional_fail else []
    )


@pytest.mark.parametrize(("component", "registry"), [
    ("nvidia", "nvcr.io/nvidia"),
    ("storageDriver", "registry.example.org/platform"),
])
def test_pin_rules_classify_complete_image_configs(tmp_path, component, registry):
    digest = "sha256:" + "a" * 64
    chart = _chart(tmp_path, "", f"""imagePullPolicy: Always
imagePullSecrets:
  - name: rhai-pull-secret
unrelated:
  repository: registry.example.org/charts
  tag: latest
{component}:
  repository: {registry}
  image: driver
  version: "595.91.07"
sidecarImage: registry.example.org:5000/sidecar:latest
initImage: registry.example.org/init:latest@{digest}
image:
  repository: registry.example.org/app
  tag: latest
""")
    findings = _find(chart, "HLM-PIN-003", "HLM-PIN-006")
    assert sorted((f["rule_id"], f["line_start"]) for f in findings) == [
        ("HLM-PIN-003", 10), ("HLM-PIN-003", 11), ("HLM-PIN-006", 15),
    ]
    assert findings[0]["image"] == f"{registry}/driver:595.91.07"
    assert [f["line_start"] for f in _find(
        chart, "HLM-PIN-003", skip_checks=["HLM-PIN-006"],
    )] == [10, 11, 15]


def test_pin_rules_reject_incomplete_digests(tmp_path):
    chart = _chart(tmp_path, "", """image: registry.example.org/app@sha256:abcd
sidecarImage:
  repository: registry.example.org/sidecar
  digest: sha256:1234
""")
    assert [f["line_start"] for f in _find(chart, "HLM-PIN-003", "HLM-PIN-006")] == [1, 4]
