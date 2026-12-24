"""Namespace security checks for Helm charts."""

from __future__ import annotations

from helm_guard.checks._common import _finding, register_check
from helm_guard.config import ScannerConfig
from helm_guard.include_resolution import build_registry
from helm_guard.manifests import manifests_from_yaml
from helm_guard.parser import ChartInfo

_OLM_API_GROUP = "operators.coreos.com"
_OLM_INSTALL_KINDS = frozenset({"Subscription", "ClusterServiceVersion"})


def namespace_placement_findings(chart: ChartInfo, config: ScannerConfig, *, olm: bool) -> list[dict]:
    rule_id = "HLM-OLM-003" if olm else "HLM-NS-001"
    severity = "HIGH" if olm else "LOW"
    title = "Operator in privileged namespace" if olm else "Resource in privileged namespace"
    remediation = (
        "Use a dedicated namespace for operators." if olm
        else "Use a dedicated namespace for the resource."
    )
    findings = []
    registry = build_registry(chart.template_files)
    for template in chart.template_files:
        for manifest in manifests_from_yaml(
            template.content, template.path, chart.values_yaml, registry,
        ):
            namespace = manifest.namespace
            if namespace not in config.privileged_namespaces:
                continue
            is_olm = manifest.group == _OLM_API_GROUP and manifest.kind in _OLM_INSTALL_KINDS
            if is_olm != olm:
                continue
            identity_resolved = bool(manifest.kind and manifest.api_version)
            resource = manifest.kind or "Resource"
            if manifest.name:
                resource += f" '{manifest.name}'"
            message = f"{resource} targets privileged namespace '{namespace}' in the chart."
            if not identity_resolved:
                message += " Resource kind or API version could not be resolved statically."
            extra = {
                "resource_name": manifest.name,
                "kind": manifest.kind,
                "namespace": namespace,
                "identity_resolved": identity_resolved,
            }
            if manifest.origin_path is not None:
                extra["template"] = manifest.path
            findings.append(_finding(
                rule_id=rule_id,
                severity=severity,
                title=title,
                chart_dir=chart.chart_dir,
                file_path=manifest.origin_path or manifest.path,
                line=manifest.namespace_line,
                message=message,
                cwe="CWE-269",
                remediation=remediation,
                extra=extra,
            ))
    return findings


@register_check
def check_privileged_namespace(chart: ChartInfo, config: ScannerConfig) -> list[dict]:
    """HLM-NS-001: Resource in privileged namespace."""
    return namespace_placement_findings(chart, config, olm=False)
