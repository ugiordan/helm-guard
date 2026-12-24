# Architecture Overview

## Static parser design

Helm templates can contain Go template directives (`{{ }}`, `{{- with }}`, `toYaml | nindent`) that prevent ordinary YAML parsing. helm-guard analyzes structured chart files and template source separately.

### Tier 1: Structured YAML

- **Files**: Chart.yaml, Chart.lock, values.yaml, values.schema.json
- **Parser**: `ruamel.yaml` (round-trip mode for line number tracking)
- **Reliability**: High, no false negatives
- **Checks**: PIN-001..006, TRUST-001..005, TRUST-007, OLM-001..004, PROV-001, SEC-001..002, SEC-004, SEC-006, SEC-012, SEC-014, DEP-001..004

### Tier 2: Template source

- **Files**: `templates/` (all files, including `.tpl`)
- **Parser**: Static inspection of template actions, text patterns, and parseable YAML documents; a define-body registry resolves `include` call-site bindings without rendering
- **Reliability**: May miss complex patterns (documented FN rate)
- **Checks**: INJ-001..009, HOOK-001..003, TRUST-006, NS-001, OLM-003, SEC-003, SEC-005, SEC-007..011, SEC-013..015
- **Limitation**: Cannot determine resolved values (e.g., whether `securityContext.runAsNonRoot` is true after `toYaml`)

## Project structure

```
helm_guard/
    parser.py           # Static chart parser
    checks/
        __init__.py     # importlib auto-discovery, run_checks
        _common.py      # @register_check, _finding, severity
        pinning.py      # HLM-PIN-001..006
        injection.py    # HLM-INJ-001..009
        trust.py        # HLM-TRUST-001..007
        hooks.py        # HLM-HOOK-001..003
        olm.py          # HLM-OLM-001..004
        security.py     # HLM-SEC-001..015
        provenance.py   # HLM-PROV-001
        namespace.py    # Static privileged namespace placement
        deps.py         # HLM-DEP-001..004
    config.py           # Trust lists, configurable thresholds
    formatter.py        # JSON, SARIF, text output
    cli.py              # CLI entry point
```

## Check registration

Checks are registered via the `@register_check` decorator in `_common.py`. The check ID is extracted from the function's docstring at registration time. The `checks/__init__.py` module auto-discovers all check modules using `importlib`.

## Output formats

- **JSON**: Structured report with findings, severity counts, and category breakdown
- **SARIF**: Static Analysis Results Interchange Format for GitHub Code Scanning integration
- **Text**: Human-readable terminal output with severity labels and remediation hints
