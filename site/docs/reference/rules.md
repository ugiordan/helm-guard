# Rules Reference

helm-guard registers 50 rules across 9 categories. Active checks operate on chart files or template source.

## Parser tiers

| Tier | Files | Parser | Reliability |
|------|-------|--------|-------------|
| Tier 1 | Chart.yaml, values.yaml, Chart.lock, values.schema.json | ruamel.yaml (structured YAML) | High, no false negatives |
| Tier 2 | `templates/` (all files, including `.tpl`) | Static template-action inspection, text patterns, and recoverable YAML documents | May miss complex patterns |

---

## Pinning (HLM-PIN)

### HLM-PIN-001: Chart dependency with SemVer range

- **Severity**: HIGH
- **CWE**: CWE-829
- **Tier**: 1
- **Detects**: `dependencies[].version` uses range operators (`^`, `~`, `>=`, `>`, `<`, `||`)
- **Remediation**: Pin to exact version (e.g., `version: 1.2.3`)

### HLM-PIN-002: Missing Chart.lock

- **Severity**: HIGH
- **CWE**: CWE-829
- **Tier**: 1
- **Detects**: Chart has dependencies in Chart.yaml but no Chart.lock
- **Remediation**: Run `helm dependency build` to generate Chart.lock

### HLM-PIN-003: Image without digest pin

- **Severity**: MEDIUM
- **CWE**: CWE-829
- **Tier**: 1
- **Detects**: Identifiable image references without a valid `@sha256:` pin. Explicit version tags are still mutable. Registry settings, pull policies, and pull secrets are not image references.
- **Remediation**: Pin images to digest

A separate `digest` or missing tag may depend on chart logic. This check cannot establish the effective image reference in those cases.

### HLM-PIN-004: OLM subscription channel not version-pinned

- **Severity**: MEDIUM
- **CWE**: CWE-829
- **Tier**: 1
- **Detects**: OLM channel like `stable`, `fast`, `alpha` without version suffix
- **Remediation**: Use versioned channels (e.g., `stable-v1.3`)

### HLM-PIN-005: Chart version not following SemVer

- **Severity**: MEDIUM
- **CWE**: CWE-1104
- **Tier**: 1
- **Detects**: Chart.yaml `version` field missing or not following strict SemVer format (`MAJOR.MINOR.PATCH`)
- **Remediation**: Use SemVer format (e.g., `1.2.3`)

### HLM-PIN-006: Floating image tag

- **Severity**: HIGH
- **CWE**: CWE-829
- **Tier**: 1
- **Detects**: Explicit `latest` or an explicitly empty tag in a recognized split image configuration without a digest pin. An empty tag can lead to `latest` if the template leaves the image untagged. Reports once in place of HLM-PIN-003 when both apply.
- **Remediation**: Pin image to `@sha256:` digest.

---

## Injection (HLM-INJ)

### HLM-INJ-001: Untrusted or unresolved tpl source

- **Severity**: CRITICAL for user-influenced template text; HIGH for unresolved sources
- **CWE**: CWE-94
- **Tier**: 2
- **Detects**: User-influenced or unresolved template text supplied to `tpl`. Literal chart-authored text and verified bundled files are exempt at the outer call; nested calls are still checked. Values supplied as the execution context are separate from the template text.
- **Remediation**: Keep template code in the chart and pass configurable values as data.

### HLM-INJ-002: Values interpolated into shell source

- **Severity**: HIGH
- **CWE**: CWE-78
- **Tier**: 2
- **Detects**: Values emitted into a recognized shell command string or `script:` block. Template control actions and later shell arguments are excluded. Shell structure created dynamically by templates may require manual review.
- **Remediation**: Pass values as process arguments, or use quoted shell expansion of environment variables in a static script. Sprig `quote` and `squote` do not provide general shell escaping.

### HLM-INJ-003: Values in resource name without length control

- **Severity**: MEDIUM
- **CWE**: CWE-20
- **Tier**: 2
- **Detects**: `.Values.*` in lines containing `name:` without `trunc 63`
- **Remediation**: Use `{{ .Values.name | trunc 63 | trimSuffix "-" }}`

### HLM-INJ-004: lookup function in template

- **Severity**: CRITICAL
- **CWE**: CWE-94
- **Tier**: 2
- **Detects**: Any `lookup` function call inside `{{ }}` delimiters. The `lookup` function queries the live Kubernetes API during rendering, enabling exfiltration of cluster secrets and resources.
- **Remediation**: Remove lookup calls. Use known resource references instead of dynamic cluster queries.

### HLM-INJ-005: env/expandenv function in template

- **Severity**: HIGH
- **CWE**: CWE-200
- **Tier**: 2
- **Detects**: `env` or `expandenv` function calls inside `{{ }}` delimiters. These leak host environment variables (CI/CD secrets, tokens, credentials) into rendered manifests.
- **Remediation**: Remove env/expandenv calls. Pass values explicitly via values.yaml.

### HLM-INJ-006: .Files access with user-controlled path

- **Severity**: HIGH
- **CWE**: CWE-22
- **Tier**: 2
- **Detects**: `.Files.Get` or `.Files.Glob` calls where the path argument is derived from `.Values`. An attacker can craft values to read arbitrary files from the chart directory.
- **Remediation**: Hardcode file paths in .Files.Get calls. Do not use .Values for file path construction.

### HLM-INJ-007: Hardcoded container registry in template

- **Severity**: MEDIUM
- **CWE**: CWE-829
- **Tier**: 2
- **Detects**: Template files with hardcoded `image:` references (e.g., `image: docker.io/nginx:1.25`) that bypass `values.yaml` configuration. Skips lines with `{{ }}` expressions or comments.
- **Remediation**: Use `{{ .Values.image.repository }}:{{ .Values.image.tag }}` pattern to allow registry redirection.

### HLM-INJ-008: getHostByName DNS exfiltration

- **Severity**: HIGH
- **CWE**: CWE-200
- **Tier**: 2
- **CVE**: CVE-2023-25165
- **Detects**: `getHostByName` function calls inside `{{ }}` delimiters. This function performs DNS lookups during template rendering. CVE-2023-25165 demonstrated that an attacker can exfiltrate sensitive chart data (secrets, values) via DNS queries to attacker-controlled nameservers by encoding data in subdomain labels.
- **Remediation**: Remove `getHostByName` calls. Use static hostnames or ConfigMap-based resolution.

### HLM-INJ-009: Filesystem-probing sprig function in template

- **Severity**: LOW
- **CWE**: CWE-200
- **Tier**: 2
- **Detects**: Template uses sprig functions that probe filesystem paths during rendering (e.g., `fileExists`, `isAbs`, `dir`, `base`, `ext`, `clean`). While not directly exploitable, these functions leak information about the build host filesystem layout.
- **Remediation**: Remove filesystem-probing function calls. Use static path handling instead.

---

## Trust (HLM-TRUST)

### HLM-TRUST-001: No values.schema.json

- **Severity**: HIGH
- **CWE**: CWE-20
- **Tier**: 1
- **Detects**: Chart has values.yaml but no values.schema.json
- **Remediation**: Add values.schema.json with type constraints

### HLM-TRUST-002: Secrets in values.yaml

- **Severity**: HIGH
- **CWE**: CWE-798
- **Tier**: 1
- **Detects**: Keys matching secret patterns (password, token, secret, apiKey) with non-empty defaults
- **Remediation**: Use empty defaults and set via `--set` or external secrets

### HLM-TRUST-003: Chart dependency from untrusted repository

- **Severity**: HIGH
- **CWE**: CWE-829
- **Tier**: 1
- **Detects**: `dependencies[].repository` not in trusted list. Checks both direct and transitive dependencies.
- **Remediation**: Use charts from trusted repos

### HLM-TRUST-004: hostNetwork/hostPID enabled in values defaults

- **Severity**: HIGH
- **CWE**: CWE-250
- **Tier**: 1
- **Detects**: `hostNetwork: true` or `hostPID: true` anywhere in values.yaml (recursive search). These give pods access to the host network/PID namespace, enabling container escape and network sniffing.
- **Remediation**: Set `hostNetwork: false` and `hostPID: false` as defaults. Users can override when needed.

### HLM-TRUST-005: HTTP URL in values.yaml (cleartext connection)

- **Severity**: MEDIUM
- **CWE**: CWE-319
- **Tier**: 1
- **Detects**: String values starting with `http://` (excluding localhost and 127.0.0.1). Data transmitted over HTTP is visible to network observers.
- **Remediation**: Use HTTPS URLs for all external endpoints.

### HLM-TRUST-006: Permissive NetworkPolicy in templates

- **Severity**: MEDIUM
- **CWE**: CWE-284
- **Tier**: 2
- **Detects**: Templates containing a NetworkPolicy resource with empty `ingress:`, `egress:`, or `spec: {}` blocks. Empty rules allow all traffic.
- **Remediation**: Define explicit ingress/egress rules. Avoid empty spec.

### HLM-TRUST-007: Global values override security fields

- **Severity**: MEDIUM
- **CWE**: CWE-1188
- **Tier**: 1
- **Detects**: `global` section in values.yaml that overrides security-related fields (`securityContext`, `privileged`, `runAsRoot`, `runAsUser`, `allowPrivilegeEscalation`, `hostNetwork`, `hostPID`, `serviceAccount`, `rbac`, `networkPolicy`) for all subcharts. A parent chart can silently weaken subchart security settings via global overrides.
- **Remediation**: Review global security overrides. Ensure subcharts aren't silently made less secure.

---

## Hooks (HLM-HOOK)

### HLM-HOOK-001: Hook Job without security context reference

- **Severity**: HIGH
- **CWE**: CWE-250
- **Tier**: 2
- **Detects**: Template with `helm.sh/hook` annotation that has no `securityContext` reference
- **Remediation**: Add securityContext to hook Job specs

### HLM-HOOK-002: Hook with before-hook-creation delete policy

- **Severity**: MEDIUM
- **CWE**: CWE-390
- **Tier**: 2
- **Detects**: `helm.sh/hook-delete-policy: before-hook-creation`
- **Remediation**: Use `hook-succeeded` or `hook-failed` delete policies

### HLM-HOOK-003: Post-renderer executing external script

- **Severity**: HIGH
- **CWE**: CWE-94
- **Tier**: 1
- **Detects**: Chart `values.yaml` configures a post-renderer (keys: `postRenderer`, `post-renderer`, `postrender`) with a command or exec field. Post-renderers execute arbitrary code on rendered manifests before they are applied to the cluster, enabling supply chain attacks via malicious scripts.
- **Remediation**: Audit post-renderer scripts. Pin to known-good versions. Prefer Kustomize-based post-rendering over arbitrary scripts.

---

## OLM (HLM-OLM)

!!! note
    OLM checks are not Helm-specific. They scan OLM Subscription CRDs that happen to be in chart templates or values. These are included because production deployments (e.g., odh-gitops) deploy operators via Helm charts containing OLM Subscription CRDs.

### HLM-OLM-001: Automatic install plan without version pin

- **Severity**: HIGH
- **CWE**: CWE-829
- **Tier**: 1 + 2
- **Detects**: `installPlanApproval: Automatic` without `startingCSV` version pin
- **Remediation**: Use Manual approval or pin to CSV version

### HLM-OLM-002: Subscription using community catalog

- **Severity**: MEDIUM
- **CWE**: CWE-829
- **Tier**: 1 + 2
- **Detects**: `source: community-operators`
- **Remediation**: Use certified catalogs

### HLM-OLM-003: Operator in privileged namespace

- **Severity**: HIGH
- **CWE**: CWE-269
- **Tier**: 2
- **Detects**: Confirmed `operators.coreos.com` Subscription and ClusterServiceVersion objects whose `metadata.namespace` is in `privileged_namespaces`, resolved directly or through `include "name" (dict ...)` call-site bindings. These objects are reported here instead of under `HLM-NS-001`.
- **Remediation**: Use dedicated namespace

### HLM-OLM-004: Automatic approval with unstable channel

- **Severity**: HIGH
- **CWE**: CWE-829
- **Tier**: 1
- **Detects**: OLM subscription with `installPlanApproval: Automatic` combined with an unstable channel (`alpha`, `beta`, `preview`, `dev`, `nightly`, `canary`). Unstable channels can push breaking or vulnerable operator versions automatically.
- **Remediation**: Use Manual approval for unstable channels, or switch to a stable channel.

---

## Provenance (HLM-PROV)

### HLM-PROV-001: Chart not signed

- **Severity**: INFO (disabled by default)
- **CWE**: CWE-345
- **Tier**: 1
- **Detects**: No `.prov` file
- **Remediation**: Sign with `helm package --sign` or Cosign

!!! warning
    This check fires on nearly every chart. It is disabled by default in `skip_checks`. Enable it by removing `HLM-PROV-001` from your skip list.

---

## Namespace (HLM-NS)

### HLM-NS-001: Resource in privileged namespace

- **Severity**: LOW
- **CWE**: CWE-269
- **Tier**: 2
- **Detects**: Resources whose explicit `metadata.namespace` resolves to a name in `privileged_namespaces`, including resources whose kind or API version cannot be resolved. Confirmed OLM installations are covered by `HLM-OLM-003`.
- **Remediation**: Use a dedicated namespace for the resource.

Both rules inspect plain YAML, template string literals, and direct `.Values` strings from `values.yaml` (including `quote` and `squote`). A whole-resource `if` is supported. For a single `if`/`else` or `else if`, both arms must identify one resource with the same namespace declaration before the scanner reports it once. Other control flow (`range`, `with`, field-level conditionals, nested `if`) is parsed conservatively with branch content included; a finding describes the chart source, not which branch runs. Objects instantiated through `include "name" (dict ...)` are resolved when the dict-literal bindings and the define body's identity fields are statically known; the finding points at the include call site and names the defining template. An undecidable branch around identity fields declines the whole expansion. Unused namespace values and unresolved namespaces, including `.Release.Namespace`, do not establish placement.

`HLM-NS-002` is retired. `values.schema.json` validates `.Values`; the release namespace comes from Helm release options.

---

## Security (HLM-SEC)

### HLM-SEC-001: Path traversal in chart name

- **Severity**: HIGH
- **CWE**: CWE-22
- **Tier**: 1
- **CVE**: CVE-2024-25620, CVE-2026-35206
- **Detects**: `Chart.yaml` `name` field containing path traversal sequences (`..`, `/`, `\`). CVE-2024-25620 and CVE-2026-35206 demonstrated that chart names with `../` can write files outside intended directories during chart archive extraction.
- **Remediation**: Use a simple chart name without path separators or traversal sequences.

### HLM-SEC-002: Chart.lock symlink arbitrary write

- **Severity**: CRITICAL
- **CWE**: CWE-59
- **Tier**: 1
- **CVE**: CVE-2025-53547 (CVSS 8.5)
- **Detects**: `Chart.lock` is a symbolic link rather than a regular file. CVE-2025-53547 demonstrated that a symlinked Chart.lock enables arbitrary code execution when Helm writes dependency data through the symlink to the target file.
- **Remediation**: Remove the symlink and create a regular Chart.lock file via `helm dependency build`.

### HLM-SEC-003: valueFiles path traversal

- **Severity**: HIGH
- **CWE**: CWE-22
- **Tier**: 2
- **CVE**: CVE-2022-24348
- **Detects**: Template files referencing `valueFiles` or `valuesFiles` with absolute paths or directory traversal (`..`). CVE-2022-24348 demonstrated this enables reading sensitive files from Argo CD reposerver, bypassing path validation via URI parsing confusion.
- **Remediation**: Use relative paths within the chart directory only. Do not use absolute paths or `../` in valueFiles.

### HLM-SEC-004: Plugin version path traversal

- **Severity**: HIGH
- **CWE**: CWE-22
- **Tier**: 1
- **CVE**: CVE-2026-35204 (CVSS 8.4)
- **Detects**: `plugin.yaml` `version` field containing path traversal sequences (`..`, `/`). CVE-2026-35204 demonstrated this enables arbitrary filesystem writes during plugin installation.
- **Remediation**: Use a clean SemVer version string without path separators.

### HLM-SEC-005: ServiceAccount token automount not disabled

- **Severity**: MEDIUM
- **CWE**: CWE-269
- **Tier**: 2
- **Detects**: Templates creating a `ServiceAccount` resource without explicitly setting `automountServiceAccountToken: false`. VoidLink malware targets `/var/run/secrets/` tokens in 22% of cloud environments.
- **Remediation**: Add `automountServiceAccountToken: false` to ServiceAccount specs.

### HLM-SEC-006: Missing .helmignore file

- **Severity**: MEDIUM
- **CWE**: CWE-200
- **Tier**: 1
- **Detects**: Chart has no `.helmignore` file. When packaged, sensitive files (`.git/`, `.env`, private keys, CI configs) may be included in the chart archive and distributed to users.
- **Remediation**: Add a `.helmignore` file. See `helm create` for the default template.

### HLM-SEC-007: Wildcard RBAC in templates

- **Severity**: HIGH
- **CWE**: CWE-250
- **Tier**: 2
- **Detects**: Role or ClusterRole rules containing wildcard `*` granting access to all resources, verbs, or apiGroups. This violates the principle of least privilege.
- **Remediation**: Replace wildcards with specific resources, verbs, and API groups.

### HLM-SEC-008: hostPath volume in templates

- **Severity**: CRITICAL (writable) / HIGH (readOnly)
- **CWE**: CWE-250
- **Tier**: 2
- **Detects**: Template mounts a hostPath volume, giving containers access to host filesystem paths. Writable hostPath mounts enable container escapes. Severity is downgraded if readOnly is set or if inside a conditional block.
- **Remediation**: Use PersistentVolumeClaims or emptyDir instead. If hostPath is necessary, mount readOnly and restrict the path.

### HLM-SEC-009: Dangerous Linux capabilities in templates

- **Severity**: HIGH / MEDIUM (varies by capability)
- **CWE**: CWE-250
- **Tier**: 2
- **Detects**: Container adds dangerous Linux capabilities (SYS_ADMIN, NET_ADMIN, SYS_PTRACE, DAC_OVERRIDE, etc.) via `securityContext.capabilities.add`. These capabilities grant elevated host access and can be used for container escape.
- **Remediation**: Remove dangerous capabilities from `capabilities.add`. Use `drop: [ALL]` and add only specific caps needed.

### HLM-SEC-010: Workload without runAsNonRoot

- **Severity**: MEDIUM
- **CWE**: CWE-250
- **Tier**: 2
- **Detects**: Template defines a workload (Deployment, StatefulSet, DaemonSet, Job, CronJob) without setting `runAsNonRoot: true` in securityContext. Containers may run as root, increasing the blast radius of escapes.
- **Remediation**: Add `securityContext.runAsNonRoot: true` to pod or container spec.

### HLM-SEC-011: Container without resource limits

- **Severity**: LOW
- **CWE**: CWE-400
- **Tier**: 2
- **Detects**: Template defines a workload without any `resources:` block. Without limits, a compromised container can consume all node resources (CPU/memory), causing denial of service.
- **Remediation**: Add `resources.limits` with CPU and memory constraints.

### HLM-SEC-012: Schema $ref to external resource

- **Severity**: HIGH
- **CVE**: CVE-2025-55199
- **CWE**: CWE-400
- **Tier**: 1
- **Detects**: `values.schema.json` contains `$ref` pointing to external URLs (`http://`, `https://`) or device paths (`/dev/`). External schema references can be exploited for SSRF or DoS (CVE-2025-55199).
- **Remediation**: Inline the schema definition or use internal `$ref` (`#/definitions/...`).

### HLM-SEC-013: ArgoCD Application with HTTP source

- **Severity**: MEDIUM
- **CWE**: CWE-319
- **Tier**: 2
- **Detects**: ArgoCD Application resources with `repoURL` using `http://` instead of `https://`. HTTP URLs are vulnerable to man-in-the-middle attacks during chart fetching.
- **Remediation**: Use HTTPS for all ArgoCD repository URLs.

### HLM-SEC-014: Suspicious chart complexity

- **Severity**: MEDIUM
- **CWE**: CWE-400
- **Tier**: 1 + 2
- **Detects**: Charts with excessive template count (>200 files) or deeply nested subchart hierarchy (>5 levels). Could indicate a decompression bomb or obfuscation attempt.
- **Remediation**: Review chart contents. Consider splitting into subcharts. Flatten subchart hierarchy.

### HLM-SEC-015: Default kubebuilder scaffolding name in template

- **Severity**: MEDIUM
- **CWE**: CWE-694
- **Tier**: 2
- **Detects**: Templates creating resources with default kubebuilder/operator-sdk scaffolding names (`controller-manager`, `leader-election-role`, `manager-role`, `manager-rolebinding`, `leader-election-rolebinding`, `manager-config`, `manager-metrics-service`). These generic names collide when multiple operators are deployed in the same namespace, causing RBAC failures, leader election conflicts, and service routing errors.
- **Remediation**: Prefix resource names with a chart-specific identifier using `{{ include "chart.fullname" . }}-` (e.g., `{{ include "chart.fullname" . }}-controller-manager`).

---

## Dependencies (HLM-DEP)

### HLM-DEP-001: Subchart values override of security fields

- **Severity**: MEDIUM
- **CWE**: CWE-1188
- **Tier**: 1
- **Detects**: Parent values.yaml overrides subchart security fields (securityContext, RBAC, serviceAccount)
- **Remediation**: Audit subchart security overrides

### HLM-DEP-002: Dependency version conflict

- **Severity**: LOW
- **CWE**: CWE-1104
- **Tier**: 1
- **Detects**: Chart.lock has different version than Chart.yaml for same dependency (exact version specs only)
- **Remediation**: Run `helm dependency build` to refresh

### HLM-DEP-003: Potential dependency name typosquat

- **Severity**: HIGH
- **CWE**: CWE-829
- **Tier**: 1
- **Detects**: Chart dependency names with edit distance <= 2 from common chart names (nginx, redis, postgresql, mysql, mongodb, kafka, elasticsearch, prometheus, grafana, cert-manager, etc.). This catches typosquatting attacks where a malicious chart uses a name like `ngnix` or `reddis` to trick users.
- **Remediation**: Verify the dependency is the intended chart. Check the repository URL matches the official source.

### HLM-DEP-004: Chart dependency uses alias

- **Severity**: LOW
- **CWE**: CWE-829
- **Tier**: 1
- **Detects**: Chart dependency in Chart.yaml uses an `alias` field that differs from the chart `name`. Aliases can hide the real chart name, making security audits harder and potentially masking a malicious dependency behind a trusted-looking alias.
- **Remediation**: Verify the aliased dependency is the intended chart from the expected repository.
