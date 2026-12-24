# Installation

## From PyPI

```bash
pip install helm-guard
```

## From source

```bash
git clone https://github.com/ugiordan/helm-guard.git
cd helm-guard
pip install -e .
```

## Requirements

- Python 3.10+
- `ruamel.yaml` (installed automatically)

The `helm` CLI is not required. All scans are static.

## Verify installation

```bash
helm-guard --help
```
