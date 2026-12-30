# `hertz-eval-bundle-v1` Specification

`hertz-eval-bundle-v1` is the offline run-bundle contract verified by `hertz verify-bundle`.

> **Evidence completeness is not a business pass verdict.**
> `verify-bundle` checks structural integrity, digest verification, schema validity, and sample-set completeness against preregistered expectations. A `complete` status means all expected evidence is present and structurally valid; it does not evaluate or imply business-level pass/fail outcomes.

## Directory Layout

A verification invocation takes two directories:

- `--bundle <dir>`:
  - `manifest.json`
  - `capabilities.json`
  - `runs.jsonl`
  - `events.jsonl`
- `--materials <dir>`:
  - `preregistered.json` (or the relative path named by `manifest.preregistered_ref`)
  - `inputs.json`
  - `labels.json`
  - `policy.json`
  - `pins.json`

## Core Types and Required Fields

### `SampleKey`
- `scenario_id` (non-empty string)
- `repeat_id` (non-empty string)

### `BundleManifest` (`manifest.json`)
- `format`: must be `"hertz-eval-bundle-v1"`
- `experiment_id`: non-empty string
- `preregistered_ref`: safe relative path inside `--materials`
- `preregistered_sha256`: 64-char lowercase hex SHA-256 of the preregistered file
- `config_id`: non-empty string
- `env_id`: non-empty string
- `files`: array of `ManifestFile` entries covering every required bundle artifact (`capabilities.json`, `runs.jsonl`, `events.jsonl`) and excluding `manifest.json` itself:
  - `path`: safe relative path (no `..`, no leading `/`, no `\`, no duplicates)
  - `bytes`: exact byte length (`u64`)
  - `sha256`: 64-char lowercase hex SHA-256

### `CapabilityDecl` (`capabilities.json`)
Declares optional model-backed capabilities (`embedding`, `decision`). Each entry is a `CapabilityState`:
- Disabled: `{"enabled": false}` (requires no model, endpoint, or key metadata)
- Enabled: `{"enabled": true, "deployment": "<mode>", "service_id": "<id>", "model": "<model>", "adapter_version": "<ver>"}`
  - `deployment` enum: `"local"`, `"cloud"`, or `"hybrid"`
  - `service_id`, `model`, `adapter_version`: non-empty strings

### `PreregisteredSet` (`materials/preregistered.json`)
- `input_snapshot_id`: non-empty string
- `expected_samples`: array of `{ "sample_key": SampleKey, "task_id": "<str>", "pin_id": "<str>" }`

### `RunRecord` (`runs.jsonl`, one JSON object per line)
- `sample_key`: `SampleKey`
- `task_id`: non-empty string (must match preregistered sample)
- `pin_id`: non-empty string (must match preregistered sample)
- `status`: `"completed"`, `"pending"`, or `"failed"`
- `duration_ms`: non-negative integer (`u64`, milliseconds)
- `v1_projection` (optional): `{ "output": "<str>", "tools": ["<str>"], "steps": ["<str>"], "elapsed_ms": <u64> }`

### `EventRecord` (`events.jsonl`, one JSON object per line)
- `sample_key`: `SampleKey`
- `event_type`: closed vocabulary:
  - `"run_start"`
  - `"tool_execution_start"`
  - `"tool_execution_end"`
  - `"retry_scheduled"`
  - `"run_end"`
- `timestamp_ms`: non-negative integer (`u64`, milliseconds)
- `tool` (optional): string or `null`

## Digest, Ordering, and Extension Rules

- **Strict JSON**: RFC 8259 only. Duplicate object keys, trailing tokens, invalid UTF-8, lone surrogates, and unescaped control characters are rejected.
- **Digests**: SHA-256 over raw file bytes, encoded as 64 lowercase hexadecimal characters.
- **Ordering**: `missing` and `pending` sample lists in `VerifyReport` are sorted deterministically by `(scenario_id, repeat_id)`.
- **Timing units**: All durations and timestamps use integer milliseconds (`_ms`).
- **Versioning**: Any breaking change to required fields, event vocabulary, or digest rules requires a new `format` identifier (e.g. `hertz-eval-bundle-v2`). Unsupported format versions return `status: "invalid"` (exit code `7`).

## CLI Output (`hertz-report-v1`)

`hertz verify-bundle` emits one `hertz-report-v1` JSON object on stdout:
- `status`: `"complete"` (exit `0`), `"incomplete"` (exit `6`), or `"invalid"` (exit `7`)
- `expected`, `actual`: counts (`u64`)
- `missing`, `pending`: arrays of `SampleKey`
- `reasons`: array of human-readable diagnostic strings
- `disclaimer`: explicit statement that evidence completeness is not a business pass verdict
