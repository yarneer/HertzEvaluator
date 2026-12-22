//! Offline verification for `hertz-eval-bundle-v1` run bundles.
//!
//! Purely offline: performs zero network calls and zero store writes, and
//! resolves all paths relative to the caller-supplied `bundle_dir` and
//! `materials_dir` so results are independent of the current working directory.

use super::{
    json::{parse_bytes, parse_jsonl_bytes, Value},
    schema::{
        BundleManifest, BundleStatus, CapabilityDecl, EventKind, EventRecord, PreregisteredSet,
        RunRecord, SampleKey, VerifyReport, EVIDENCE_DISCLAIMER, FORMAT_VERSION,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path, PathBuf},
};

const REQUIRED_MATERIALS: [&str; 4] = ["inputs.json", "labels.json", "policy.json", "pins.json"];

/// Verifies a `hertz-eval-bundle-v1` bundle against its materials directory.
pub fn verify_bundle(bundle_dir: &Path, materials_dir: &Path) -> VerifyReport {
    let mut reasons = Vec::new();

    let manifest = match read_json(&bundle_dir.join("manifest.json"), "manifest.json")
        .and_then(|v| BundleManifest::from_value(&v).map_err(|e| e.to_string()))
    {
        Ok(m) => m,
        Err(err) => {
            reasons.push(err);
            return invalid_report(0, 0, reasons);
        }
    };

    if manifest.format != FORMAT_VERSION {
        reasons.push(format!(
            "unsupported manifest format version `{}` (expected `{FORMAT_VERSION}`)",
            manifest.format
        ));
        return invalid_report(0, 0, reasons);
    }

    let verified_paths = verify_manifest_files(bundle_dir, &manifest, &mut reasons);
    if !reasons.is_empty() {
        return invalid_report(0, 0, reasons);
    }

    for required in ["capabilities.json", "runs.jsonl", "events.jsonl"] {
        if !verified_paths.contains(required) {
            reasons.push(format!("manifest.files missing required `{required}` entry"));
        }
    }

    if let Err(err) = read_json(&bundle_dir.join("capabilities.json"), "capabilities.json")
        .and_then(|v| CapabilityDecl::from_value(&v).map_err(|e| e.to_string()))
    {
        reasons.push(err);
    }

    let preregistered = match verify_preregistered(materials_dir, &manifest) {
        Ok(p) => p,
        Err(err) => {
            reasons.push(err);
            return invalid_report(0, 0, reasons);
        }
    };

    for material in REQUIRED_MATERIALS {
        if let Err(err) = read_json(&materials_dir.join(material), material) {
            reasons.push(err);
        }
    }

    let runs = match read_jsonl(&bundle_dir.join("runs.jsonl"), "runs.jsonl") {
        Ok(values) => parse_runs(&values, &mut reasons),
        Err(err) => {
            reasons.push(err);
            Vec::new()
        }
    };

    let events = match read_jsonl(&bundle_dir.join("events.jsonl"), "events.jsonl") {
        Ok(values) => parse_events(&values, &mut reasons),
        Err(err) => {
            reasons.push(err);
            Vec::new()
        }
    };

    if !reasons.is_empty() {
        return invalid_report(preregistered.expected_samples.len(), 0, reasons);
    }

    reconcile(&preregistered, &runs, &events)
}

fn verify_manifest_files(
    bundle_dir: &Path,
    manifest: &BundleManifest,
    reasons: &mut Vec<String>,
) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    for entry in &manifest.files {
        if entry.path == "manifest.json" {
            reasons.push("manifest.files must not include `manifest.json` itself".to_owned());
            continue;
        }
        if !seen.insert(entry.path.clone()) {
            reasons.push(format!("duplicate path `{}` in manifest.files", entry.path));
            continue;
        }
        let Some(rel) = safe_relative_path(&entry.path) else {
            reasons.push(format!(
                "unsafe path `{}` in manifest.files",
                entry.path
            ));
            continue;
        };
        let full = bundle_dir.join(rel);
        match fs::read(&full) {
            Ok(bytes) => {
                if bytes.len() as u64 != entry.bytes {
                    reasons.push(format!(
                        "byte count mismatch for `{}`: manifest={}, actual={}",
                        entry.path,
                        entry.bytes,
                        bytes.len()
                    ));
                }
                let actual_sha = sha256_hex(&bytes);
                if actual_sha != entry.sha256 {
                    reasons.push(format!(
                        "sha256 mismatch for `{}`: manifest={}, actual={}",
                        entry.path, entry.sha256, actual_sha
                    ));
                }
            }
            Err(err) => reasons.push(format!("cannot read `{}`: {err}", entry.path)),
        }
    }
    seen
}

fn verify_preregistered(
    materials_dir: &Path,
    manifest: &BundleManifest,
) -> Result<PreregisteredSet, String> {
    let rel = safe_relative_path(&manifest.preregistered_ref).ok_or_else(|| {
        format!(
            "unsafe preregistered_ref path `{}`",
            manifest.preregistered_ref
        )
    })?;
    let path = materials_dir.join(rel);
    let bytes = fs::read(&path)
        .map_err(|err| format!("cannot read `{}`: {err}", manifest.preregistered_ref))?;
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != manifest.preregistered_sha256 {
        return Err(format!(
            "preregistered_sha256 mismatch for `{}`: manifest={}, actual={}",
            manifest.preregistered_ref, manifest.preregistered_sha256, actual_sha
        ));
    }
    let val = parse_bytes(&bytes)
        .map_err(|err| format!("{}: {err}", manifest.preregistered_ref))?;
    PreregisteredSet::from_value(&val).map_err(|err| err.to_string())
}

fn parse_runs(values: &[Value], reasons: &mut Vec<String>) -> Vec<RunRecord> {
    let mut out = Vec::with_capacity(values.len());
    for (idx, val) in values.iter().enumerate() {
        match RunRecord::from_value(val, &format!("runs.jsonl[{}]", idx + 1)) {
            Ok(rec) => out.push(rec),
            Err(err) => reasons.push(err.to_string()),
        }
    }
    out
}

fn parse_events(values: &[Value], reasons: &mut Vec<String>) -> Vec<EventRecord> {
    let mut out = Vec::with_capacity(values.len());
    for (idx, val) in values.iter().enumerate() {
        match EventRecord::from_value(val, &format!("events.jsonl[{}]", idx + 1)) {
            Ok(rec) => out.push(rec),
            Err(err) => reasons.push(err.to_string()),
        }
    }
    out
}

fn reconcile(
    preregistered: &PreregisteredSet,
    runs: &[RunRecord],
    events: &[EventRecord],
) -> VerifyReport {
    let mut reasons = Vec::new();
    let mut expected_map = BTreeMap::new();
    for sample in &preregistered.expected_samples {
        if expected_map
            .insert(sample.sample_key.clone(), sample)
            .is_some()
        {
            reasons.push(format!(
                "duplicate expected sample `{}` in preregistered.json",
                sample.sample_key
            ));
        }
    }

    let mut run_map = BTreeMap::new();
    for run in runs {
        if !expected_map.contains_key(&run.sample_key) {
            reasons.push(format!(
                "unexpected sample `{}` in runs.jsonl",
                run.sample_key
            ));
            continue;
        }
        if run_map.insert(run.sample_key.clone(), run).is_some() {
            reasons.push(format!(
                "duplicate sample `{}` in runs.jsonl",
                run.sample_key
            ));
        }
    }

    let mut event_flags: BTreeMap<SampleKey, (bool, bool)> = BTreeMap::new();
    for event in events {
        if !expected_map.contains_key(&event.sample_key) {
            reasons.push(format!(
                "unexpected sample `{}` in events.jsonl",
                event.sample_key
            ));
            continue;
        }
        let entry = event_flags.entry(event.sample_key.clone()).or_default();
        match event.event_type {
            EventKind::RunStart => entry.0 = true,
            EventKind::RunEnd => entry.1 = true,
            _ => {}
        }
    }

    if !reasons.is_empty() {
        return invalid_report(expected_map.len(), 0, reasons);
    }

    let expected = expected_map.len();
    let mut actual = 0;
    let mut missing = Vec::new();
    let mut pending = Vec::new();

    for (key, spec) in &expected_map {
        let Some(run) = run_map.get(key) else {
            missing.push(key.clone());
            continue;
        };
        if run.task_id != spec.task_id || run.pin_id != spec.pin_id {
            reasons.push(format!(
                "sample `{key}` task_id/pin_id mismatch against preregistered.json"
            ));
            continue;
        }
        if run.status == "pending" {
            pending.push(key.clone());
            continue;
        }
        let (has_start, has_end) = event_flags.get(key).copied().unwrap_or((false, false));
        if !has_start || !has_end {
            reasons.push(format!(
                "sample `{key}` with status `{}` is missing run_start or run_end event",
                run.status
            ));
            continue;
        }
        if run.status == "completed" {
            actual += 1;
        } else {
            reasons.push(format!("sample `{key}` ended with status `{}`", run.status));
        }
    }

    if !reasons.is_empty() {
        return invalid_report(expected, actual, reasons);
    }

    if !missing.is_empty() {
        reasons.push(format!("{} expected sample(s) missing from runs.jsonl", missing.len()));
    }
    if !pending.is_empty() {
        reasons.push(format!("{} expected sample(s) still pending", pending.len()));
    }

    let status = if missing.is_empty() && pending.is_empty() {
        BundleStatus::Complete
    } else {
        BundleStatus::Incomplete
    };

    VerifyReport {
        format: FORMAT_VERSION.to_owned(),
        status,
        expected,
        actual,
        missing,
        pending,
        reasons,
        disclaimer: EVIDENCE_DISCLAIMER.to_owned(),
    }
}

fn invalid_report(expected: usize, actual: usize, reasons: Vec<String>) -> VerifyReport {
    VerifyReport {
        format: FORMAT_VERSION.to_owned(),
        status: BundleStatus::Invalid,
        expected,
        actual,
        missing: Vec::new(),
        pending: Vec::new(),
        reasons,
        disclaimer: EVIDENCE_DISCLAIMER.to_owned(),
    }
}

fn read_json(path: &Path, label: &str) -> Result<Value, String> {
    let bytes = fs::read(path).map_err(|err| format!("cannot read `{label}`: {err}"))?;
    parse_bytes(&bytes).map_err(|err| format!("{label}: {err}"))
}

fn read_jsonl(path: &Path, label: &str) -> Result<Vec<Value>, String> {
    let bytes = fs::read(path).map_err(|err| format!("cannot read `{label}`: {err}"))?;
    parse_jsonl_bytes(&bytes).map_err(|err| format!("{label}: {err}"))
}

fn safe_relative_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\\') {
        return None;
    }
    let path = Path::new(raw);
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{sha256_hex, verify_bundle};
    use crate::bundle::schema::{BundleStatus, FORMAT_VERSION};
    use std::{fs, path::PathBuf};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hertz-bundle-verify-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_minimal_bundle(root: &std::path::Path, format_version: &str) -> (PathBuf, PathBuf) {
        let bundle = root.join("bundle");
        let materials = root.join("materials");
        fs::create_dir_all(&bundle).unwrap();
        fs::create_dir_all(&materials).unwrap();

        let preregistered = br#"{"input_snapshot_id":"snap-1","expected_samples":[{"sample_key":{"scenario_id":"scen-1","repeat_id":"r1"},"task_id":"task-1","pin_id":"pin-1"}]}"#;
        fs::write(materials.join("preregistered.json"), preregistered).unwrap();
        for name in ["inputs.json", "labels.json", "policy.json", "pins.json"] {
            fs::write(materials.join(name), b"{}").unwrap();
        }

        let caps = br#"{"embedding":{"enabled":false},"decision":{"enabled":false}}"#;
        let runs = br#"{"sample_key":{"scenario_id":"scen-1","repeat_id":"r1"},"task_id":"task-1","pin_id":"pin-1","status":"completed","duration_ms":42}"#;
        let events = concat!(
            r#"{"sample_key":{"scenario_id":"scen-1","repeat_id":"r1"},"event_type":"run_start","timestamp_ms":0}"#,
            "\n",
            r#"{"sample_key":{"scenario_id":"scen-1","repeat_id":"r1"},"event_type":"run_end","timestamp_ms":42}"#,
            "\n"
        )
        .as_bytes();

        fs::write(bundle.join("capabilities.json"), caps).unwrap();
        fs::write(bundle.join("runs.jsonl"), runs).unwrap();
        fs::write(bundle.join("events.jsonl"), events).unwrap();

        let manifest = format!(
            r#"{{
                "format": "{format_version}",
                "experiment_id": "exp-1",
                "preregistered_ref": "preregistered.json",
                "preregistered_sha256": "{}",
                "config_id": "cfg-1",
                "env_id": "env-1",
                "files": [
                    {{"path": "capabilities.json", "bytes": {}, "sha256": "{}"}},
                    {{"path": "runs.jsonl", "bytes": {}, "sha256": "{}"}},
                    {{"path": "events.jsonl", "bytes": {}, "sha256": "{}"}}
                ]
            }}"#,
            sha256_hex(preregistered),
            caps.len(),
            sha256_hex(caps),
            runs.len(),
            sha256_hex(runs),
            events.len(),
            sha256_hex(events),
        );
        fs::write(bundle.join("manifest.json"), manifest).unwrap();
        (bundle, materials)
    }

    #[test]
    fn minimal_complete_bundle_verifies_as_complete() {
        let root = scratch("complete");
        let (bundle, materials) = write_minimal_bundle(&root, FORMAT_VERSION);
        let report = verify_bundle(&bundle, &materials);
        assert_eq!(report.status, BundleStatus::Complete, "{:?}", report.reasons);
        assert_eq!(report.expected, 1);
        assert_eq!(report.actual, 1);
        assert!(report.missing.is_empty());
        assert!(report.pending.is_empty());
        assert!(report.disclaimer.contains("not a business pass verdict"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn unsupported_format_version_returns_invalid() {
        let root = scratch("bad-version");
        let (bundle, materials) = write_minimal_bundle(&root, "hertz-eval-bundle-v99");
        let report = verify_bundle(&bundle, &materials);
        assert_eq!(report.status, BundleStatus::Invalid);
        assert!(report
            .reasons
            .iter()
            .any(|r| r.contains("unsupported manifest format version")));
        fs::remove_dir_all(&root).unwrap();
    }
}
