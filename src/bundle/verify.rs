//! Offline verification for `hertz-eval-bundle-v1` run bundles.
//!
//! Purely offline: performs zero network calls and zero store writes, and
//! resolves all paths relative to the caller-supplied `bundle_dir` and
//! `materials_dir` so results are independent of the current working directory.

use super::{
    fs::{collect_bundle_files, read_regular_file, validate_relative_path},
    json::{parse_bytes, parse_jsonl_bytes, JsonError, JsonErrorKind, Value},
    schema::{
        validate_material_json, BundleError, BundleErrorCode, BundleManifest, BundleStatus,
        CapabilityDecl, ErrorLocator, EventKind, EventRecord, PreregisteredSet, RunRecord,
        SampleKey, SchemaError, SchemaErrorKind, VerifyReport, EVIDENCE_DISCLAIMER, FORMAT_VERSION,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const REQUIRED_MATERIALS: [&str; 4] = ["inputs.json", "labels.json", "policy.json", "pins.json"];

/// Verifies a `hertz-eval-bundle-v1` bundle against its materials directory.
pub fn verify_bundle(bundle_dir: &Path, materials_dir: &Path) -> VerifyReport {
    let mut errors = Vec::new();

    let manifest = match read_json(bundle_dir, Path::new("manifest.json"), "manifest.json")
        .and_then(|v| {
            BundleManifest::from_value(&v).map_err(|e| schema_to_bundle_error("manifest.json", None, e))
        }) {
        Ok(m) => m,
        Err(err) => {
            errors.push(err);
            return invalid_report(0, 0, errors);
        }
    };

    if manifest.format != FORMAT_VERSION {
        errors.push(BundleError::new(
            BundleErrorCode::SchemaViolation,
            ErrorLocator::file("manifest.json").with_field("format"),
            format!(
                "unsupported manifest format version `{}` (expected `{FORMAT_VERSION}`)",
                manifest.format
            ),
        ));
        return invalid_report(0, 0, errors);
    }

    let verified_paths = verify_manifest_files(bundle_dir, &manifest, &mut errors);
    if !errors.is_empty() {
        return invalid_report(0, 0, errors);
    }

    for required in ["capabilities.json", "runs.jsonl", "events.jsonl"] {
        if !verified_paths.contains(required) {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("manifest.json").with_field("files"),
                format!("manifest.files missing required `{required}` entry"),
            ));
        }
    }

    if let Err(err) = read_json(bundle_dir, Path::new("capabilities.json"), "capabilities.json")
        .and_then(|v| {
            CapabilityDecl::from_value(&v)
                .map_err(|e| schema_to_bundle_error("capabilities.json", None, e))
        })
    {
        errors.push(err);
    }

    let preregistered = match verify_preregistered(materials_dir, &manifest) {
        Ok(p) => p,
        Err(err) => {
            errors.push(err);
            return invalid_report(0, 0, errors);
        }
    };

    for material in REQUIRED_MATERIALS {
        match read_json(materials_dir, Path::new(material), material) {
            Ok(val) => {
                if let Err(err) = validate_material_json(material, &val) {
                    errors.push(schema_to_bundle_error(material, None, err));
                }
            }
            Err(err) => errors.push(err),
        }
    }

    let runs = match read_jsonl(bundle_dir, Path::new("runs.jsonl"), "runs.jsonl") {
        Ok(values) => parse_runs(&values, &mut errors),
        Err(err) => {
            errors.push(err);
            Vec::new()
        }
    };

    let events = match read_jsonl(bundle_dir, Path::new("events.jsonl"), "events.jsonl") {
        Ok(values) => parse_events(&values, &mut errors),
        Err(err) => {
            errors.push(err);
            Vec::new()
        }
    };

    if !errors.is_empty() {
        return invalid_report(preregistered.expected_samples.len(), 0, errors);
    }

    reconcile(&preregistered, &runs, &events)
}

fn verify_manifest_files(
    bundle_dir: &Path,
    manifest: &BundleManifest,
    errors: &mut Vec<BundleError>,
) -> BTreeSet<String> {
    let (disk_files, walk_errors) = collect_bundle_files(bundle_dir);
    errors.extend(walk_errors);

    let mut seen = BTreeSet::new();
    for entry in &manifest.files {
        if entry.path == "manifest.json" {
            errors.push(BundleError::new(
                BundleErrorCode::DuplicateManifestEntry,
                ErrorLocator::file("manifest.json").with_field("files"),
                "manifest.files must not include `manifest.json` itself",
            ));
            continue;
        }
        if !seen.insert(entry.path.clone()) {
            errors.push(BundleError::new(
                BundleErrorCode::DuplicateManifestEntry,
                ErrorLocator::file(&entry.path),
                format!("duplicate path `{}` in manifest.files", entry.path),
            ));
            continue;
        }
        let rel = match validate_relative_path(&entry.path) {
            Ok(rel) => rel,
            Err(err) => {
                errors.push(err);
                continue;
            }
        };
        match read_regular_file(bundle_dir, &rel, &entry.path) {
            Ok(bytes) => {
                if bytes.len() as u64 != entry.bytes {
                    errors.push(BundleError::new(
                        BundleErrorCode::LengthMismatch,
                        ErrorLocator::file(&entry.path),
                        format!(
                            "byte count mismatch for `{}`: manifest={}, actual={}",
                            entry.path,
                            entry.bytes,
                            bytes.len()
                        ),
                    ));
                }
                let actual_sha = sha256_hex(&bytes);
                if actual_sha != entry.sha256 {
                    errors.push(BundleError::new(
                        BundleErrorCode::DigestMismatch,
                        ErrorLocator::file(&entry.path),
                        format!(
                            "sha256 mismatch for `{}`: manifest={}, actual={}",
                            entry.path, entry.sha256, actual_sha
                        ),
                    ));
                }
            }
            Err(err) => errors.push(err),
        }
    }

    for disk_path in &disk_files {
        if !seen.contains(disk_path) {
            errors.push(BundleError::new(
                BundleErrorCode::UndeclaredFile,
                ErrorLocator::file(disk_path),
                format!("undeclared file `{disk_path}` on disk is not listed in manifest.files"),
            ));
        }
    }

    seen
}

fn verify_preregistered(
    materials_dir: &Path,
    manifest: &BundleManifest,
) -> Result<PreregisteredSet, BundleError> {
    let rel = validate_relative_path(&manifest.preregistered_ref)?;
    let bytes = read_regular_file(materials_dir, &rel, &manifest.preregistered_ref)?;
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != manifest.preregistered_sha256 {
        return Err(BundleError::new(
            BundleErrorCode::DigestMismatch,
            ErrorLocator::file(&manifest.preregistered_ref),
            format!(
                "preregistered_sha256 mismatch for `{}`: manifest={}, actual={}",
                manifest.preregistered_ref, manifest.preregistered_sha256, actual_sha
            ),
        ));
    }
    let val =
        parse_bytes(&bytes).map_err(|err| json_to_bundle_error(&manifest.preregistered_ref, err))?;
    PreregisteredSet::from_value(&val)
        .map_err(|err| schema_to_bundle_error(&manifest.preregistered_ref, None, err))
}

fn parse_runs(values: &[Value], errors: &mut Vec<BundleError>) -> Vec<RunRecord> {
    let mut out = Vec::with_capacity(values.len());
    for (idx, val) in values.iter().enumerate() {
        let line = idx + 1;
        match RunRecord::from_value(val, &format!("runs.jsonl[{line}]")) {
            Ok(rec) => out.push(rec),
            Err(err) => errors.push(schema_to_bundle_error("runs.jsonl", Some(line), err)),
        }
    }
    out
}

fn parse_events(values: &[Value], errors: &mut Vec<BundleError>) -> Vec<EventRecord> {
    let mut out = Vec::with_capacity(values.len());
    for (idx, val) in values.iter().enumerate() {
        let line = idx + 1;
        match EventRecord::from_value(val, &format!("events.jsonl[{line}]")) {
            Ok(rec) => out.push(rec),
            Err(err) => errors.push(schema_to_bundle_error("events.jsonl", Some(line), err)),
        }
    }
    out
}

fn reconcile(
    preregistered: &PreregisteredSet,
    runs: &[RunRecord],
    events: &[EventRecord],
) -> VerifyReport {
    let mut errors = Vec::new();
    let mut expected_map = BTreeMap::new();
    for sample in &preregistered.expected_samples {
        if expected_map
            .insert(sample.sample_key.clone(), sample)
            .is_some()
        {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("preregistered.json").with_field("expected_samples"),
                format!(
                    "duplicate expected sample `{}` in preregistered.json",
                    sample.sample_key
                ),
            ));
        }
    }

    let mut run_map = BTreeMap::new();
    for (idx, run) in runs.iter().enumerate() {
        let line = idx + 1;
        if !expected_map.contains_key(&run.sample_key) {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("runs.jsonl").with_line(line),
                format!("unexpected sample `{}` in runs.jsonl", run.sample_key),
            ));
            continue;
        }
        if run_map.insert(run.sample_key.clone(), run).is_some() {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("runs.jsonl").with_line(line),
                format!("duplicate sample `{}` in runs.jsonl", run.sample_key),
            ));
        }
    }

    let mut event_flags: BTreeMap<SampleKey, (bool, bool)> = BTreeMap::new();
    for (idx, event) in events.iter().enumerate() {
        let line = idx + 1;
        if !expected_map.contains_key(&event.sample_key) {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("events.jsonl").with_line(line),
                format!("unexpected sample `{}` in events.jsonl", event.sample_key),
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

    if !errors.is_empty() {
        return invalid_report(expected_map.len(), 0, errors);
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
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("runs.jsonl"),
                format!("sample `{key}` task_id/pin_id mismatch against preregistered.json"),
            ));
            continue;
        }
        if run.status == "pending" {
            pending.push(key.clone());
            continue;
        }
        let (has_start, has_end) = event_flags.get(key).copied().unwrap_or((false, false));
        if !has_start || !has_end {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("events.jsonl"),
                format!(
                    "sample `{key}` with status `{}` is missing run_start or run_end event",
                    run.status
                ),
            ));
            continue;
        }
        if run.status == "completed" {
            actual += 1;
        } else {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("runs.jsonl"),
                format!("sample `{key}` ended with status `{}`", run.status),
            ));
        }
    }

    if !errors.is_empty() {
        return invalid_report(expected, actual, errors);
    }

    let mut reasons = Vec::new();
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
        errors: Vec::new(),
        disclaimer: EVIDENCE_DISCLAIMER.to_owned(),
    }
}

fn invalid_report(expected: usize, actual: usize, errors: Vec<BundleError>) -> VerifyReport {
    let reasons = errors.iter().map(BundleError::format_reason).collect();
    VerifyReport {
        format: FORMAT_VERSION.to_owned(),
        status: BundleStatus::Invalid,
        expected,
        actual,
        missing: Vec::new(),
        pending: Vec::new(),
        reasons,
        errors,
        disclaimer: EVIDENCE_DISCLAIMER.to_owned(),
    }
}

fn read_json(root: &Path, rel: &Path, label: &str) -> Result<Value, BundleError> {
    let bytes = read_regular_file(root, rel, label)?;
    parse_bytes(&bytes).map_err(|err| json_to_bundle_error(label, err))
}

fn read_jsonl(root: &Path, rel: &Path, label: &str) -> Result<Vec<Value>, BundleError> {
    let bytes = read_regular_file(root, rel, label)?;
    parse_jsonl_bytes(&bytes).map_err(|err| json_to_bundle_error(label, err))
}

fn json_to_bundle_error(path: &str, err: JsonError) -> BundleError {
    let code = match err.kind {
        JsonErrorKind::InvalidUtf8 => BundleErrorCode::InvalidUtf8,
        JsonErrorKind::DuplicateKey => BundleErrorCode::DuplicateJsonKey,
        JsonErrorKind::TrailingTokens | JsonErrorKind::Syntax => BundleErrorCode::MalformedJson,
    };
    let mut locator = ErrorLocator::file(path);
    if let Some(line) = err.line {
        locator = locator.with_line(line);
    }
    BundleError::new(code, locator, err.message)
}

fn schema_to_bundle_error(path: &str, line: Option<usize>, err: SchemaError) -> BundleError {
    let code = match err.kind {
        SchemaErrorKind::UnknownField => BundleErrorCode::UnknownField,
        SchemaErrorKind::Violation => BundleErrorCode::SchemaViolation,
    };
    let mut locator = ErrorLocator::file(path);
    if let Some(line) = line {
        locator = locator.with_line(line);
    }
    if let Some(field) = err.field {
        locator = locator.with_field(field);
    }
    BundleError::new(code, locator, err.message)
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

    #[test]
    fn rejects_duplicate_manifest_entry_and_undeclared_file() {
        use crate::bundle::schema::BundleErrorCode;

        let root = scratch("dup-and-undeclared");
        let (bundle, materials) = write_minimal_bundle(&root, FORMAT_VERSION);
        fs::create_dir_all(bundle.join("sub")).unwrap();
        fs::write(bundle.join("sub/extra.txt"), b"extra").unwrap();

        let manifest = fs::read_to_string(bundle.join("manifest.json")).unwrap();
        let caps_bytes = fs::read(bundle.join("capabilities.json")).unwrap();
        let dup_entry = format!(
            r#"{{"path": "capabilities.json", "bytes": {}, "sha256": "{}"}},{{"path": "capabilities.json""#,
            caps_bytes.len(),
            sha256_hex(&caps_bytes)
        );
        let bad_manifest = manifest.replacen(r#"{"path": "capabilities.json""#, &dup_entry, 1);
        fs::write(bundle.join("manifest.json"), bad_manifest).unwrap();

        let report = verify_bundle(&bundle, &materials);
        assert_eq!(report.status, BundleStatus::Invalid);
        assert!(report
            .errors
            .iter()
            .any(|e| e.code == BundleErrorCode::DuplicateManifestEntry
                && e.locator.path == "capabilities.json"));
        assert!(report
            .errors
            .iter()
            .any(|e| e.code == BundleErrorCode::UndeclaredFile
                && e.locator.path == "sub/extra.txt"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_invalid_utf8_and_malformed_jsonl_with_line_locator() {
        use crate::bundle::schema::BundleErrorCode;

        let root = scratch("utf8-and-jsonl");
        let (bundle, materials) = write_minimal_bundle(&root, FORMAT_VERSION);

        let bad_events = b"{\"sample_key\":{\"scenario_id\":\"scen-1\",\"repeat_id\":\"r1\"},\"event_type\":\"run_start\",\"timestamp_ms\":0}\n\n{\"sample_key\":{\"scenario_id\":\"scen-1\",\"repeat_id\":\"r1\"},\"event_type\":\"run_end\",\"timestamp_ms\":42}\n";
        let bad_runs = b"\xff\xfe\xfd";
        fs::write(bundle.join("events.jsonl"), bad_events).unwrap();
        fs::write(bundle.join("runs.jsonl"), bad_runs).unwrap();

        let caps = fs::read(bundle.join("capabilities.json")).unwrap();
        let prereg = fs::read(materials.join("preregistered.json")).unwrap();
        let manifest = format!(
            r#"{{
                "format": "{FORMAT_VERSION}",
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
            sha256_hex(&prereg),
            caps.len(),
            sha256_hex(&caps),
            bad_runs.len(),
            sha256_hex(bad_runs),
            bad_events.len(),
            sha256_hex(bad_events),
        );
        fs::write(bundle.join("manifest.json"), manifest).unwrap();

        let report = verify_bundle(&bundle, &materials);
        assert_eq!(report.status, BundleStatus::Invalid);
        assert!(report
            .errors
            .iter()
            .any(|e| e.code == BundleErrorCode::InvalidUtf8 && e.locator.path == "runs.jsonl"));
        assert!(report.errors.iter().any(|e| {
            e.code == BundleErrorCode::MalformedJson
                && e.locator.path == "events.jsonl"
                && e.locator.line == Some(2)
        }));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_unknown_fields_in_materials_and_non_regular_file() {
        use crate::bundle::schema::BundleErrorCode;

        let root = scratch("materials-and-dir");
        let (bundle, materials) = write_minimal_bundle(&root, FORMAT_VERSION);
        fs::write(materials.join("policy.json"), br#"{"unexpected": true}"#).unwrap();

        let report = verify_bundle(&bundle, &materials);
        assert_eq!(report.status, BundleStatus::Invalid);
        assert!(report.errors.iter().any(|e| {
            e.code == BundleErrorCode::UnknownField
                && e.locator.path == "policy.json"
                && e.locator.field.as_deref() == Some("unexpected")
        }));

        // Directory listed as a file in manifest -> non_regular_file
        fs::create_dir_all(bundle.join("adir")).unwrap();
        let manifest = fs::read_to_string(bundle.join("manifest.json")).unwrap();
        let bad_manifest = manifest.replace(
            r#""files": ["#,
            r#""files": [{"path": "adir", "bytes": 0, "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"#,
        );
        fs::write(bundle.join("manifest.json"), bad_manifest).unwrap();
        let report2 = verify_bundle(&bundle, &materials);
        assert_eq!(report2.status, BundleStatus::Invalid);
        assert!(report2
            .errors
            .iter()
            .any(|e| e.code == BundleErrorCode::NonRegularFile && e.locator.path == "adir"));

        fs::remove_dir_all(&root).unwrap();
    }
}
