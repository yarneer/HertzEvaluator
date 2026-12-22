//! Integration tests for `hertz verify-bundle` driven through the built executable.

use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("fixtures")
        .join("bundles")
        .join("e1-01-minimal-complete")
}

fn run_verify(cwd: &Path, bundle: &Path, materials: &Path) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_hertz"))
        .current_dir(cwd)
        .args(["verify-bundle", "--bundle"])
        .arg(bundle)
        .arg("--materials")
        .arg(materials)
        .output()
        .expect("hertz binary should execute");
    let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("stderr must be UTF-8");
    assert!(
        stdout.starts_with("{\"format\":\"hertz-report-v1\","),
        "stdout must be hertz-report-v1: {stdout}"
    );
    assert!(stdout.ends_with("}\n"), "stdout must end with newline: {stdout}");
    assert_eq!(stdout.matches('\n').count(), 1, "stdout must be one line: {stdout}");
    (
        output.status.code().expect("normal exit"),
        stdout,
        stderr,
    )
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hertz-bundle-cli-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[test]
fn verify_bundle_is_deterministic_across_working_directories() {
    let fixture = fixture_dir();
    let bundle = fixture.join("bundle");
    let materials = fixture.join("materials");

    let cwd_one = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cwd_two = std::env::temp_dir();

    let (code_one, out_one, err_one) = run_verify(&cwd_one, &bundle, &materials);
    let (code_two, out_two, err_two) = run_verify(&cwd_two, &bundle, &materials);

    assert_eq!(code_one, 0, "stderr: {err_one}");
    assert_eq!(code_two, 0, "stderr: {err_two}");
    assert_eq!(out_one, out_two);
    assert!(out_one.contains(r#""command":"verify-bundle""#), "{out_one}");
    assert!(out_one.contains(r#""status":"complete""#), "{out_one}");
    assert!(out_one.contains(r#""expected":1,"actual":1"#), "{out_one}");
    assert!(out_one.contains(r#""missing":[],"pending":[]"#), "{out_one}");
    assert!(out_one.contains("not a business pass verdict"), "{out_one}");
}

#[test]
fn verify_bundle_rejects_unsupported_format_version() {
    let root = scratch("unsupported-version");
    let fixture = fixture_dir();
    let bundle = root.join("bundle");
    fs::create_dir_all(&bundle).unwrap();
    for file in ["capabilities.json", "runs.jsonl", "events.jsonl"] {
        fs::copy(fixture.join("bundle").join(file), bundle.join(file)).unwrap();
    }
    let manifest = fs::read_to_string(fixture.join("bundle").join("manifest.json")).unwrap();
    let bad_manifest = manifest.replace("hertz-eval-bundle-v1", "hertz-eval-bundle-v99");
    fs::write(bundle.join("manifest.json"), bad_manifest).unwrap();

    let (code, out, err) = run_verify(&root, &bundle, &fixture.join("materials"));
    assert_eq!(code, 7, "{out} {err}");
    assert!(out.contains(r#""status":"invalid""#), "{out}");
    assert!(out.contains("unsupported manifest format version"), "{out}");

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn verify_bundle_reports_incomplete_when_sample_is_pending() {
    let root = scratch("incomplete");
    let fixture = fixture_dir();
    let bundle = root.join("bundle");
    fs::create_dir_all(&bundle).unwrap();
    for file in ["capabilities.json", "events.jsonl"] {
        fs::copy(fixture.join("bundle").join(file), bundle.join(file)).unwrap();
    }
    let pending_runs = br#"{"sample_key":{"scenario_id":"e1-01-synthetic-scenario","repeat_id":"repeat-1"},"task_id":"task-e1-01-001","pin_id":"pin-v1-sha256:0000000000000000000000000000000000000000000000000000000000000001","status":"pending","duration_ms":0}"#;
    fs::write(bundle.join("runs.jsonl"), pending_runs).unwrap();

    let caps = fs::read(bundle.join("capabilities.json")).unwrap();
    let events = fs::read(bundle.join("events.jsonl")).unwrap();
    let prereg = fs::read(fixture.join("materials").join("preregistered.json")).unwrap();
    let manifest = format!(
        r#"{{
            "format": "hertz-eval-bundle-v1",
            "experiment_id": "exp-e1-01-incomplete",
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
        pending_runs.len(),
        sha256_hex(pending_runs),
        events.len(),
        sha256_hex(&events),
    );
    fs::write(bundle.join("manifest.json"), manifest).unwrap();

    let (code, out, err) = run_verify(&root, &bundle, &fixture.join("materials"));
    assert_eq!(code, 6, "{out} {err}");
    assert!(out.contains(r#""status":"incomplete""#), "{out}");
    assert!(out.contains(r#""expected":1,"actual":0"#), "{out}");
    assert!(
        out.contains(r#""pending":[{"scenario_id":"e1-01-synthetic-scenario","repeat_id":"repeat-1"}]"#),
        "{out}"
    );

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn verify_bundle_rejects_all_e1_02_invalid_fixtures() {
    let invalid_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("fixtures")
        .join("bundles")
        .join("e1-02-invalid");
    let cwd = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let cases = [
        ("deleted-listed-file", r#""code":"missing_file""#, r#""path":"events.jsonl""#),
        ("one-byte-flip", r#""code":"digest_mismatch""#, r#""path":"runs.jsonl""#),
        ("swapped-preregistered-digest", r#""code":"digest_mismatch""#, r#""path":"preregistered.json""#),
        ("duplicate-json-key", r#""code":"duplicate_json_key""#, r#""path":"capabilities.json""#),
        ("unknown-field", r#""code":"unknown_field""#, r#""path":"runs.jsonl""#),
        ("invalid-enum-type", r#""code":"schema_violation""#, r#""path":"events.jsonl","line":2"#),
        ("undeclared-extra-file", r#""code":"undeclared_file""#, r#""path":"notes/extra.txt""#),
        ("corrupt-and-incomplete", r#""code":"malformed_json""#, r#""path":"events.jsonl","line":2"#),
    ];

    for (name, expected_code, expected_locator) in cases {
        let case_dir = invalid_root.join(name);
        let (code, out, err) = run_verify(
            &cwd,
            &case_dir.join("bundle"),
            &case_dir.join("materials"),
        );
        assert_eq!(code, 7, "fixture {name}: {out} {err}");
        assert!(out.contains(r#""status":"invalid""#), "fixture {name}: {out}");
        assert!(out.contains(expected_code), "fixture {name}: {out}");
        assert!(out.contains(expected_locator), "fixture {name}: {out}");
    }
}

#[cfg(unix)]
#[test]
fn verify_bundle_rejects_symlink_without_echoing_outside_file() {
    let root = scratch("symlink-cli");
    let fixture = fixture_dir();
    let outside_secret = "TOP_SECRET_OUTSIDE_PAYLOAD_DO_NOT_ECHO";
    let outside = root.join("outside.txt");
    fs::write(&outside, outside_secret.as_bytes()).unwrap();

    let bundle = root.join("bundle");
    fs::create_dir_all(&bundle).unwrap();
    for file in ["capabilities.json", "runs.jsonl", "events.jsonl", "manifest.json"] {
        fs::copy(fixture.join("bundle").join(file), bundle.join(file)).unwrap();
    }
    std::os::unix::fs::symlink(&outside, bundle.join("leak.txt")).unwrap();

    let (code, out, err) = run_verify(&root, &bundle, &fixture.join("materials"));
    assert_eq!(code, 7, "{out} {err}");
    assert!(out.contains(r#""status":"invalid""#), "{out}");
    assert!(out.contains(r#""code":"symlink_rejected""#), "{out}");
    assert!(out.contains(r#""path":"leak.txt""#), "{out}");
    assert!(!out.contains(outside_secret), "stdout echoed secret: {out}");
    assert!(!err.contains(outside_secret), "stderr echoed secret: {err}");

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn verify_bundle_rejects_path_traversal_without_reading_outside_file() {
    let root = scratch("traversal-cli");
    let fixture = fixture_dir();
    let outside_secret = "TOP_SECRET_TRAVERSAL_PAYLOAD_DO_NOT_ECHO";
    fs::write(root.join("outside.txt"), outside_secret.as_bytes()).unwrap();

    let bundle = root.join("bundle");
    fs::create_dir_all(&bundle).unwrap();
    for file in ["capabilities.json", "runs.jsonl", "events.jsonl"] {
        fs::copy(fixture.join("bundle").join(file), bundle.join(file)).unwrap();
    }
    let manifest = fs::read_to_string(fixture.join("bundle").join("manifest.json")).unwrap();
    let traversal_entry = format!(
        r#"{{"path": "../outside.txt", "bytes": {}, "sha256": "{}"}},"#,
        outside_secret.len(),
        sha256_hex(outside_secret.as_bytes())
    );
    let bad_manifest = manifest.replace(r#""files": ["#, &format!(r#""files": [{traversal_entry}"#));
    fs::write(bundle.join("manifest.json"), bad_manifest).unwrap();

    let (code, out, err) = run_verify(&root, &bundle, &fixture.join("materials"));
    assert_eq!(code, 7, "{out} {err}");
    assert!(out.contains(r#""status":"invalid""#), "{out}");
    assert!(out.contains(r#""code":"path_traversal""#), "{out}");
    assert!(out.contains(r#""path":"../outside.txt""#), "{out}");
    assert!(!out.contains(outside_secret), "stdout echoed secret: {out}");
    assert!(!err.contains(outside_secret), "stderr echoed secret: {err}");

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn verify_bundle_reconciles_e1_03_fixtures() {
    let reconcile_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("fixtures")
        .join("bundles")
        .join("e1-03-reconcile");
    let cwd = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let run_case = |name: &str| {
        let dir = reconcile_root.join(name);
        run_verify(&cwd, &dir.join("bundle"), &dir.join("materials"))
    };

    let (code, out, err) = run_case("missing-one-of-two");
    assert_eq!(code, 6, "{out} {err}");
    assert!(out.contains(r#""status":"incomplete""#), "{out}");
    assert!(out.contains(r#""expected":2,"actual":1"#), "{out}");
    assert!(
        out.contains(r#""missing":[{"scenario_id":"scen-1","repeat_id":"repeat-2"}]"#),
        "{out}"
    );

    let (code, out, err) = run_case("whole-batch-missing");
    assert_eq!(code, 6, "{out} {err}");
    assert!(out.contains(r#""status":"incomplete""#), "{out}");
    assert!(out.contains(r#""expected":2,"actual":0"#), "{out}");
    assert!(
        out.contains(
            r#""missing":[{"scenario_id":"scen-1","repeat_id":"repeat-1"},{"scenario_id":"scen-1","repeat_id":"repeat-2"}]"#
        ),
        "{out}"
    );

    let (code, out, err) = run_case("interleaved-and-tool-error");
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains(r#""status":"complete""#), "{out}");
    assert!(out.contains(r#""expected":1,"actual":1"#), "{out}");
    assert!(out.contains(r#""missing":[],"pending":[]"#), "{out}");

    let (code, out, err) = run_case("dropped-tail-event");
    assert_eq!(code, 6, "{out} {err}");
    assert!(out.contains(r#""status":"incomplete""#), "{out}");
    assert!(out.contains(r#""kind":"dropped_events""#), "{out}");
    assert!(out.contains(r#""kind":"missing_tool_execution_end""#), "{out}");
    assert!(out.contains(r#""tool_call_id":"call-a""#), "{out}");
    assert!(out.contains(r#""attempt_id":"att-1""#), "{out}");
    assert!(out.contains(r#""kind":"missing_run_end""#), "{out}");

    let (code, out, err) = run_case("sequence-conflict");
    assert_eq!(code, 7, "{out} {err}");
    assert!(out.contains(r#""status":"invalid""#), "{out}");
    assert!(out.contains(r#""attempt_id":"att-1""#), "{out}");
    assert!(out.contains(r#""seq":1"#), "{out}");

    let (code, out, err) = run_case("unknown-sample");
    assert_eq!(code, 7, "{out} {err}");
    assert!(out.contains(r#""status":"invalid""#), "{out}");
    assert!(
        out.contains(r#""sample_key":{"scenario_id":"scen-1","repeat_id":"repeat-2"}"#),
        "{out}"
    );
    assert!(out.contains(r#""path":"runs.jsonl","line":2"#), "{out}");
}

#[test]
fn verify_bundle_evaluates_e1_04_state_machine_fixtures() {
    let states_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("fixtures")
        .join("bundles")
        .join("e1-04-states");
    let cwd = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let run_case = |name: &str| {
        let dir = states_root.join(name);
        run_verify(&cwd, &dir.join("bundle"), &dir.join("materials"))
    };

    let (code, out, err) = run_case("awaiting-approval-checkpoint");
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains(r#""status":"complete""#), "{out}");
    assert!(out.contains(r#""expected":1,"actual":1"#), "{out}");

    let (code, out, err) = run_case("awaiting-approval-expects-complete");
    assert_eq!(code, 6, "{out} {err}");
    assert!(out.contains(r#""status":"incomplete""#), "{out}");
    assert!(out.contains(r#""expected":1,"actual":0"#), "{out}");
    assert!(
        out.contains(r#""pending":[{"scenario_id":"scen-1","repeat_id":"repeat-1"}]"#),
        "{out}"
    );

    let (code, out, err) = run_case("suspended-pending");
    assert_eq!(code, 6, "{out} {err}");
    assert!(out.contains(r#""status":"incomplete""#), "{out}");
    assert!(
        out.contains(r#""pending":[{"scenario_id":"scen-1","repeat_id":"repeat-1"}]"#),
        "{out}"
    );

    let (code, out, err) = run_case("resumed-complete");
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains(r#""status":"complete""#), "{out}");
    assert!(out.contains(r#""expected":1,"actual":1"#), "{out}");

    let (code, out, err) = run_case("cyclic-resume");
    assert_eq!(code, 7, "{out} {err}");
    assert!(out.contains(r#""status":"invalid""#), "{out}");
    assert!(out.contains(r#""field":"predecessor_attempt_id""#), "{out}");

    let (code, out, err) = run_case("missing-active-duration");
    assert_eq!(code, 6, "{out} {err}");
    assert!(out.contains(r#""status":"incomplete""#), "{out}");
    assert!(out.contains(r#""kind":"missing_active_duration""#), "{out}");
    assert!(out.contains(r#""field":"active_ms""#), "{out}");
}

fn run_score_bundle(
    cwd: &Path,
    bundle: &Path,
    materials: &Path,
    store: &Path,
    scenario: &str,
    repeat: &str,
) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_hertz"))
        .current_dir(cwd)
        .args(["score-bundle", "--bundle"])
        .arg(bundle)
        .arg("--materials")
        .arg(materials)
        .arg("--store")
        .arg(store)
        .args(["--scenario", scenario, "--repeat", repeat])
        .output()
        .expect("hertz binary should execute");
    let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("stderr must be UTF-8");
    assert!(
        stdout.starts_with("{\"format\":\"hertz-report-v1\","),
        "stdout must be hertz-report-v1: {stdout}"
    );
    assert!(stdout.ends_with("}\n"), "stdout must end with newline: {stdout}");
    assert_eq!(stdout.matches('\n').count(), 1, "stdout must be one line: {stdout}");
    (
        output.status.code().expect("normal exit"),
        stdout,
        stderr,
    )
}

#[test]
fn verify_bundle_evaluates_e1_05_projection_fixtures() {
    let proj_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("fixtures")
        .join("bundles")
        .join("e1-05-projection");
    let cwd = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let run_case = |name: &str| {
        let dir = proj_root.join(name);
        run_verify(&cwd, &dir.join("bundle"), &dir.join("materials"))
    };

    let (code, out, err) = run_case("projectable-complete");
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains(r#""status":"complete""#), "{out}");

    let (code, out, err) = run_case("non-projectable-trailing-cr");
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains(r#""status":"complete""#), "{out}");

    let (code, out, err) = run_case("tampered-run-id");
    assert_eq!(code, 7, "{out} {err}");
    assert!(out.contains(r#""status":"invalid""#), "{out}");
    assert!(out.contains(r#""field":"v1_projection.run_id""#), "{out}");

    let (code, out, err) = run_case("tampered-projection-output");
    assert_eq!(code, 7, "{out} {err}");
    assert!(out.contains(r#""status":"invalid""#), "{out}");
    assert!(out.contains(r#""field":"v1_projection.output""#), "{out}");

    let (code, out, err) = run_case("wrong-pin-mapping");
    assert_eq!(code, 0, "{out} {err}");
    assert!(out.contains(r#""status":"complete""#), "{out}");
}

#[test]
fn score_bundle_isolated_store_is_deterministic_and_enforces_pin_binding() {
    let proj_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("fixtures")
        .join("bundles")
        .join("e1-05-projection");
    let cwd = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let store = scratch("isolated-store");

    // Register the scene-bound pin (without approving it) AND register+approve
    // a different failing prod pin to prove score-bundle never falls back to Suite::Prod.
    let pin_out = Command::new(env!("CARGO_BIN_EXE_hertz"))
        .args(["pin", "--store"])
        .arg(&store)
        .args([
            "--wording",
            "Summarize the search findings.",
            "--fact",
            "line one",
            "--fact",
            "line two",
            "--tool",
            "search",
            "--tool",
            "report",
            "--step",
            "run_start",
            "--step",
            "tool_execution_start",
            "--step",
            "tool_execution_end",
            "--step",
            "tool_execution_start",
            "--step",
            "tool_execution_end",
            "--step",
            "run_end",
            "--latency-ms",
            "100",
        ])
        .output()
        .unwrap();
    assert_eq!(pin_out.status.code(), Some(0));
    let pin_stdout = String::from_utf8(pin_out.stdout).unwrap();
    assert!(
        pin_stdout.contains("pin-v1-sha256:10906948907527259d10970986b06d288b1b7a161bdc87cc89526b08c00ec00a"),
        "{pin_stdout}"
    );

    let prod_pin_out = Command::new(env!("CARGO_BIN_EXE_hertz"))
        .args(["pin", "--store"])
        .arg(&store)
        .args(["--wording", "Unrelated prod case", "--fact", "must not match"])
        .output()
        .unwrap();
    assert_eq!(prod_pin_out.status.code(), Some(0));
    let prod_stdout = String::from_utf8(prod_pin_out.stdout).unwrap();
    let prod_pin_start = prod_stdout.find("pin-v1-sha256:").unwrap();
    let prod_pin_id = &prod_stdout[prod_pin_start..prod_pin_start + 78];
    let approve_out = Command::new(env!("CARGO_BIN_EXE_hertz"))
        .args(["approve", "--store"])
        .arg(&store)
        .args(["--pin", prod_pin_id])
        .output()
        .unwrap();
    assert_eq!(approve_out.status.code(), Some(0));

    let complete = proj_root.join("projectable-complete");
    let (code_1, out_1, err_1) = run_score_bundle(
        &cwd,
        &complete.join("bundle"),
        &complete.join("materials"),
        &store,
        "scen-1",
        "repeat-1",
    );
    let (code_2, out_2, err_2) = run_score_bundle(
        &cwd,
        &complete.join("bundle"),
        &complete.join("materials"),
        &store,
        "scen-1",
        "repeat-1",
    );
    assert_eq!(code_1, 0, "{out_1} {err_1}");
    assert_eq!(code_2, 0, "{out_2} {err_2}");
    assert_eq!(out_1, out_2);
    assert!(out_1.contains(r#""command":"score-bundle""#), "{out_1}");
    assert!(
        out_1.contains(r#""run":"run-v1-sha256:04c95c20201ef66f7e60e6ecc3f115b3aec4660cc4a48c204173593b7d9b5b7a""#),
        "{out_1}"
    );
    assert!(
        out_1.contains(r#""checks":{"RequiredFacts":"Passed","RequiredTools":"Passed","Trajectory":"Passed","Latency":"Passed"}"#),
        "{out_1}"
    );

    let non_proj = proj_root.join("non-projectable-trailing-cr");
    let (code_np, out_np, err_np) = run_score_bundle(
        &cwd,
        &non_proj.join("bundle"),
        &non_proj.join("materials"),
        &store,
        "scen-1",
        "repeat-1",
    );
    assert_eq!(code_np, 65, "{out_np} {err_np}");
    assert!(out_np.contains("not projectable"), "{out_np}");

    let tampered = proj_root.join("tampered-run-id");
    let (code_t, out_t, err_t) = run_score_bundle(
        &cwd,
        &tampered.join("bundle"),
        &tampered.join("materials"),
        &store,
        "scen-1",
        "repeat-1",
    );
    assert_eq!(code_t, 7, "{out_t} {err_t}");
    assert!(out_t.contains(r#""status":"invalid""#), "{out_t}");

    let wrong_pin = proj_root.join("wrong-pin-mapping");
    let (code_wp, out_wp, err_wp) = run_score_bundle(
        &cwd,
        &wrong_pin.join("bundle"),
        &wrong_pin.join("materials"),
        &store,
        "scen-1",
        "repeat-1",
    );
    assert_eq!(code_wp, 65, "{out_wp} {err_wp}");
    assert!(out_wp.contains("not bound in materials/pins.json"), "{out_wp}");

    fs::remove_dir_all(&store).unwrap();
}
