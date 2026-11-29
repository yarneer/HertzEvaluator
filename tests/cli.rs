//! The built `hertz` executable, driven the way a CI harness drives it: by
//! arguments, an exit code and one line of JSON on stdout.
//!
//! The binary's own `#[cfg(test)]` modules assert the mapping. This file
//! asserts that a real process exits with the code that mapping names, because
//! an exit code a harness reads is what the tool actually promises.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// What one invocation of the real binary produced.
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    /// Returns the value of a top-level string field, by scanning rather than
    /// by parsing.
    ///
    /// This test reads ids and labels out of the report. It never rebuilds a
    /// scorecard from JSON: comparison trusts a `PinId` alone, and that holds
    /// only because `score_run` and the store are the two paths that can make
    /// one, so a JSON reader here would reopen exactly the hole the pin closed.
    fn field(&self, name: &str) -> &str {
        let key = format!("\"{name}\":\"");
        let start = self
            .stdout
            .find(&key)
            .unwrap_or_else(|| panic!("no {name} in {}", self.stdout))
            + key.len();
        let end = start + self.stdout[start..].find('"').expect("a closing quote");
        &self.stdout[start..end]
    }

    fn says(&self, fragment: &str) -> bool {
        self.stdout.contains(fragment)
    }
}

struct Harness {
    directory: PathBuf,
}

impl Harness {
    fn new(name: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "hertz-cli-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&directory).unwrap();
        Self { directory }
    }

    fn store(&self) -> PathBuf {
        self.directory.join("store")
    }

    fn file(&self, name: &str, body: &str) -> PathBuf {
        let path = self.directory.join(name);
        fs::write(&path, body).unwrap();
        path
    }

    /// Runs the built binary, with `--store` already pointed at this harness.
    fn hertz(&self, args: &[&str]) -> Run {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hertz"));
        command.arg(args[0]);
        command.arg("--store").arg(self.store());
        command.args(&args[1..]);
        self.spawn(command)
    }

    /// Runs the built binary with exactly these arguments and nothing added.
    fn hertz_bare(&self, args: &[&str]) -> Run {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hertz"));
        command.args(args);
        self.spawn(command)
    }

    fn spawn(&self, mut command: Command) -> Run {
        let output = command.output().expect("the binary should run");
        let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
        let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");

        assert!(
            stdout.starts_with("{\"format\":\"hertz-report-v1\","),
            "stdout must be one hertz-report-v1 object: {stdout}"
        );
        assert!(
            stdout.ends_with("}\n"),
            "stdout must end in one newline: {stdout}"
        );
        assert_eq!(
            stdout.matches('\n').count(),
            1,
            "stdout must be exactly one line: {stdout}"
        );
        assert!(
            !stderr.contains("{\"format\":\"hertz-report-v1\""),
            "the report must not go to stderr: {stderr}"
        );

        Run {
            code: output.status.code().expect("the process exited normally"),
            stdout,
            stderr,
        }
    }

    fn pin(&self, extra: &[&str]) -> String {
        let mut args = vec![
            "pin",
            "--wording",
            "Evaluate a recorded deployment check.",
            "--fact",
            "The regression suite passed.",
        ];
        args.extend_from_slice(extra);
        let run = self.hertz(&args);
        assert_eq!(run.code, 0, "{}", run.stdout);
        run.field("pin").to_owned()
    }

    /// A pin with no required fact and no other requirement, so it states
    /// nothing and could only ever score as no evidence.
    fn pin_stating_nothing(&self) -> String {
        let run = self.hertz(&["pin", "--wording", "Evaluate a recorded deployment check."]);
        assert_eq!(run.code, 0, "{}", run.stdout);
        run.field("pin").to_owned()
    }

    fn approved_pin(&self, extra: &[&str]) -> String {
        let pin = self.pin(extra);
        assert_eq!(self.hertz(&["approve", "--pin", &pin]).code, 0);
        pin
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

const PASSING: &str = "hertz-run-v1\n\
                       output=The regression suite passed.\n\
                       tool=search\n\
                       tool=report\n\
                       step=plan\n\
                       step=search\n\
                       elapsed_ms=80\n";

const MISSING_A_TOOL: &str = "hertz-run-v1\n\
                              output=The regression suite passed.\n\
                              tool=search\n\
                              step=plan\n\
                              step=search\n\
                              elapsed_ms=80\n";

/// The address of `examples/fixtures/pass.run` under the documented `run-v1`
/// encoding, derived independently of the implementation.
const PASS_RUN: &str =
    "run-v1-sha256:92f77bf4f248bcdfa09b7f53fe9eafdb6e0133bda146b8855aa63ff9aacdbf76";

fn path(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 temporary path")
}

fn fixture_path(name: &str) -> String {
    format!("{}/examples/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn approve_the_pass_pin(harness: &Harness) {
    harness.approved_pin(&[
        "--tool",
        "search",
        "--tool",
        "report",
        "--step",
        "plan",
        "--latency-ms",
        "100",
    ]);
}

#[test]
fn the_whole_harness_flow_runs_and_the_gate_opens_on_a_passing_run() {
    let harness = Harness::new("flow");
    let pin = harness.approved_pin(&[
        "--tool",
        "search",
        "--tool",
        "report",
        "--step",
        "plan",
        "--latency-ms",
        "100",
    ]);
    let run = harness.file("snapshot.run", PASSING);

    let listed = harness.hertz(&["list", "--prod"]);
    assert_eq!(listed.code, 0);
    assert!(listed.says(&pin), "{}", listed.stdout);
    assert!(listed.says(r#""approved":true"#), "{}", listed.stdout);

    let scored = harness.hertz(&["score", "--run", path(&run), "--save", "baseline"]);
    assert_eq!(scored.code, 0, "{}", scored.stdout);
    assert_eq!(scored.field("status"), "Passed");
    assert!(
        scored.says(r#""passed":true,"evaluated_checks":4"#),
        "{}",
        scored.stdout
    );
    assert_eq!(scored.field("saved"), "baseline");

    let compared = harness.hertz(&[
        "compare",
        "--candidate",
        "baseline",
        "--baseline",
        "baseline",
    ]);
    assert_eq!(compared.code, 0, "{}", compared.stdout);
    assert_eq!(compared.field("status"), "Unchanged");
    assert_eq!(compared.field("outcome"), "Unchanged");
}

#[test]
fn a_failing_run_closes_the_gate_at_four_through_score_and_through_compare() {
    let harness = Harness::new("gate-hole");
    harness.approved_pin(&["--tool", "search", "--tool", "report"]);
    let run = harness.file("snapshot.run", MISSING_A_TOOL);

    let scored = harness.hertz(&["score", "--run", path(&run), "--save", "baseline"]);
    assert_eq!(scored.code, 4, "{}", scored.stdout);
    assert_eq!(scored.field("status"), "CheckFailed");

    assert_eq!(
        harness
            .hertz(&["score", "--run", path(&run), "--save", "candidate"])
            .code,
        4
    );

    // The measured hole: the candidate fails exactly what the baseline failed,
    // so the delta is `Unchanged`, and a harness reading only `compare` would
    // have read exit 0 and shipped a failing run.
    let compared = harness.hertz(&[
        "compare",
        "--candidate",
        "candidate",
        "--baseline",
        "baseline",
    ]);
    assert_eq!(compared.code, 4, "{}", compared.stdout);
    assert_eq!(compared.field("status"), "CheckFailed");
    assert_eq!(compared.field("outcome"), "Unchanged");
    assert!(
        compared.says(r#""candidate_failed_checks":1"#),
        "{}",
        compared.stdout
    );
    assert!(
        compared.says(r#""candidate_evaluated_checks":2"#),
        "{}",
        compared.stdout
    );
    assert!(!compared.stderr.is_empty());
}

#[test]
fn a_missing_baseline_exits_three_and_allow_first_run_relaxes_only_the_code() {
    let harness = Harness::new("first-run");
    harness.approved_pin(&["--tool", "search"]);
    let run = harness.file("snapshot.run", PASSING);
    harness.hertz(&["score", "--run", path(&run), "--save", "candidate"]);

    let strict = harness.hertz(&[
        "compare",
        "--candidate",
        "candidate",
        "--baseline",
        "baseline",
    ]);
    assert_eq!(strict.code, 3, "{}", strict.stdout);
    assert_eq!(strict.field("status"), "FirstRun");

    let relaxed = harness.hertz(&[
        "compare",
        "--candidate",
        "candidate",
        "--baseline",
        "baseline",
        "--allow-first-run",
    ]);
    assert_eq!(relaxed.code, 0, "{}", relaxed.stdout);
    assert_eq!(relaxed.field("status"), "FirstRun");
    assert_eq!(relaxed.field("outcome"), "FirstRun");
    assert!(relaxed.says(r#""code":0"#), "{}", relaxed.stdout);
}

#[test]
fn editing_a_requirement_exits_two_and_re_scoring_the_recorded_run_repairs_it() {
    let harness = Harness::new("incomparable");
    let run = harness.file("snapshot.run", PASSING);

    let loose = harness.approved_pin(&["--tool", "search"]);
    harness.hertz(&["score", "--run", path(&run), "--save", "baseline"]);

    let tight = harness.approved_pin(&["--tool", "search", "--tool", "report"]);
    harness.hertz(&["score", "--run", path(&run), "--save", "candidate"]);

    let compared = harness.hertz(&[
        "compare",
        "--candidate",
        "candidate",
        "--baseline",
        "baseline",
    ]);
    assert_eq!(compared.code, 2, "{}", compared.stdout);
    assert_eq!(compared.field("status"), "Incomparable");
    assert_eq!(
        compared.field("incomparability"),
        "StatedRequirementsDiffer"
    );
    assert!(
        compared.says(&format!(r#""baseline_only":["{loose}"]"#)),
        "{}",
        compared.stdout
    );
    assert!(
        compared.says(&format!(r#""candidate_only":["{tight}"]"#)),
        "{}",
        compared.stdout
    );
    assert!(
        compared
            .stderr
            .contains("hertz score --run baseline.run --save baseline"),
        "{}",
        compared.stderr
    );

    // The documented repair: re-score the baseline's recorded run under the new
    // pin. The store does not keep the run yet, so this is the only one.
    harness.hertz(&["score", "--run", path(&run), "--save", "baseline"]);
    let repaired = harness.hertz(&[
        "compare",
        "--candidate",
        "candidate",
        "--baseline",
        "baseline",
    ]);
    assert_eq!(repaired.code, 0, "{}", repaired.stdout);
    assert_eq!(repaired.field("status"), "Unchanged");
}

#[test]
fn an_empty_approved_suite_exits_five_instead_of_opening_the_gate() {
    let harness = Harness::new("no-evidence");
    let run = harness.file("snapshot.run", PASSING);
    let scored = harness.hertz(&["score", "--run", path(&run)]);
    assert_eq!(scored.code, 5, "{}", scored.stdout);
    assert_eq!(scored.field("status"), "NoEvidence");
    assert!(scored.says(r#""evaluated_checks":0"#), "{}", scored.stdout);
}

#[test]
fn a_pin_that_states_no_requirement_cannot_be_approved() {
    let harness = Harness::new("empty-pin");
    let pin = harness.pin_stating_nothing();
    let refused = harness.hertz(&["approve", "--pin", &pin]);
    assert_eq!(refused.code, 64, "{}", refused.stdout);
    assert_eq!(refused.field("status"), "Usage");
    assert!(refused.says(r#""command":null"#), "{}", refused.stdout);
}

#[test]
fn every_tool_failure_exits_at_sixty_four_or_above_and_never_as_a_verdict() {
    let harness = Harness::new("tool-failures");
    let typo = harness.file(
        "typo.run",
        "hertz-run-v1\noutput=x\ntols=search\nelapsed_ms=1\n",
    );
    let old_format = harness.file(
        "old.run",
        "output=x\ntools=search,report\ntrajectory=plan\nelapsed_ms=1\n",
    );

    let corrupt = Harness::new("corrupt");
    fs::create_dir_all(corrupt.store()).unwrap();
    fs::write(corrupt.store().join("store.bin"), b"NOT-A-HERTZ-STORE").unwrap();

    let cases: Vec<(Run, i32, &str)> = vec![
        (harness.hertz(&["evaluate"]), 64, "Usage"),
        (
            harness.hertz(&["score", "--run", path(&typo)]),
            65,
            "DataError",
        ),
        (
            harness.hertz(&["score", "--run", path(&old_format)]),
            65,
            "DataError",
        ),
        (
            harness.hertz(&["score", "--run", "/nonexistent/hertz/snapshot.run"]),
            66,
            "NoInput",
        ),
        (
            harness.hertz(&["compare", "--candidate", "absent", "--baseline", "absent"]),
            66,
            "NoInput",
        ),
        (corrupt.hertz(&["list"]), 74, "StoreFailed"),
    ];

    for (run, code, status) in cases {
        assert_eq!(run.code, code, "{}", run.stdout);
        assert_eq!(run.field("status"), status);
        assert!(run.code >= 64, "{}", run.stdout);
        assert!(run.says(r#""command":null"#), "{}", run.stdout);
        assert!(run.stderr.starts_with("hertz: "), "{}", run.stderr);
    }
}

#[test]
fn no_argument_runs_an_agent_or_names_a_model() {
    let harness = Harness::new("no-agent");
    for args in [
        vec!["score", "--agent", "claude"],
        vec!["score", "--model", "claude"],
        vec!["pin", "--wording", "w", "--prompt", "go"],
        vec!["run"],
        vec!["generate"],
        vec!["eval"],
    ] {
        let refused = harness.hertz_bare(&args);
        assert_eq!(refused.code, 64, "{args:?} {}", refused.stdout);
    }

    let help = harness.hertz_bare(&["--help"]);
    assert_eq!(help.code, 0);
    assert!(
        help.stderr
            .contains("never runs an agent and never calls a model"),
        "{}",
        help.stderr
    );
}

#[test]
fn no_command_writes_the_usage_and_exits_sixty_four() {
    let harness = Harness::new("usage");
    let bare = harness.hertz_bare(&[]);
    assert_eq!(bare.code, 64, "{}", bare.stdout);
    assert_eq!(bare.field("status"), "Usage");
    assert!(
        bare.stderr
            .contains("hertz score --run baseline.run --save baseline"),
        "{}",
        bare.stderr
    );
}

#[test]
fn a_reviewer_scores_an_unapproved_pin_by_naming_it_and_a_gate_never_does() {
    let harness = Harness::new("review");
    let pin = harness.pin(&["--tool", "search"]);
    let run = harness.file("snapshot.run", PASSING);

    assert_eq!(harness.hertz(&["score", "--run", path(&run)]).code, 5);

    let reviewed = harness.hertz(&["score", "--run", path(&run), "--pin", &pin]);
    assert_eq!(reviewed.code, 0, "{}", reviewed.stdout);
    assert!(reviewed.says(&pin), "{}", reviewed.stdout);
}

#[test]
fn a_store_written_by_the_binary_reopens_across_processes() {
    let harness = Harness::new("durable");
    let pin = harness.approved_pin(&["--tool", "search", "--latency-ms", "100"]);
    let run = harness.file("snapshot.run", PASSING);
    assert_eq!(
        harness
            .hertz(&["score", "--run", path(&run), "--save", "baseline"])
            .code,
        0
    );

    let listed = harness.hertz(&["list"]);
    assert!(listed.says(&pin), "{}", listed.stdout);
    assert!(listed.says(r#""latency_ms":100"#), "{}", listed.stdout);
    assert!(
        listed.says(r#""wording":"Evaluate a recorded deployment check.""#),
        "{}",
        listed.stdout
    );

    let demoted = harness.hertz(&["demote", "--pin", &pin]);
    assert_eq!(demoted.code, 0);
    assert!(harness.hertz(&["list", "--prod"]).says(r#""pins":[]"#));
    assert!(harness.hertz(&["list"]).says(&pin));
}

#[test]
fn the_score_report_carries_the_run_address_and_the_same_file_scores_to_the_same_address() {
    let harness = Harness::new("run-address");
    approve_the_pass_pin(&harness);
    let run = fixture_path("pass.run");

    for _ in 0..2 {
        let scored = harness.hertz(&["score", "--run", &run, "--save", "a"]);
        assert_eq!(scored.code, 0, "{}", scored.stdout);
        assert_eq!(scored.field("run"), PASS_RUN, "{}", scored.stdout);
    }
}

#[test]
fn a_run_that_differs_in_one_byte_has_a_different_address() {
    let harness = Harness::new("run-address-edit");
    approve_the_pass_pin(&harness);
    let pass_run = fs::read_to_string(fixture_path("pass.run")).unwrap();
    let other = harness.file(
        "other.run",
        &pass_run.replace("elapsed_ms=80", "elapsed_ms=81"),
    );

    let scored = harness.hertz(&["score", "--run", path(&other)]);
    assert_eq!(scored.code, 0, "{}", scored.stdout);
    assert_eq!(
        scored.field("run"),
        "run-v1-sha256:a0d58ff162118fddc9ad9d8bd656779e0b3e1cd6d0b8ed7145dd2d734e062b9f",
        "{}",
        scored.stdout
    );
}

#[test]
fn a_failing_run_still_reports_its_address() {
    let harness = Harness::new("run-address-fail");
    approve_the_pass_pin(&harness);
    let run = fixture_path("fail_tool.run");

    let scored = harness.hertz(&["score", "--run", &run]);
    assert_eq!(scored.code, 4, "{}", scored.stdout);
    assert_eq!(
        scored.field("run"),
        "run-v1-sha256:bf28e2b01a37759ceb4681e5b967c7c5bafe02ae3dee1159b0790ca271f5a82a",
        "{}",
        scored.stdout
    );
}
