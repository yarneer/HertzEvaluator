//! `hertz`, the command a CI harness calls.
//!
//! The harness records a run elsewhere, hands the bytes in, reads an exit code
//! and parses one JSON object from stdout. Nothing here starts an agent or
//! makes a model call: there is no flag, mode or subcommand that does, and
//! there never will be, because a verdict this tool reaches has to be
//! reproducible from the bytes handed to it.
//!
//! Everything in this binary is private to it. `Status`, the argument parser,
//! the `hertz-run-v1` decoder and the JSON shapes are the command line's
//! contract, not the library's, so publishing them would freeze an interface
//! no Rust caller uses. The mapping is still tested here: `cargo test` builds
//! and runs the `#[cfg(test)]` modules inside this target, and `tests/cli.rs`
//! drives the built executable through `CARGO_BIN_EXE_hertz`.

mod args;
mod decode;
mod json;
mod report;
mod status;

use args::{Command, Failure, Suite};
use hertz_evaluator::{
    bundle::{extract_projectable_sample, verify_bundle, BundleStatus, ExtractRunError},
    compare_scorecards, score_run, CaseStore, FileStore, Pin, PinPromotion, PinStore, RunStore,
    Scorecard, ScorecardStore, StoreError,
};
use json::Object;
use report::{Listing, Outcome};
use status::Status;
use std::{
    ffi::OsString,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

fn main() -> ExitCode {
    let status = run(
        std::env::args_os().skip(1),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(status.code())
}

/// Runs one command, writes one newline-terminated JSON object to `out` and any
/// human text to `err`, and returns what happened.
///
/// A report the caller never received is not a report, so a write failure to
/// `out` replaces the verdict with [`Status::IoFailed`]. A failure writing the
/// human explanation does not: the verdict already arrived.
fn run(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Status {
    let (store, outcome) = match execute(args) {
        Ok(executed) => executed,
        Err(failure) => {
            let status = failure.status();
            if report_failure(out, &failure, status).is_err() {
                return Status::IoFailed;
            }
            let _ = writeln!(err, "hertz: {failure}");
            return status;
        }
    };

    let status = outcome.status();
    if outcome.write_json(out, status).is_err() || out.write_all(b"\n").is_err() {
        return Status::IoFailed;
    }
    if out.flush().is_err() {
        return Status::IoFailed;
    }
    let _ = outcome.explain(store.as_ref(), status, err);
    status
}

/// Writes the report for a tool failure.
///
/// `command` is `null`, because a failure that reached no verdict may not have
/// got as far as naming a command, and a caller that invoked one already knows
/// which it was.
fn report_failure(out: &mut dyn Write, failure: &Failure, status: Status) -> io::Result<()> {
    let mut object = Object::new(out)?;
    object.text("format", json::FORMAT)?;
    object.null("command")?;
    object.text("status", status.name())?;
    object.number("code", u64::from(status.code()))?;
    object.text("error", &failure.to_string())?;
    object.finish()?;
    out.write_all(b"\n")?;
    out.flush()
}

/// Parses, then does the store work and nothing else.
///
/// The store is returned beside the outcome so that an explanation can load a
/// pin's wording without reopening and relocking the store.
fn execute(
    args: impl IntoIterator<Item = OsString>,
) -> Result<(Option<FileStore>, Outcome), Failure> {
    match args::parse(args)? {
        Command::Help { requested } => Ok((None, Outcome::Helped { requested })),

        Command::Version => Ok((None, Outcome::Versioned)),

        Command::Pin {
            store,
            case,
            tools,
            steps,
            latency,
        } => {
            let mut store = open(&store)?;
            let case = store.register(case).map_err(Failure::Store)?;
            let pin = store
                .register_pin(Pin::new(case, tools, steps, latency))
                .map_err(Failure::Store)?;
            Ok((Some(store), Outcome::Pinned { pin, case }))
        }

        Command::Approve { store, pin } => {
            let mut store = open(&store)?;
            let approval = store.approve(&pin).map_err(Failure::Store)?;
            Ok((Some(store), Outcome::Approved { pin, approval }))
        }

        Command::Demote { store, pin } => {
            let mut store = open(&store)?;
            store.demote(&pin).map_err(Failure::Store)?;
            Ok((Some(store), Outcome::Demoted { pin }))
        }

        Command::List { store, prod_only } => {
            let store = open(&store)?;
            let ids = if prod_only {
                store.prod()
            } else {
                store.pins()
            };
            let pins = ids
                .iter()
                .map(|id| {
                    let pin = store.load_pin(id)?;
                    let case = store.load(&pin.case_id())?;
                    let approved = store.approved(&pin.case_id()) == Some(*id);
                    Ok(Listing {
                        pin,
                        case,
                        approved,
                    })
                })
                .collect::<Result<Vec<_>, StoreError>>()
                .map_err(Failure::Store)?;
            Ok((Some(store), Outcome::Listed { pins, prod_only }))
        }

        Command::Score {
            store,
            run,
            suite,
            save,
        } => {
            let mut store = open(&store)?;
            let pinned = match &suite {
                Suite::Prod => store.prod_suite(),
                Suite::Pins(ids) => ids.iter().map(|id| store.load_pinned(id)).collect(),
            }
            .map_err(Failure::Store)?;
            let scorecard = score_run(&run, &pinned, None);
            let run_id = run.id();
            if let Some(name) = &save {
                store.record_run(run).map_err(Failure::Store)?;
                store
                    .save_scorecard(name, &scorecard)
                    .map_err(Failure::Store)?;
            }
            Ok((
                Some(store),
                Outcome::Scored {
                    scorecard,
                    run: run_id,
                    saved: save,
                },
            ))
        }

        Command::Compare {
            store,
            candidate,
            baseline,
            allow_first_run,
        } => {
            let store = open(&store)?;
            let candidate = store.load_scorecard(&candidate).map_err(Failure::Store)?;
            let baseline = optional_scorecard(&store, &baseline)?;
            let report = compare_scorecards(&candidate, baseline.as_ref());
            Ok((
                Some(store),
                Outcome::Compared {
                    report,
                    candidate,
                    baseline,
                    allow_first_run,
                },
            ))
        }

        Command::VerifyBundle { bundle, materials } => {
            let report = verify_bundle(&bundle, &materials);
            Ok((None, Outcome::BundleVerified(report)))
        }

        Command::ScoreBundle {
            bundle,
            materials,
            store,
            sample,
        } => {
            let report = verify_bundle(&bundle, &materials);
            if report.status != BundleStatus::Complete {
                return Ok((None, Outcome::BundleVerified(report)));
            }
            let (run, pin_id) = extract_projectable_sample(&bundle, &materials, &sample)
                .map_err(|err| match err {
                    ExtractRunError::SampleNotFound(_) => Failure::NoInput(err.to_string()),
                    ExtractRunError::PinMismatch(_)
                    | ExtractRunError::NonProjectable(_)
                    | ExtractRunError::Bundle(_) => Failure::Data(err.to_string()),
                })?;
            let store = open(&store)?;
            let pinned = store.load_pinned(&pin_id).map_err(Failure::Store)?;
            let scorecard = score_run(&run, &[pinned], None);
            let run_id = run.id();
            Ok((
                Some(store),
                Outcome::BundleScored {
                    scorecard,
                    run: run_id,
                },
            ))
        }
    }
}

fn open(path: &Path) -> Result<FileStore, Failure> {
    FileStore::open(path).map_err(Failure::Store)
}

/// Loads a baseline that may not exist yet.
///
/// A baseline nobody has saved is the first run, which is a verdict and not a
/// missing input. Every other store error still is one.
fn optional_scorecard(store: &FileStore, name: &str) -> Result<Option<Scorecard>, Failure> {
    match store.load_scorecard(name) {
        Ok(scorecard) => Ok(Some(scorecard)),
        Err(StoreError::ScorecardNotFound(_)) => Ok(None),
        Err(error) => Err(Failure::Store(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::{run, Status};
    use std::{ffi::OsString, fs, path::PathBuf};

    struct Session {
        directory: PathBuf,
    }

    impl Session {
        fn new(name: &str) -> Self {
            let directory = std::env::temp_dir().join(format!(
                "hertz-main-{name}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&directory).unwrap();
            Self { directory }
        }

        fn store(&self) -> String {
            self.directory.join("store").to_str().unwrap().to_owned()
        }

        fn write_run(&self, name: &str, body: &str) -> String {
            let path = self.directory.join(name);
            fs::write(&path, body).unwrap();
            path.to_str().unwrap().to_owned()
        }

        /// Runs one command and returns its status, its JSON line and stderr.
        fn call(&mut self, args: &[&str]) -> (Status, String, String) {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let status = run(args.iter().map(OsString::from), &mut out, &mut err);
            let json = String::from_utf8(out).unwrap();
            let text = String::from_utf8(err).unwrap();
            (status, json, text)
        }

        fn field(json: &str, name: &str) -> String {
            let key = format!("\"{name}\":\"");
            let start = json
                .find(&key)
                .unwrap_or_else(|| panic!("{name} in {json}"))
                + key.len();
            let end = start + json[start..].find('"').unwrap();
            json[start..end].to_owned()
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn pin_a_case(session: &mut Session, extra: &[&str]) -> String {
        let store = session.store();
        let mut args = vec![
            "pin",
            "--store",
            &store,
            "--wording",
            "Evaluate a recorded deployment check.",
            "--fact",
            "The regression suite passed.",
        ];
        args.extend_from_slice(extra);
        let (status, json, _) = session.call(&args);
        assert_eq!(status, Status::Ok, "{json}");
        Session::field(&json, "pin")
    }

    #[test]
    fn a_report_is_one_newline_terminated_json_object_and_text_goes_to_stderr() {
        let mut session = Session::new("shape");
        let store = session.store();
        let (status, json, text) = session.call(&["list", "--store", &store]);
        assert_eq!(status, Status::Ok);
        assert!(json.ends_with("}\n"), "{json}");
        assert_eq!(json.matches('\n').count(), 1, "{json}");
        // The version is not spelled out here, so a bump does not edit this
        // test; `every_report_carries_this_binarys_version` checks the value.
        assert!(
            json.starts_with(r#"{"format":"hertz-report-v1","tool_version":""#),
            "{json}"
        );
        assert!(json.contains(r#""command":"list""#), "{json}");
        assert!(text.is_empty(), "{text}");
    }

    #[test]
    fn pinning_twice_with_the_same_arguments_reports_the_same_address() {
        let mut session = Session::new("idempotent");
        let first = pin_a_case(&mut session, &["--tool", "search"]);
        let second = pin_a_case(&mut session, &["--tool", "search"]);
        let edited = pin_a_case(&mut session, &["--tool", "search", "--tool", "report"]);
        assert_eq!(first, second);
        assert_ne!(first, edited);
        assert!(first.starts_with("pin-v1-sha256:"), "{first}");
    }

    #[test]
    fn approving_a_second_pin_for_one_case_reports_what_it_superseded() {
        let mut session = Session::new("supersede");
        let store = session.store();
        let first = pin_a_case(&mut session, &["--tool", "search"]);
        let second = pin_a_case(&mut session, &["--tool", "search", "--tool", "report"]);

        let (status, json, _) = session.call(&["approve", "--store", &store, "--pin", &first]);
        assert_eq!(status, Status::Ok);
        assert!(
            json.contains(r#""approval":"Added","superseded":null"#),
            "{json}"
        );

        let (status, json, _) = session.call(&["approve", "--store", &store, "--pin", &first]);
        assert_eq!(status, Status::Ok);
        assert!(json.contains(r#""approval":"Unchanged""#), "{json}");

        let (status, json, text) = session.call(&["approve", "--store", &store, "--pin", &second]);
        assert_eq!(status, Status::Ok);
        assert!(json.contains(r#""approval":"Superseded""#), "{json}");
        assert!(
            json.contains(&format!(r#""superseded":"{first}""#)),
            "{json}"
        );
        assert!(text.contains(&first), "{text}");
    }

    #[test]
    fn approving_a_pin_that_states_no_requirement_is_refused() {
        let mut session = Session::new("empty-pin");
        let store = session.store();
        let (status, json, _) = session.call(&[
            "pin",
            "--store",
            &store,
            "--wording",
            "Evaluate a recorded deployment check.",
        ]);
        assert_eq!(status, Status::Ok);
        let pin = Session::field(&json, "pin");

        let (status, json, text) = session.call(&["approve", "--store", &store, "--pin", &pin]);
        assert_eq!(status, Status::Usage);
        assert_eq!(status.code(), 64);
        assert!(json.contains(r#""status":"Usage""#), "{json}");
        assert!(text.contains("states no requirement"), "{text}");
    }

    #[test]
    fn demoting_leaves_the_pin_loadable_and_out_of_the_approved_suite() {
        let mut session = Session::new("demote");
        let store = session.store();
        let pin = pin_a_case(&mut session, &["--tool", "search"]);
        session.call(&["approve", "--store", &store, "--pin", &pin]);

        let (_, json, _) = session.call(&["list", "--store", &store, "--prod"]);
        assert!(json.contains(&pin), "{json}");

        let (status, _, _) = session.call(&["demote", "--store", &store, "--pin", &pin]);
        assert_eq!(status, Status::Ok);
        let (_, prod, _) = session.call(&["list", "--store", &store, "--prod"]);
        assert!(prod.contains(r#""pins":[]"#), "{prod}");
        let (_, all, _) = session.call(&["list", "--store", &store]);
        assert!(all.contains(&pin), "{all}");
        assert!(all.contains(r#""approved":false"#), "{all}");
    }

    #[test]
    fn scoring_an_empty_approved_suite_reports_no_evidence_rather_than_opening_the_gate() {
        let mut session = Session::new("empty-suite");
        let store = session.store();
        let run = session.write_run("pass.run", "hertz-run-v1\noutput=x\nelapsed_ms=1\n");
        let (status, json, text) = session.call(&["score", "--store", &store, "--run", &run]);
        assert_eq!(status, Status::NoEvidence);
        assert_eq!(status.code(), 5);
        assert!(
            json.contains(r#""passed":false,"evaluated_checks":0"#),
            "{json}"
        );
        assert!(text.contains("no evidence"), "{text}");
    }

    #[test]
    fn a_recorded_run_that_meets_every_stated_requirement_opens_the_gate() {
        let mut session = Session::new("pass");
        let store = session.store();
        let pin = pin_a_case(
            &mut session,
            &["--tool", "search", "--step", "plan", "--latency-ms", "100"],
        );
        session.call(&["approve", "--store", &store, "--pin", &pin]);
        let run = session.write_run(
            "pass.run",
            "hertz-run-v1\n\
             output=The regression suite passed.\n\
             tool=search\n\
             step=plan\n\
             elapsed_ms=80\n",
        );

        let (status, json, text) = session.call(&["score", "--store", &store, "--run", &run]);
        assert_eq!(status, Status::Passed);
        assert_eq!(status.code(), 0);
        assert!(
            json.contains(r#""passed":true,"evaluated_checks":4,"passed_checks":4"#),
            "{json}"
        );
        assert!(text.is_empty(), "{text}");
    }

    #[test]
    fn a_missed_stated_requirement_closes_the_gate_at_four_and_names_the_check() {
        let mut session = Session::new("fail");
        let store = session.store();
        let pin = pin_a_case(&mut session, &["--tool", "search", "--tool", "report"]);
        session.call(&["approve", "--store", &store, "--pin", &pin]);
        let run = session.write_run(
            "fail_tool.run",
            "hertz-run-v1\noutput=The regression suite passed.\ntool=search\nelapsed_ms=80\n",
        );

        let (status, json, text) = session.call(&["score", "--store", &store, "--run", &run]);
        assert_eq!(status, Status::CheckFailed);
        assert_eq!(status.code(), 4);
        assert!(json.contains(r#""RequiredTools":"Failed""#), "{json}");
        assert!(json.contains(r#""failed_checks":1"#), "{json}");
        assert!(text.contains("RequiredTools"), "{text}");
        assert!(
            text.contains("Evaluate a recorded deployment check."),
            "{text}"
        );
    }

    #[test]
    fn a_candidate_that_failed_what_the_baseline_failed_does_not_read_as_an_open_gate() {
        let mut session = Session::new("gate-hole");
        let store = session.store();
        let pin = pin_a_case(&mut session, &["--tool", "search", "--tool", "report"]);
        session.call(&["approve", "--store", &store, "--pin", &pin]);
        let run = session.write_run(
            "fail_tool.run",
            "hertz-run-v1\noutput=The regression suite passed.\ntool=search\nelapsed_ms=80\n",
        );
        for name in ["baseline", "candidate"] {
            session.call(&["score", "--store", &store, "--run", &run, "--save", name]);
        }

        let (status, json, text) = session.call(&[
            "compare",
            "--store",
            &store,
            "--candidate",
            "candidate",
            "--baseline",
            "baseline",
        ]);
        assert_eq!(status, Status::CheckFailed);
        assert_eq!(status.code(), 4);
        assert!(json.contains(r#""outcome":"Unchanged""#), "{json}");
        assert!(json.contains(r#""candidate_failed_checks":1"#), "{json}");
        assert!(json.contains(r#""candidate_evaluated_checks":2"#), "{json}");
        assert!(text.contains("the delta is not a gate"), "{text}");
    }

    #[test]
    fn a_missing_baseline_is_a_first_run_that_allow_first_run_relaxes_in_code_alone() {
        let mut session = Session::new("first-run");
        let store = session.store();
        let pin = pin_a_case(&mut session, &["--tool", "search"]);
        session.call(&["approve", "--store", &store, "--pin", &pin]);
        let run = session.write_run(
            "pass.run",
            "hertz-run-v1\noutput=The regression suite passed.\ntool=search\nelapsed_ms=1\n",
        );
        session.call(&[
            "score",
            "--store",
            &store,
            "--run",
            &run,
            "--save",
            "candidate",
        ]);

        let (status, json, text) = session.call(&[
            "compare",
            "--store",
            &store,
            "--candidate",
            "candidate",
            "--baseline",
            "baseline",
        ]);
        assert_eq!(status.code(), 3);
        assert!(json.contains(r#""status":"FirstRun""#), "{json}");
        assert!(text.contains("baseline.run"), "{text}");

        let (status, json, _) = session.call(&[
            "compare",
            "--store",
            &store,
            "--candidate",
            "candidate",
            "--baseline",
            "baseline",
            "--allow-first-run",
        ]);
        assert_eq!(status.code(), 0);
        assert!(json.contains(r#""status":"FirstRun""#), "{json}");
        assert!(json.contains(r#""code":0"#), "{json}");
    }

    #[test]
    fn editing_a_requirement_makes_the_two_scorecards_incomparable_and_names_both_pins() {
        let mut session = Session::new("incomparable");
        let store = session.store();
        let run = session.write_run(
            "pass.run",
            "hertz-run-v1\n\
             output=The regression suite passed.\n\
             tool=search\n\
             step=plan\n\
             elapsed_ms=1\n",
        );

        let loose = pin_a_case(&mut session, &["--tool", "search"]);
        session.call(&["approve", "--store", &store, "--pin", &loose]);
        session.call(&[
            "score", "--store", &store, "--run", &run, "--save", "baseline",
        ]);

        let tight = pin_a_case(&mut session, &["--tool", "search", "--step", "plan"]);
        session.call(&["approve", "--store", &store, "--pin", &tight]);
        session.call(&[
            "score",
            "--store",
            &store,
            "--run",
            &run,
            "--save",
            "candidate",
        ]);

        let (status, json, text) = session.call(&[
            "compare",
            "--store",
            &store,
            "--candidate",
            "candidate",
            "--baseline",
            "baseline",
        ]);
        assert_eq!(status, Status::Incomparable, "{json}");
        assert_eq!(status.code(), 2);
        assert!(json.contains(r#""outcome":"Incomparable""#), "{json}");
        assert!(
            json.contains(r#""incomparability":"StatedRequirementsDiffer""#),
            "{json}"
        );
        assert!(
            json.contains(&format!(r#""baseline_only":["{loose}"]"#)),
            "{json}"
        );
        assert!(
            json.contains(&format!(r#""candidate_only":["{tight}"]"#)),
            "{json}"
        );
        assert!(!text.is_empty(), "{text}");
    }

    #[test]
    fn an_undecodable_run_a_missing_file_and_a_bad_command_never_read_as_a_verdict() {
        let mut session = Session::new("tool-failures");
        let store = session.store();
        let typo = session.write_run(
            "typo.run",
            "hertz-run-v1\noutput=x\ntols=search\nelapsed_ms=1\n",
        );

        for (args, expected) in [
            (vec!["score", "--store", &store, "--run", &typo], 65_u8),
            (
                vec!["score", "--store", &store, "--run", "/nonexistent/x.run"],
                66,
            ),
            (vec!["evaluate", "--store", &store], 64),
        ] {
            let (status, json, text) = session.call(&args);
            assert_eq!(status.code(), expected, "{args:?} {json}");
            assert!(status.tool_failed(), "{args:?}");
            assert!(json.contains(r#""command":null"#), "{json}");
            assert!(json.contains(r#""error":"#), "{json}");
            assert!(text.starts_with("hertz: "), "{text}");
        }
    }

    #[test]
    fn no_command_writes_the_usage_as_a_usage_error_and_help_writes_it_as_success() {
        let mut session = Session::new("usage");
        let (status, json, text) = session.call(&[]);
        assert_eq!(status.code(), 64);
        assert!(
            json.contains(r#""command":"help","status":"Usage""#),
            "{json}"
        );
        assert!(
            text.contains("hertz score --run baseline.run --save baseline"),
            "{text}"
        );

        let (status, json, text) = session.call(&["--help"]);
        assert_eq!(status.code(), 0);
        assert!(json.contains(r#""command":"help","status":"Ok""#), "{json}");
        assert!(
            text.contains("never runs an agent and never calls a model"),
            "{text}"
        );
    }

    #[test]
    fn re_scoring_the_baselines_recorded_run_under_the_new_pin_repairs_an_incomparable_pair() {
        let mut session = Session::new("re-baseline");
        let store = session.store();
        let run = session.write_run(
            "pass.run",
            "hertz-run-v1\n\
             output=The regression suite passed.\n\
             tool=search\n\
             step=plan\n\
             elapsed_ms=1\n",
        );

        let loose = pin_a_case(&mut session, &["--tool", "search"]);
        session.call(&["approve", "--store", &store, "--pin", &loose]);
        session.call(&[
            "score", "--store", &store, "--run", &run, "--save", "baseline",
        ]);

        let tight = pin_a_case(&mut session, &["--tool", "search", "--step", "plan"]);
        session.call(&["approve", "--store", &store, "--pin", &tight]);
        session.call(&[
            "score",
            "--store",
            &store,
            "--run",
            &run,
            "--save",
            "candidate",
        ]);
        let (status, _, _) = session.call(&[
            "compare",
            "--store",
            &store,
            "--candidate",
            "candidate",
            "--baseline",
            "baseline",
        ]);
        assert_eq!(status, Status::Incomparable);

        session.call(&[
            "score", "--store", &store, "--run", &run, "--save", "baseline",
        ]);
        let (status, json, _) = session.call(&[
            "compare",
            "--store",
            &store,
            "--candidate",
            "candidate",
            "--baseline",
            "baseline",
        ]);
        assert_eq!(status, Status::Unchanged, "{json}");
        assert_eq!(status.code(), 0);
    }

    #[test]
    fn a_reviewer_scores_an_unapproved_pin_only_by_naming_it() {
        let mut session = Session::new("review");
        let store = session.store();
        let pin = pin_a_case(&mut session, &["--tool", "search"]);
        let run = session.write_run(
            "pass.run",
            "hertz-run-v1\noutput=The regression suite passed.\ntool=search\nelapsed_ms=1\n",
        );

        let (status, _, _) = session.call(&["score", "--store", &store, "--run", &run]);
        assert_eq!(status, Status::NoEvidence);

        let (status, json, _) =
            session.call(&["score", "--store", &store, "--run", &run, "--pin", &pin]);
        assert_eq!(status, Status::Passed, "{json}");
        assert!(json.contains(&pin), "{json}");
    }
}
