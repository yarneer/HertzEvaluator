//! Argument parsing, and the one place a command's inputs are read.
//!
//! Parsing reads every file the arguments name and parses every id, so a
//! [`Command`] holds values and not paths and the store work that follows is
//! about the store alone. A `--run` that does not decode is a problem with the
//! invocation, and it is reported before the store is opened and locked.

use crate::{decode, status::Status};
use hertz_evaluator::{bundle::SampleKey, Case, PinId, RecordedRun, StoreError};
use std::{ffi::OsString, fmt, fs, path::PathBuf, str::FromStr, time::Duration};

/// Where a store lives when `--store` does not say.
const DEFAULT_STORE: &str = ".hertz";

/// One command, fully resolved.
pub(crate) enum Command {
    /// Write the usage text.
    Help { requested: bool },
    /// Write this binary's version.
    Version,
    /// Register a case and a pin over it.
    ///
    /// This carries the [`Case`] and the pin's requirements separately rather
    /// than a `Pin`, because `Pin::new` takes a `CaseId` and only
    /// `CaseStore::register` hands one out.
    Pin {
        store: PathBuf,
        case: Case,
        tools: Vec<String>,
        steps: Vec<String>,
        latency: Option<Duration>,
    },
    /// Approve a registered pin.
    Approve { store: PathBuf, pin: PinId },
    /// Demote a registered pin.
    Demote { store: PathBuf, pin: PinId },
    /// List registered pins, or only the approved ones.
    List { store: PathBuf, prod_only: bool },
    /// Score a recorded run against a suite.
    Score {
        store: PathBuf,
        run: RecordedRun,
        suite: Suite,
        save: Option<String>,
    },
    /// Compare two saved scorecards.
    Compare {
        store: PathBuf,
        candidate: String,
        baseline: String,
        allow_first_run: bool,
    },
    /// Verify an offline evaluation run bundle.
    VerifyBundle {
        bundle: PathBuf,
        materials: PathBuf,
    },
    /// Verify a bundle and score one projectable sample against an isolated store.
    ScoreBundle {
        bundle: PathBuf,
        materials: PathBuf,
        store: PathBuf,
        sample: SampleKey,
    },
}

/// Which pins to score.
///
/// There is no "every registered pin". A gate scores what is approved, and a
/// reviewer checking a pin before approving it names it, so no invocation
/// scores an unapproved pin by accident.
pub(crate) enum Suite {
    /// Every approved pin, in `PinPromotion::prod` order.
    Prod,
    /// Exactly these pins, in digest order.
    Pins(Vec<PinId>),
}

/// Why the tool itself reached no verdict.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The arguments were not a command this tool has, or named something it
    /// refuses to do.
    Usage(String),
    /// An input file was present and could not be decoded.
    Data(String),
    /// An input file, a pin, a case or a named scorecard was missing.
    NoInput(String),
    /// The store itself failed.
    Store(StoreError),
}

impl Failure {
    pub(crate) fn status(&self) -> Status {
        match self {
            Self::Usage(_) => Status::Usage,
            Self::Data(_) => Status::DataError,
            Self::NoInput(_) => Status::NoInput,
            // A named pin, case or scorecard that the store does not hold is a
            // missing input, the same kind of mistake as a missing `--run`
            // file, and not the store failing.
            Self::Store(
                StoreError::NotFound(_)
                | StoreError::PinNotFound(_)
                | StoreError::ScorecardNotFound(_),
            ) => Status::NoInput,
            // A pin that states no requirement is a reviewer's mistake in what
            // they asked for, so the operator fixes the pin they named rather
            // than the store.
            Self::Store(StoreError::NoRequirementStated(_)) => Status::Usage,
            Self::Store(_) => Status::StoreFailed,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) | Self::Data(message) | Self::NoInput(message) => {
                formatter.write_str(message)
            }
            Self::Store(error) => write!(formatter, "{error}"),
        }
    }
}

/// Parses the arguments after the program name.
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, Failure> {
    let mut args = Args::new(args);
    let Some(subcommand) = args.next() else {
        return Ok(Command::Help { requested: false });
    };
    match subcommand.to_str() {
        Some("help" | "--help" | "-h") => Ok(Command::Help { requested: true }),
        Some("version" | "--version" | "-V") => Ok(Command::Version),
        Some("pin") => pin(&mut args),
        Some("approve") => promote(&mut args, "approve"),
        Some("demote") => promote(&mut args, "demote"),
        Some("list") => list(&mut args),
        Some("score") => score(&mut args),
        Some("compare") => compare(&mut args),
        Some("verify-bundle") => verify_bundle(&mut args),
        Some("score-bundle") => score_bundle(&mut args),
        _ => Err(Failure::Usage(format!(
            "`{}` is not a hertz command. They are pin, approve, demote, list, score, compare, verify-bundle, score-bundle",
            shown(&subcommand)
        ))),
    }
}

fn pin(args: &mut Args) -> Result<Command, Failure> {
    let mut store = None;
    let mut wording = None;
    let mut facts = Vec::new();
    let mut tools = Vec::new();
    let mut steps = Vec::new();
    let mut latency = None;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--store") => once(&mut store, args.path("--store")?, "--store")?,
            Some("--wording") => once(&mut wording, args.text("--wording")?, "the case wording")?,
            Some("--wording-file") => once(
                &mut wording,
                args.file_text("--wording-file")?,
                "the case wording",
            )?,
            Some("--fact") => facts.push(args.text("--fact")?),
            Some("--fact-file") => facts.push(args.file_text("--fact-file")?),
            Some("--tool") => tools.push(args.text("--tool")?),
            Some("--step") => steps.push(args.text("--step")?),
            Some("--latency-ms") => {
                once(&mut latency, args.number("--latency-ms")?, "--latency-ms")?
            }
            _ => return Err(unexpected("pin", &flag)),
        }
    }
    let wording = wording
        .ok_or_else(|| Failure::Usage("pin needs --wording or --wording-file".to_owned()))?;
    Ok(Command::Pin {
        store: store.unwrap_or_else(default_store),
        case: Case::new(wording, facts),
        tools,
        steps,
        latency: latency.map(Duration::from_millis),
    })
}

fn promote(args: &mut Args, name: &'static str) -> Result<Command, Failure> {
    let mut store = None;
    let mut pin = None;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--store") => once(&mut store, args.path("--store")?, "--store")?,
            Some("--pin") => once(&mut pin, args.pin_id("--pin")?, "--pin")?,
            _ => return Err(unexpected(name, &flag)),
        }
    }
    let store = store.unwrap_or_else(default_store);
    let pin = pin.ok_or_else(|| Failure::Usage(format!("{name} needs --pin <id>")))?;
    Ok(if name == "approve" {
        Command::Approve { store, pin }
    } else {
        Command::Demote { store, pin }
    })
}

fn list(args: &mut Args) -> Result<Command, Failure> {
    let mut store = None;
    let mut prod_only = false;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--store") => once(&mut store, args.path("--store")?, "--store")?,
            Some("--prod") => prod_only = true,
            _ => return Err(unexpected("list", &flag)),
        }
    }
    Ok(Command::List {
        store: store.unwrap_or_else(default_store),
        prod_only,
    })
}

fn score(args: &mut Args) -> Result<Command, Failure> {
    let mut store = None;
    let mut run = None;
    let mut save = None;
    let mut pins = Vec::new();
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--store") => once(&mut store, args.path("--store")?, "--store")?,
            Some("--run") => once(&mut run, args.recorded_run("--run")?, "--run")?,
            Some("--save") => once(&mut save, args.text("--save")?, "--save")?,
            Some("--pin") => pins.push(args.pin_id("--pin")?),
            _ => return Err(unexpected("score", &flag)),
        }
    }
    let run = run.ok_or_else(|| Failure::Usage("score needs --run <file>".to_owned()))?;
    pins.sort_unstable();
    Ok(Command::Score {
        store: store.unwrap_or_else(default_store),
        run,
        suite: if pins.is_empty() {
            Suite::Prod
        } else {
            Suite::Pins(pins)
        },
        save,
    })
}

fn compare(args: &mut Args) -> Result<Command, Failure> {
    let mut store = None;
    let mut candidate = None;
    let mut baseline = None;
    let mut allow_first_run = false;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--store") => once(&mut store, args.path("--store")?, "--store")?,
            Some("--candidate") => once(&mut candidate, args.text("--candidate")?, "--candidate")?,
            Some("--baseline") => once(&mut baseline, args.text("--baseline")?, "--baseline")?,
            Some("--allow-first-run") => allow_first_run = true,
            _ => return Err(unexpected("compare", &flag)),
        }
    }
    Ok(Command::Compare {
        store: store.unwrap_or_else(default_store),
        candidate: candidate
            .ok_or_else(|| Failure::Usage("compare needs --candidate <name>".to_owned()))?,
        baseline: baseline
            .ok_or_else(|| Failure::Usage("compare needs --baseline <name>".to_owned()))?,
        allow_first_run,
    })
}

fn verify_bundle(args: &mut Args) -> Result<Command, Failure> {
    let mut bundle = None;
    let mut materials = None;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--bundle") => once(&mut bundle, args.path("--bundle")?, "--bundle")?,
            Some("--materials") => once(&mut materials, args.path("--materials")?, "--materials")?,
            _ => return Err(unexpected("verify-bundle", &flag)),
        }
    }
    Ok(Command::VerifyBundle {
        bundle: bundle
            .ok_or_else(|| Failure::Usage("verify-bundle needs --bundle <dir>".to_owned()))?,
        materials: materials
            .ok_or_else(|| Failure::Usage("verify-bundle needs --materials <dir>".to_owned()))?,
    })
}

fn score_bundle(args: &mut Args) -> Result<Command, Failure> {
    let mut bundle = None;
    let mut materials = None;
    let mut store = None;
    let mut scenario = None;
    let mut repeat = None;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--bundle") => once(&mut bundle, args.path("--bundle")?, "--bundle")?,
            Some("--materials") => once(&mut materials, args.path("--materials")?, "--materials")?,
            Some("--store") => once(&mut store, args.path("--store")?, "--store")?,
            Some("--scenario") => once(&mut scenario, args.text("--scenario")?, "--scenario")?,
            Some("--repeat") => once(&mut repeat, args.text("--repeat")?, "--repeat")?,
            _ => return Err(unexpected("score-bundle", &flag)),
        }
    }
    let scenario_id =
        scenario.ok_or_else(|| Failure::Usage("score-bundle needs --scenario <id>".to_owned()))?;
    let repeat_id =
        repeat.ok_or_else(|| Failure::Usage("score-bundle needs --repeat <id>".to_owned()))?;
    if scenario_id.is_empty() {
        return Err(Failure::Usage(
            "score-bundle --scenario must not be empty".to_owned(),
        ));
    }
    if repeat_id.is_empty() {
        return Err(Failure::Usage(
            "score-bundle --repeat must not be empty".to_owned(),
        ));
    }
    Ok(Command::ScoreBundle {
        bundle: bundle
            .ok_or_else(|| Failure::Usage("score-bundle needs --bundle <dir>".to_owned()))?,
        materials: materials
            .ok_or_else(|| Failure::Usage("score-bundle needs --materials <dir>".to_owned()))?,
        store: store.unwrap_or_else(default_store),
        sample: SampleKey {
            scenario_id,
            repeat_id,
        },
    })
}

/// The argument list, with one cursor and the conversions each flag needs.
struct Args {
    items: std::vec::IntoIter<OsString>,
}

impl Args {
    fn new(args: impl IntoIterator<Item = OsString>) -> Self {
        Self {
            items: args.into_iter().collect::<Vec<_>>().into_iter(),
        }
    }

    fn next(&mut self) -> Option<OsString> {
        self.items.next()
    }

    fn value(&mut self, flag: &str) -> Result<OsString, Failure> {
        self.items
            .next()
            .ok_or_else(|| Failure::Usage(format!("{flag} needs a value")))
    }

    fn text(&mut self, flag: &str) -> Result<String, Failure> {
        let value = self.value(flag)?;
        value.into_string().map_err(|value| {
            Failure::Usage(format!("{flag} value is not UTF-8: `{}`", shown(&value)))
        })
    }

    fn path(&mut self, flag: &str) -> Result<PathBuf, Failure> {
        self.value(flag).map(PathBuf::from)
    }

    fn number(&mut self, flag: &str) -> Result<u64, Failure> {
        let text = self.text(flag)?;
        text.parse().map_err(|error| {
            Failure::Usage(format!("{flag} value `{text}` is not a number: {error}"))
        })
    }

    fn pin_id(&mut self, flag: &str) -> Result<PinId, Failure> {
        let text = self.text(flag)?;
        PinId::from_str(&text)
            .map_err(|error| Failure::Usage(format!("{flag} value `{text}`: {error}")))
    }

    /// Reads the text a `--…-file` flag names.
    ///
    /// One trailing line ending is dropped, because every editor writes one and
    /// a reviewer who types the same text into `--wording` must land on the
    /// same content address. Any other whitespace is content: a case id covers
    /// the wording exactly as supplied.
    fn file_text(&mut self, flag: &str) -> Result<String, Failure> {
        let path = self.path(flag)?;
        let bytes = fs::read(&path)
            .map_err(|error| Failure::NoInput(format!("{flag} {}: {error}", path.display())))?;
        let mut text = String::from_utf8(bytes).map_err(|error| {
            Failure::Data(format!("{flag} {} is not UTF-8: {error}", path.display()))
        })?;
        if text.ends_with('\n') {
            text.pop();
            if text.ends_with('\r') {
                text.pop();
            }
        }
        Ok(text)
    }

    fn recorded_run(&mut self, flag: &str) -> Result<RecordedRun, Failure> {
        let path = self.path(flag)?;
        let bytes = fs::read(&path)
            .map_err(|error| Failure::NoInput(format!("{flag} {}: {error}", path.display())))?;
        let text = String::from_utf8(bytes).map_err(|error| {
            Failure::Data(format!("{flag} {} is not UTF-8: {error}", path.display()))
        })?;
        decode::recorded_run(&text)
            .map_err(|error| Failure::Data(format!("{}: {error}", path.display())))
    }
}

fn default_store() -> PathBuf {
    PathBuf::from(DEFAULT_STORE)
}

fn once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), Failure> {
    if slot.is_some() {
        return Err(Failure::Usage(format!("{name} was given more than once")));
    }
    *slot = Some(value);
    Ok(())
}

fn unexpected(command: &str, flag: &OsString) -> Failure {
    Failure::Usage(format!("{command} does not take `{}`", shown(flag)))
}

fn shown(value: &OsString) -> String {
    value.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::{parse, Command, Suite};
    use crate::status::Status;
    use hertz_evaluator::{Pin, PinId, RecordedRun};
    use std::{ffi::OsString, fs, path::PathBuf, str::FromStr, time::Duration};

    fn parsed(args: &[&str]) -> Command {
        parse(args.iter().map(OsString::from)).expect("should parse")
    }

    fn refused(args: &[&str]) -> Status {
        parse(args.iter().map(OsString::from))
            .err()
            .expect("should be refused")
            .status()
    }

    fn scratch(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "hertz-args-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn no_arguments_asks_for_help_without_being_asked() {
        assert!(matches!(parsed(&[]), Command::Help { requested: false }));
        assert!(matches!(
            parsed(&["--help"]),
            Command::Help { requested: true }
        ));
    }

    #[test]
    fn an_unknown_subcommand_and_an_unknown_flag_are_usage_errors() {
        assert_eq!(refused(&["evaluate"]), Status::Usage);
        assert_eq!(refused(&["score", "--suite", "all"]), Status::Usage);
        assert_eq!(refused(&["list", "--everything"]), Status::Usage);
    }

    #[test]
    fn there_is_no_flag_that_runs_an_agent_or_calls_a_model() {
        for flag in [
            "--agent",
            "--model",
            "--run-agent",
            "--generate",
            "--api-key",
            "--prompt",
        ] {
            assert_eq!(refused(&["score", flag, "x"]), Status::Usage, "{flag}");
            assert_eq!(refused(&["pin", flag, "x"]), Status::Usage, "{flag}");
        }
    }

    #[test]
    fn a_flag_without_its_value_is_a_usage_error() {
        assert_eq!(refused(&["approve", "--pin"]), Status::Usage);
        assert_eq!(refused(&["score", "--run"]), Status::Usage);
    }

    #[test]
    fn the_store_defaults_to_dot_hertz() {
        let Command::List { store, prod_only } = parsed(&["list"]) else {
            panic!("expected list");
        };
        assert_eq!(store, PathBuf::from(".hertz"));
        assert!(!prod_only);
    }

    #[test]
    fn a_case_id_passed_where_a_pin_id_belongs_fails_at_the_edge() {
        let case_text = format!("case-v1-sha256:{}", "ab".repeat(32));
        assert_eq!(refused(&["approve", "--pin", &case_text]), Status::Usage);
        assert_eq!(
            refused(&["approve", "--pin", "pin-v1-sha256:0"]),
            Status::Usage
        );
    }

    #[test]
    fn repeated_flags_accumulate_or_are_refused_according_to_the_requirement() {
        let Command::Pin {
            case,
            tools,
            steps,
            latency,
            ..
        } = parsed(&[
            "pin",
            "--wording",
            "w",
            "--fact",
            "one",
            "--fact",
            "two",
            "--tool",
            "search",
            "--tool",
            "report",
            "--step",
            "plan",
            "--latency-ms",
            "100",
        ])
        else {
            panic!("expected pin");
        };
        assert_eq!(case.required_facts(), ["one", "two"]);
        assert_eq!(tools, ["search", "report"]);
        assert_eq!(steps, ["plan"]);
        assert_eq!(latency, Some(Duration::from_millis(100)));

        assert_eq!(
            refused(&["pin", "--wording", "a", "--wording", "b"]),
            Status::Usage
        );
        assert_eq!(
            refused(&[
                "pin",
                "--wording",
                "a",
                "--latency-ms",
                "1",
                "--latency-ms",
                "2"
            ]),
            Status::Usage
        );
    }

    #[test]
    fn a_pin_needs_a_wording_and_may_state_nothing_else() {
        assert_eq!(refused(&["pin", "--tool", "search"]), Status::Usage);
        let Command::Pin {
            case,
            tools,
            steps,
            latency,
            ..
        } = parsed(&["pin", "--wording", "w"])
        else {
            panic!("expected pin");
        };
        assert_eq!(case.required_facts(), [] as [String; 0]);
        assert!(tools.is_empty() && steps.is_empty() && latency.is_none());
    }

    #[test]
    fn wording_and_fact_files_supply_the_same_content_a_flag_would() {
        let directory = scratch("files");
        let wording = directory.join("wording.txt");
        let fact = directory.join("fact.txt");
        fs::write(&wording, "Evaluate a recorded deployment check.\n").unwrap();
        fs::write(&fact, "The regression suite passed.\n").unwrap();

        let Command::Pin { case: typed, .. } = parsed(&[
            "pin",
            "--wording",
            "Evaluate a recorded deployment check.",
            "--fact",
            "The regression suite passed.",
        ]) else {
            panic!("expected pin");
        };
        let Command::Pin {
            case: from_files, ..
        } = parsed(&[
            "pin",
            "--wording-file",
            wording.to_str().unwrap(),
            "--fact-file",
            fact.to_str().unwrap(),
        ])
        else {
            panic!("expected pin");
        };
        assert_eq!(typed, from_files);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_missing_wording_file_is_a_missing_input_and_not_a_usage_error() {
        assert_eq!(
            refused(&["pin", "--wording-file", "/nonexistent/hertz/wording.txt"]),
            Status::NoInput
        );
    }

    #[test]
    fn a_missing_run_file_is_a_missing_input_and_an_undecodable_one_is_a_data_error() {
        let directory = scratch("runs");
        let bad = directory.join("bad.run");
        fs::write(&bad, "hertz-run-v1\noutput=x\ntols=search\nelapsed_ms=1\n").unwrap();

        assert_eq!(
            refused(&["score", "--run", "/nonexistent/hertz/snapshot.run"]),
            Status::NoInput
        );
        assert_eq!(
            refused(&["score", "--run", bad.to_str().unwrap()]),
            Status::DataError
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn score_without_a_pin_flag_scores_the_approved_suite() {
        let directory = scratch("suite");
        let run = directory.join("pass.run");
        fs::write(&run, "hertz-run-v1\noutput=x\ntool=search\nelapsed_ms=1\n").unwrap();

        let Command::Score {
            suite,
            run: decoded,
            save,
            ..
        } = parsed(&["score", "--run", run.to_str().unwrap()])
        else {
            panic!("expected score");
        };
        assert!(matches!(suite, Suite::Prod));
        assert!(save.is_none());
        assert_eq!(
            decoded,
            RecordedRun::new("x", ["search"], [] as [&str; 0], Duration::from_millis(1))
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn named_pins_are_scored_in_digest_order_whatever_order_they_were_given() {
        let directory = scratch("order");
        let run = directory.join("pass.run");
        fs::write(&run, "hertz-run-v1\noutput=x\nelapsed_ms=1\n").unwrap();

        let case = hertz_evaluator::CaseId::from_digest([7; 32]);
        let first = Pin::new(case, ["a"], [] as [&str; 0], None)
            .id()
            .to_string();
        let second = Pin::new(case, ["b"], [] as [&str; 0], None)
            .id()
            .to_string();
        let mut expected = [
            PinId::from_str(&first).unwrap(),
            PinId::from_str(&second).unwrap(),
        ];
        expected.sort_unstable();

        for order in [[&first, &second], [&second, &first]] {
            let Command::Score { suite, .. } = parsed(&[
                "score",
                "--run",
                run.to_str().unwrap(),
                "--pin",
                order[0],
                "--pin",
                order[1],
            ]) else {
                panic!("expected score");
            };
            let Suite::Pins(pins) = suite else {
                panic!("expected named pins");
            };
            assert_eq!(pins, expected);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn compare_needs_both_names_and_takes_allow_first_run_as_a_flag() {
        assert_eq!(refused(&["compare", "--candidate", "c"]), Status::Usage);
        assert_eq!(refused(&["compare", "--baseline", "b"]), Status::Usage);
        let Command::Compare {
            candidate,
            baseline,
            allow_first_run,
            ..
        } = parsed(&[
            "compare",
            "--candidate",
            "c",
            "--baseline",
            "b",
            "--allow-first-run",
        ])
        else {
            panic!("expected compare");
        };
        assert_eq!((candidate.as_str(), baseline.as_str()), ("c", "b"));
        assert!(allow_first_run);
    }
}
