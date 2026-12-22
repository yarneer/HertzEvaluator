//! What a command produced, the status it maps to, and the two things a caller
//! reads: one JSON object on stdout and human text on stderr.

use crate::{
    json::{self, Object},
    status::Status,
};
use hertz_evaluator::{
    bundle::{BundleStatus, ErrorLocator, VerifyReport},
    Approval, Case, CaseId, CaseStore, CheckKind, CheckOutcome, ComparisonOutcome,
    ComparisonReport, FileStore, Incomparability, Pin, PinId, PinStore, RunId, Scorecard,
};
use std::io::{self, Write};

/// One registered pin, joined to its case and to whether it is approved.
pub(crate) struct Listing {
    pub(crate) pin: Pin,
    pub(crate) case: Case,
    pub(crate) approved: bool,
}

/// What a command produced, before it became a status or a JSON object.
pub(crate) enum Outcome {
    /// This binary's version was asked for.
    Versioned,
    /// The usage text was asked for, or no command was given.
    Helped {
        requested: bool,
    },
    Pinned {
        pin: PinId,
        case: CaseId,
    },
    Approved {
        pin: PinId,
        approval: Approval,
    },
    Demoted {
        pin: PinId,
    },
    Listed {
        pins: Vec<Listing>,
        prod_only: bool,
    },
    Scored {
        scorecard: Scorecard,
        run: RunId,
        saved: Option<String>,
    },
    Compared {
        report: ComparisonReport,
        candidate: Scorecard,
        baseline: Option<Scorecard>,
        allow_first_run: bool,
    },
    BundleVerified(VerifyReport),
    BundleScored {
        scorecard: Scorecard,
        run: RunId,
    },
}

impl Outcome {
    pub(crate) const fn command(&self) -> &'static str {
        match self {
            Self::Versioned => "version",
            Self::Helped { .. } => "help",
            Self::Pinned { .. } => "pin",
            Self::Approved { .. } => "approve",
            Self::Demoted { .. } => "demote",
            Self::Listed { .. } => "list",
            Self::Scored { .. } => "score",
            Self::Compared { .. } => "compare",
            Self::BundleVerified(_) => "verify-bundle",
            Self::BundleScored { .. } => "score-bundle",
        }
    }

    /// Maps an outcome to the one status that describes it.
    ///
    /// The whole mapping is this one function, so a new library state forces a
    /// decision in one place rather than wherever an exit code is written.
    pub(crate) fn status(&self) -> Status {
        match self {
            Self::Helped { requested } => {
                if *requested {
                    Status::Ok
                } else {
                    Status::Usage
                }
            }
            Self::Versioned => Status::Ok,
            Self::Pinned { .. } | Self::Approved { .. } | Self::Demoted { .. } => Status::Ok,
            Self::Listed { .. } => Status::Ok,
            Self::Scored { scorecard, .. } | Self::BundleScored { scorecard, .. } => {
                scored_status(scorecard)
            }
            Self::Compared {
                report,
                candidate,
                allow_first_run,
                ..
            } => compared_status(report, candidate, *allow_first_run),
            Self::BundleVerified(report) => match report.status {
                BundleStatus::Complete => Status::BundleComplete,
                BundleStatus::Incomplete => Status::BundleIncomplete,
                BundleStatus::Invalid => Status::BundleInvalid,
            },
        }
    }

    /// Writes the `hertz-report-v1` object, without its newline.
    pub(crate) fn write_json(&self, out: &mut dyn Write, status: Status) -> io::Result<()> {
        let mut object = Object::new(out)?;
        object.text("format", json::FORMAT)?;
        // Provenance, on every report and not only on `version`. A stored
        // scorecard is only evidence if you can say which evaluator produced
        // it, and two verdicts are only comparable by hand if they came from
        // the same one.
        object.text("tool_version", json::VERSION)?;
        object.text("command", self.command())?;
        object.text("status", status.name())?;
        object.number("code", u64::from(status.code()))?;
        match self {
            // Both carry nothing past the fields every report has, and for
            // `version` the `tool_version` field above is the whole answer.
            Self::Versioned | Self::Helped { .. } => {}
            Self::Pinned { pin, case } => {
                object.text("pin", &pin.to_string())?;
                object.text("case", &case.to_string())?;
            }
            Self::Approved { pin, approval } => {
                object.text("pin", &pin.to_string())?;
                object.text("approval", approval_name(*approval))?;
                object.optional_text(
                    "superseded",
                    match approval {
                        Approval::Superseded(previous) => Some(previous.to_string()),
                        _ => None,
                    }
                    .as_deref(),
                )?;
            }
            Self::Demoted { pin } => object.text("pin", &pin.to_string())?,
            Self::Listed { pins, prod_only } => {
                object.boolean("prod_only", *prod_only)?;
                object.objects("pins", pins, |item, listing| {
                    item.text("pin", &listing.pin.id().to_string())?;
                    item.text("case", &listing.pin.case_id().to_string())?;
                    item.text("wording", listing.case.wording())?;
                    item.strings("facts", listing.case.required_facts())?;
                    item.strings("tools", listing.pin.required_tools())?;
                    item.strings("steps", listing.pin.required_trajectory())?;
                    item.optional_number(
                        "latency_ms",
                        listing
                            .pin
                            .latency_ceiling()
                            .map(|ceiling| ceiling.as_millis() as u64),
                    )?;
                    item.boolean("approved", listing.approved)
                })?;
            }
            Self::Scored {
                scorecard,
                run,
                saved,
            } => write_scored_json(&mut object, scorecard, *run, saved.as_deref())?,
            Self::BundleScored { scorecard, run } => {
                write_scored_json(&mut object, scorecard, *run, None)?
            }
            Self::Compared {
                report,
                candidate,
                baseline,
                allow_first_run,
            } => {
                object.text("outcome", outcome_label(report.outcome()))?;
                object.optional_text("incomparability", incomparability_name(report.outcome()))?;
                object.optional_number(
                    "baseline_passed_checks",
                    report.baseline_passed_checks().map(|count| count as u64),
                )?;
                object.number(
                    "candidate_passed_checks",
                    report.candidate_passed_checks() as u64,
                )?;
                object.number(
                    "candidate_failed_checks",
                    report.candidate_failed_checks() as u64,
                )?;
                object.number(
                    "candidate_evaluated_checks",
                    report.candidate_evaluated_checks() as u64,
                )?;
                object.boolean("allow_first_run", *allow_first_run)?;
                let (baseline_only, candidate_only) = match baseline {
                    Some(baseline) => (only_in(baseline, candidate), only_in(candidate, baseline)),
                    None => (Vec::new(), Vec::new()),
                };
                object.strings("baseline_only", &baseline_only)?;
                object.strings("candidate_only", &candidate_only)?;
            }
            Self::BundleVerified(report) => {
                object.text("bundle_format", &report.format)?;
                object.number("expected", report.expected as u64)?;
                object.number("actual", report.actual as u64)?;
                object.objects("missing", &report.missing, |item, key| {
                    item.text("scenario_id", &key.scenario_id)?;
                    item.text("repeat_id", &key.repeat_id)
                })?;
                object.objects("pending", &report.pending, |item, key| {
                    item.text("scenario_id", &key.scenario_id)?;
                    item.text("repeat_id", &key.repeat_id)
                })?;
                object.strings("reasons", &report.reasons)?;
                object.objects("findings", &report.findings, |item, finding| {
                    item.text("kind", &finding.kind)?;
                    item.object("locator", |loc| write_locator(loc, &finding.locator))?;
                    item.text("message", &finding.message)
                })?;
                object.objects("errors", &report.errors, |item, err| {
                    item.text("code", err.code.as_str())?;
                    item.object("locator", |loc| write_locator(loc, &err.locator))?;
                    item.text("message", &err.message)
                })?;
                object.text("disclaimer", &report.disclaimer)?;
            }
        }
        object.finish()
    }

    /// Writes human text to stderr: the usage, or why a gate did not open.
    ///
    /// A store read here can fail without changing the verdict, so a wording
    /// that cannot be loaded is reported as missing rather than promoted to an
    /// error.
    pub(crate) fn explain(
        &self,
        store: Option<&FileStore>,
        status: Status,
        err: &mut dyn Write,
    ) -> io::Result<()> {
        match self {
            Self::Versioned => writeln!(err, "hertz {}", json::VERSION),
            Self::Helped { requested } => {
                if !requested {
                    writeln!(err, "hertz: no command given")?;
                }
                err.write_all(USAGE.as_bytes())
            }
            Self::Approved {
                approval: Approval::Superseded(previous),
                pin,
            } => writeln!(
                err,
                "approved {pin}\n  it replaced {previous} as this case's approved pin"
            ),
            Self::Scored { scorecard, .. } | Self::BundleScored { scorecard, .. }
                if status == Status::CheckFailed =>
            {
                writeln!(err, "a stated requirement failed")?;
                for case in scorecard.cases() {
                    let missed: Vec<&str> = case
                        .checks()
                        .iter()
                        .filter(|check| check.failed())
                        .map(|check| kind_name(check.kind()))
                        .collect();
                    if !missed.is_empty() {
                        writeln!(
                            err,
                            "  {}  {}  \"{}\"",
                            case.pin_id(),
                            missed.join(","),
                            wording(store, &case.pin_id())
                        )?;
                    }
                }
                Ok(())
            }
            Self::Scored { scorecard, .. } | Self::BundleScored { scorecard, .. }
                if status == Status::NoEvidence =>
            {
                writeln!(
                    err,
                    "no evidence: {} scored pins judged nothing, so there is nothing to open a gate on",
                    scorecard.cases().len()
                )
            }
            Self::Compared {
                report,
                candidate,
                baseline,
                ..
            } => match status {
                Status::CheckFailed => writeln!(
                    err,
                    "the candidate scorecard missed {} stated requirement(s), so the delta is not \
                     a gate: comparison said {}",
                    report.candidate_failed_checks(),
                    outcome_label(report.outcome())
                ),
                Status::NoEvidence => writeln!(
                    err,
                    "the candidate scorecard judged nothing, so its outcome {} is not evidence",
                    outcome_label(report.outcome())
                ),
                Status::Regressed => writeln!(
                    err,
                    "regressed: baseline passed {} stated requirement(s), candidate passed {}",
                    report.baseline_passed_checks().unwrap_or(0),
                    report.candidate_passed_checks()
                ),
                Status::Incomparable => {
                    let baseline = baseline.as_ref().expect("incomparable implies a baseline");
                    // The repair is a deliberate re-baseline either way, but the
                    // cause is not, so naming the wrong one sends a reader
                    // looking for an edited requirement when a case entered or
                    // left the suite.
                    let cases_differ = matches!(
                        report.outcome(),
                        ComparisonOutcome::Incomparable(Incomparability::CaseSetDiffers)
                    );
                    writeln!(
                        err,
                        "incomparable: {}",
                        if cases_differ {
                            "the two scorecards do not cover the same cases"
                        } else {
                            "the same cases were scored against a different pin"
                        }
                    )?;
                    for (label, pins) in [
                        ("only in baseline: ", only_in(baseline, candidate)),
                        ("only in candidate:", only_in(candidate, baseline)),
                    ] {
                        for pin in pins {
                            let id = pin.parse().expect("a printed pin id parses back");
                            writeln!(err, "  {label} {pin}  \"{}\"", wording(store, &id))?;
                        }
                    }
                    writeln!(
                        err,
                        "  {}. Re-baseline deliberately: \
                         hertz score --run baseline.run --save baseline",
                        if cases_differ {
                            "a case entered or left the suite"
                        } else {
                            "two pins over one wording mean a requirement was edited"
                        }
                    )
                }
                Status::FirstRun => writeln!(
                    err,
                    "no baseline is saved yet. Save one deliberately: \
                     hertz score --run baseline.run --save baseline"
                ),
                _ => Ok(()),
            },
            Self::BundleVerified(report)
                if matches!(status, Status::BundleIncomplete | Status::BundleInvalid) =>
            {
                writeln!(err, "bundle verification {}", status.name())?;
                for reason in &report.reasons {
                    writeln!(err, "  {reason}")?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

fn write_scored_json(
    object: &mut Object<'_>,
    scorecard: &Scorecard,
    run: RunId,
    saved: Option<&str>,
) -> io::Result<()> {
    object.boolean("passed", scorecard.passed())?;
    object.number("evaluated_checks", scorecard.evaluated_checks() as u64)?;
    object.number("passed_checks", scorecard.passed_checks() as u64)?;
    object.number("failed_checks", scorecard.failed_checks() as u64)?;
    object.text("run", &run.to_string())?;
    object.optional_text("saved", saved)?;
    object.objects("scores", scorecard.cases(), |item, case| {
        item.text("pin", &case.pin_id().to_string())?;
        item.text("case", &case.case_id().to_string())?;
        item.boolean("passed", case.passed())?;
        item.object("checks", |checks| {
            for check in case.checks() {
                checks.text(kind_name(check.kind()), outcome_name(check.outcome()))?;
            }
            Ok(())
        })
    })
}

fn write_locator(loc: &mut Object<'_>, locator: &ErrorLocator) -> io::Result<()> {
    loc.text("path", &locator.path)?;
    loc.optional_number("line", locator.line.map(|n| n as u64))?;
    loc.optional_text("field", locator.field.as_deref())?;
    match &locator.sample_key {
        Some(key) => loc.object("sample_key", |sk| {
            sk.text("scenario_id", &key.scenario_id)?;
            sk.text("repeat_id", &key.repeat_id)
        })?,
        None => loc.null("sample_key")?,
    }
    loc.optional_text("attempt_id", locator.attempt_id.as_deref())?;
    loc.optional_text("tool_call_id", locator.tool_call_id.as_deref())?;
    loc.optional_number("seq", locator.seq)
}

/// A scored run's status.
///
/// A failed check outranks no evidence, because a missed stated requirement is
/// a concrete, actionable fact and "judged nothing" matters most when it is the
/// only thing true.
fn scored_status(scorecard: &Scorecard) -> Status {
    if scorecard.failed_checks() > 0 {
        Status::CheckFailed
    } else if scorecard.passed() {
        Status::Passed
    } else {
        Status::NoEvidence
    }
}

/// A comparison's status, which is not its outcome. Arm order is the precedence.
///
/// A regression comes first, and it always implies a failed check rather than
/// merely coexisting with one: a delta is only reported when both scorecards
/// were scored against the same pins, the same pin states the same
/// requirements, and per case passed plus failed equals evaluated. So a
/// candidate that passed fewer than the baseline must have failed at least one
/// check. Reporting the failure instead would therefore make `Regressed`
/// unreachable and leave the documented exit code `1` dead, which is what the
/// first version of this function did.
///
/// The candidate's own verdict comes next, ahead of the remaining outcomes. A
/// candidate that fails exactly what the baseline failed is `Unchanged`, which
/// is the truth about the delta and not an open gate, so a harness that calls
/// only `compare` would otherwise read exit `0` and ship a failing run.
///
/// That verdict is [`Scorecard::passed`] and nothing weaker. Asking instead
/// whether any check failed and any check was evaluated is strictly weaker,
/// because both are satisfied by a scorecard holding a requirement-less pin
/// beside a passing one: nothing failed, something was evaluated, and
/// `passed()` is still false. That scorecard exited `5` from `score` and `0`
/// from `compare` on the same stored bytes, which is the gate opening on
/// evidence the same tool had already refused.
fn compared_status(
    report: &ComparisonReport,
    candidate: &Scorecard,
    allow_first_run: bool,
) -> Status {
    match report.outcome() {
        ComparisonOutcome::Regressed => Status::Regressed,
        _ if report.candidate_failed_checks() > 0 => Status::CheckFailed,
        _ if !candidate.passed() => Status::NoEvidence,
        ComparisonOutcome::Improved => Status::Improved,
        ComparisonOutcome::Unchanged => Status::Unchanged,
        ComparisonOutcome::Incomparable(_) => Status::Incomparable,
        ComparisonOutcome::FirstRun if allow_first_run => Status::FirstRunAllowed,
        ComparisonOutcome::FirstRun => Status::FirstRun,
    }
}

/// Returns the pin ids `left` holds that `right` does not, as a multiset
/// difference so that a case scored twice stays distinguishable from one scored
/// once.
fn only_in(left: &Scorecard, right: &Scorecard) -> Vec<String> {
    let left = pin_ids(left);
    let right = pin_ids(right);
    let mut only = Vec::new();
    let mut cursor = 0;
    for pin in left {
        while cursor < right.len() && right[cursor] < pin {
            cursor += 1;
        }
        if cursor < right.len() && right[cursor] == pin {
            cursor += 1;
        } else {
            only.push(pin.to_string());
        }
    }
    only
}

fn pin_ids(scorecard: &Scorecard) -> Vec<PinId> {
    let mut ids: Vec<PinId> = scorecard.cases().iter().map(|case| case.pin_id()).collect();
    ids.sort_unstable();
    ids
}

fn wording(store: Option<&FileStore>, pin: &PinId) -> String {
    let loaded = store.ok_or(()).and_then(|store| {
        let pin = store.load_pin(pin).map_err(|_| ())?;
        store.load(&pin.case_id()).map_err(|_| ())
    });
    match loaded {
        Ok(case) => case.wording().to_owned(),
        Err(()) => "(wording not in this store)".to_owned(),
    }
}

const fn kind_name(kind: CheckKind) -> &'static str {
    match kind {
        CheckKind::RequiredFacts => "RequiredFacts",
        CheckKind::RequiredTools => "RequiredTools",
        CheckKind::Trajectory => "Trajectory",
        CheckKind::Latency => "Latency",
    }
}

const fn outcome_name(outcome: CheckOutcome) -> &'static str {
    match outcome {
        CheckOutcome::Passed => "Passed",
        CheckOutcome::Failed => "Failed",
        CheckOutcome::NotEvaluated => "NotEvaluated",
    }
}

const fn approval_name(approval: Approval) -> &'static str {
    match approval {
        Approval::Added => "Added",
        Approval::Unchanged => "Unchanged",
        Approval::Superseded(_) => "Superseded",
    }
}

/// The library's own outcome, which the `status` field may coarsen but never
/// replaces.
const fn outcome_label(outcome: ComparisonOutcome) -> &'static str {
    match outcome {
        ComparisonOutcome::FirstRun => "FirstRun",
        ComparisonOutcome::Incomparable(_) => "Incomparable",
        ComparisonOutcome::Improved => "Improved",
        ComparisonOutcome::Unchanged => "Unchanged",
        ComparisonOutcome::Regressed => "Regressed",
    }
}

const fn incomparability_name(outcome: ComparisonOutcome) -> Option<&'static str> {
    match outcome {
        ComparisonOutcome::Incomparable(Incomparability::CaseSetDiffers) => Some("CaseSetDiffers"),
        ComparisonOutcome::Incomparable(Incomparability::StatedRequirementsDiffer) => {
            Some("StatedRequirementsDiffer")
        }
        _ => None,
    }
}

pub(crate) const USAGE: &str = "\
hertz - an independent regression gate for recorded agent snapshots.

It never runs an agent and never calls a model. Every verdict comes from bytes
handed to it, so there is no flag that starts one.

  hertz pin      [--store DIR] --wording TEXT | --wording-file PATH
                 [--fact TEXT] [--fact-file PATH] [--tool NAME] [--step NAME]
                 [--latency-ms N]
  hertz approve  [--store DIR] --pin ID
  hertz demote   [--store DIR] --pin ID
  hertz list     [--store DIR] [--prod]
  hertz score    [--store DIR] --run FILE [--save NAME] [--pin ID]...
  hertz compare  [--store DIR] --candidate NAME --baseline NAME
                 [--allow-first-run]
  hertz verify-bundle --bundle DIR --materials DIR
  hertz score-bundle  --bundle DIR --materials DIR [--store DIR]
                      --scenario ID --repeat ID
  hertz version  (also --version, -V)

--store defaults to .hertz. Repeated --fact, --tool and --step accumulate in
the order given, which is part of what the pin addresses. Repeated --pin is
scored in digest order however it was given, and a repeat is kept rather than
dropped. score with no --pin scores every approved pin; a --pin names an
unapproved one for review, so no gate scores one by accident.

Exit codes. 0 the gate is open, and it covers a run that improved as well as
one that did not change. 1 regressed. 2 incomparable. 3 no baseline yet, which
--allow-first-run relaxes to 0 while the JSON still reports FirstRun. 4 a
stated requirement failed. 5 no evidence. 64 and above mean this tool failed
and reached no verdict, never a verdict about a run: 64 usage, 65 undecodable
input, 66 a missing input, 74 an I/O or store failure.

When more than one applies, compare reports the first of these: 1 regressed,
then 4 a stated requirement failed, then 5 no evidence, then the outcome. So 1
means the candidate failed and is worse than the baseline, and 4 means it
failed without being worse. A failing candidate reports its own failure even
when the suite changed, so that re-baselining cannot quietly enshrine it.

--wording-file and --fact-file drop exactly one trailing line ending, so that a
file holding the same text as --wording reaches the same content address; an
editor appends a newline and the two flags would otherwise never agree. Only
one is dropped, so a file whose text ends in a single newline addresses the
same as one with none, and a file ending in two blank-separated newlines does
not.

One newline-terminated hertz-report-v1 JSON object goes to stdout. Its status
field carries every state the library distinguishes, including the ones the
exit code groups together, and its tool_version field says which hertz produced
it, so a stored scorecard can be traced to the evaluator that judged it. This
text and every explanation go to stderr.

A recorded run file is hertz-run-v1. An unknown key is refused:

  hertz-run-v1
  output=The regression suite passed.
  tool=search
  step=plan
  elapsed_ms=80

Re-baselining. A recorded run has an address, and the score report prints it
as the run field. A saved scorecard names its run and suite, and a snapshot
when the caller gave one. The store keeps that run. The command line still
reads a recorded run from a file, so a harness that re-scores from the command
line still keeps those bytes. After any requirement edit, re-score the
baseline's recorded run under the new pins:

  hertz score --run baseline.run --save baseline
";

#[cfg(test)]
mod tests {
    use super::{compared_status, only_in, scored_status, Listing, Outcome};
    use crate::status::Status;
    use hertz_evaluator::{
        compare_scorecards, score_run, Approval, Case, CaseStore, ComparisonOutcome, InMemoryStore,
        Pin, PinStore, PinnedCase, RecordedRun, Scorecard,
    };
    use std::time::Duration;

    /// A scorecard comes only from `score_run` or the store, never from a
    /// literal built here: comparison trusts the pin id, and that is sound only
    /// because every path that produces one validates the surface against its
    /// pin.
    fn score(tools: &[&str], steps: &[&str], latency: Option<u64>, run: &RecordedRun) -> Scorecard {
        score_run(run, &[pinned(tools, steps, latency)], None)
    }

    fn pinned(tools: &[&str], steps: &[&str], latency: Option<u64>) -> PinnedCase {
        pin_over(&["The regression suite passed."], tools, steps, latency)
    }

    /// A pin that states no requirement at all, which `approve` refuses and a
    /// reviewer can still score with `--pin`.
    fn nothing_stated() -> PinnedCase {
        pin_over(&[], &[], &[], None)
    }

    fn pin_over(
        facts: &[&str],
        tools: &[&str],
        steps: &[&str],
        latency: Option<u64>,
    ) -> PinnedCase {
        let mut store = InMemoryStore::new();
        let case = store
            .register(Case::new(
                "Evaluate a recorded deployment check.",
                facts.iter().copied(),
            ))
            .unwrap();
        let pin = store
            .register_pin(Pin::new(
                case,
                tools.iter().copied(),
                steps.iter().copied(),
                latency.map(Duration::from_millis),
            ))
            .unwrap();
        store.load_pinned(&pin).unwrap()
    }

    fn run(output: &str, tools: &[&str], elapsed_ms: u64) -> RecordedRun {
        RecordedRun::new(
            output,
            tools.iter().copied(),
            ["plan", "search"],
            Duration::from_millis(elapsed_ms),
        )
    }

    fn passing() -> RecordedRun {
        run("The regression suite passed.", &["search"], 80)
    }

    fn failing() -> RecordedRun {
        run("The regression suite passed.", &[], 80)
    }

    #[test]
    fn a_run_that_passed_every_stated_requirement_opens_the_gate() {
        let scorecard = score(&["search"], &["plan"], Some(100), &passing());
        assert_eq!(scored_status(&scorecard), Status::Passed);
        assert_eq!(scored_status(&scorecard).code(), 0);
    }

    #[test]
    fn a_missed_stated_requirement_scores_four() {
        let scorecard = score(&["search"], &["plan"], Some(100), &failing());
        assert_eq!(scored_status(&scorecard), Status::CheckFailed);
        assert_eq!(scored_status(&scorecard).code(), 4);
    }

    #[test]
    fn an_empty_suite_judged_nothing_and_does_not_open_the_gate() {
        let scorecard = score_run(&passing(), &[], None);
        assert_eq!(scored_status(&scorecard), Status::NoEvidence);
        assert_eq!(scored_status(&scorecard).code(), 5);
    }

    #[test]
    fn a_failed_check_outranks_no_evidence_when_a_scorecard_holds_both() {
        let scorecard = score_run(
            &failing(),
            &[nothing_stated(), pinned(&["report"], &[], None)],
            None,
        );
        assert!(scorecard.failed_checks() > 0);
        assert!(scorecard
            .cases()
            .iter()
            .any(|case| case.evaluated_checks() == 0));
        assert_eq!(scored_status(&scorecard), Status::CheckFailed);
    }

    #[test]
    fn a_candidate_that_failed_what_the_baseline_failed_does_not_open_the_gate() {
        let candidate = score(&["report"], &[], None, &failing());
        let baseline = score(&["report"], &[], None, &failing());
        let report = compare_scorecards(&candidate, Some(&baseline));

        assert_eq!(report.outcome(), ComparisonOutcome::Unchanged);
        assert_eq!(report.candidate_failed_checks(), 1);
        assert!(!candidate.passed());
        assert_eq!(
            compared_status(&report, &candidate, false),
            Status::CheckFailed
        );
        assert_eq!(compared_status(&report, &candidate, false).code(), 4);
    }

    #[test]
    fn a_comparison_of_two_scorecards_that_judged_nothing_does_not_open_the_gate() {
        let candidate = score_run(&passing(), &[nothing_stated()], None);
        let baseline = score_run(&passing(), &[nothing_stated()], None);
        let report = compare_scorecards(&candidate, Some(&baseline));

        assert_eq!(report.outcome(), ComparisonOutcome::Unchanged);
        assert_eq!(report.candidate_evaluated_checks(), 0);
        assert_eq!(
            compared_status(&report, &candidate, false),
            Status::NoEvidence
        );
    }

    #[test]
    fn an_improvement_and_a_standstill_both_open_the_gate() {
        let candidate = score(&["search"], &[], Some(100), &passing());
        let baseline = score(&["search"], &[], Some(100), &failing());

        let improved = compare_scorecards(&candidate, Some(&baseline));
        assert_eq!(improved.outcome(), ComparisonOutcome::Improved);
        assert_eq!(improved.candidate_failed_checks(), 0);
        assert_eq!(
            compared_status(&improved, &candidate, false),
            Status::Improved
        );
        assert_eq!(compared_status(&improved, &candidate, false).code(), 0);

        let unchanged = compare_scorecards(&candidate, Some(&candidate));
        assert_eq!(unchanged.outcome(), ComparisonOutcome::Unchanged);
        assert_eq!(
            compared_status(&unchanged, &candidate, false),
            Status::Unchanged
        );
        assert_eq!(compared_status(&unchanged, &candidate, false).code(), 0);
    }

    /// Both scorecards were scored against one pin, so they evaluated the same
    /// checks and a lower passed count is a check that went from passed to
    /// failed. Consulting the candidate's own verdict first therefore reports
    /// `4`, and `compare` never reaches `1`.
    #[test]
    fn a_regression_outranks_the_failed_check_it_always_contains() {
        let candidate = score(&["search"], &[], Some(100), &failing());
        let baseline = score(&["search"], &[], Some(100), &passing());
        let report = compare_scorecards(&candidate, Some(&baseline));

        // The algebra worth not rediscovering: a delta is only reported for the
        // same pins, the same pin states the same requirements, and per case
        // passed plus failed equals evaluated. So passing fewer than the
        // baseline forces a failed check, and ranking the failure first would
        // leave exit code 1 unreachable.
        assert_eq!(report.outcome(), ComparisonOutcome::Regressed);
        assert_eq!(report.candidate_failed_checks(), 1);
        assert_eq!(
            report.candidate_evaluated_checks(),
            baseline.evaluated_checks()
        );
        assert_eq!(
            compared_status(&report, &candidate, false),
            Status::Regressed
        );
        assert_eq!(compared_status(&report, &candidate, false).code(), 1);
    }

    #[test]
    fn a_candidate_that_judged_nothing_in_one_case_cannot_open_the_gate() {
        // One pin states a requirement the run meets, one states none. Nothing
        // failed and something was evaluated, so the two counts that used to
        // stand in for the candidate's verdict both read as fine, while
        // `passed()` reads false. `score` closes the gate on these bytes, so
        // `compare` must close it on the same bytes: the two commands cannot
        // disagree about one stored scorecard.
        let mixed = score_run(
            &run("The regression suite passed.", &["search"], 5),
            &[pinned(&["search"], &[], None), nothing_stated()],
            None,
        );
        let report = compare_scorecards(&mixed, Some(&mixed));

        assert!(!mixed.passed());
        assert_eq!(report.candidate_failed_checks(), 0);
        assert!(report.candidate_evaluated_checks() > 0);
        assert_eq!(report.outcome(), ComparisonOutcome::Unchanged);
        assert_eq!(scored_status(&mixed), Status::NoEvidence);
        assert_eq!(compared_status(&report, &mixed, false), Status::NoEvidence);
        assert_eq!(compared_status(&report, &mixed, false).code(), 5);
        assert_eq!(compared_status(&report, &mixed, true).code(), 5);
    }

    #[test]
    fn a_failing_candidate_that_is_no_worse_than_the_baseline_reports_the_failure() {
        let failed = score(&["search"], &[], Some(100), &failing());
        let report = compare_scorecards(&failed, Some(&failed));

        assert_eq!(report.outcome(), ComparisonOutcome::Unchanged);
        assert_eq!(report.candidate_failed_checks(), 1);
        assert_eq!(
            compared_status(&report, &failed, false),
            Status::CheckFailed
        );
        assert_eq!(compared_status(&report, &failed, false).code(), 4);
    }

    #[test]
    fn a_first_run_is_relaxed_only_in_its_code() {
        let candidate = score(&["search"], &[], None, &passing());
        let report = compare_scorecards(&candidate, None);
        assert_eq!(report.outcome(), ComparisonOutcome::FirstRun);
        assert_eq!(compared_status(&report, &candidate, false).code(), 3);
        assert_eq!(compared_status(&report, &candidate, true).code(), 0);
        assert_eq!(
            compared_status(&report, &candidate, true).name(),
            "FirstRun"
        );
    }

    #[test]
    fn a_tightened_requirement_is_incomparable_and_names_both_pins() {
        let candidate = score(&["search"], &[], None, &passing());
        let baseline = score(&["search", "search"], &[], None, &passing());
        let report = compare_scorecards(&candidate, Some(&baseline));
        assert_eq!(
            compared_status(&report, &candidate, false),
            Status::Incomparable
        );
        assert_eq!(only_in(&candidate, &baseline).len(), 1);
        assert_eq!(only_in(&baseline, &candidate).len(), 1);
        assert_ne!(
            only_in(&candidate, &baseline),
            only_in(&baseline, &candidate)
        );
    }

    #[test]
    fn two_identical_scorecards_differ_in_no_pin() {
        let scorecard = score(&["search"], &[], None, &passing());
        assert!(only_in(&scorecard, &scorecard).is_empty());
    }

    fn json(outcome: &Outcome) -> String {
        let status = outcome.status();
        let mut bytes = Vec::new();
        outcome.write_json(&mut bytes, status).unwrap();
        String::from_utf8(bytes).unwrap()
    }

    /// One outcome per state the report can carry, so the golden table covers
    /// the whole surface rather than the states that happened to break.
    fn every_state() -> Vec<(&'static str, Outcome)> {
        let scored = pinned(&["search"], &[], Some(100));
        let pin_id = scored.pin_id();
        let case_id = scored.case_id();
        let other = pinned(&["search"], &["plan"], Some(100)).pin_id();
        let passed = score(&["search"], &[], Some(100), &passing());
        let failed = score(&["search"], &[], Some(100), &failing());
        let one_pin = score_run(&passing(), std::slice::from_ref(&scored), None);
        let stricter = score(&["search"], &["plan"], Some(100), &passing());
        let nothing = score_run(&passing(), &[nothing_stated()], None);

        vec![
            ("version", Outcome::Versioned),
            ("help", Outcome::Helped { requested: true }),
            ("help-unasked", Outcome::Helped { requested: false }),
            (
                "pin",
                Outcome::Pinned {
                    pin: pin_id,
                    case: case_id,
                },
            ),
            (
                "approve-added",
                Outcome::Approved {
                    pin: pin_id,
                    approval: Approval::Added,
                },
            ),
            (
                "approve-unchanged",
                Outcome::Approved {
                    pin: pin_id,
                    approval: Approval::Unchanged,
                },
            ),
            (
                "approve-superseded",
                Outcome::Approved {
                    pin: pin_id,
                    approval: Approval::Superseded(other),
                },
            ),
            ("demote", Outcome::Demoted { pin: pin_id }),
            (
                "list-empty",
                Outcome::Listed {
                    pins: Vec::new(),
                    prod_only: true,
                },
            ),
            (
                "list-one",
                Outcome::Listed {
                    pins: vec![Listing {
                        pin: scored.pin().clone(),
                        case: scored.case().clone(),
                        approved: true,
                    }],
                    prod_only: false,
                },
            ),
            (
                "score-passed",
                Outcome::Scored {
                    scorecard: passed.clone(),
                    run: passing().id(),
                    saved: Some("baseline".to_owned()),
                },
            ),
            (
                "score-checkfailed",
                Outcome::Scored {
                    scorecard: failed.clone(),
                    run: failing().id(),
                    saved: None,
                },
            ),
            (
                "score-noevidence",
                Outcome::Scored {
                    scorecard: nothing.clone(),
                    run: passing().id(),
                    saved: None,
                },
            ),
            (
                "compare-improved",
                Outcome::Compared {
                    report: compare_scorecards(&one_pin, Some(&failed)),
                    candidate: one_pin.clone(),
                    baseline: Some(failed.clone()),
                    allow_first_run: false,
                },
            ),
            (
                "compare-unchanged",
                Outcome::Compared {
                    report: compare_scorecards(&passed, Some(&passed)),
                    candidate: passed.clone(),
                    baseline: Some(passed.clone()),
                    allow_first_run: false,
                },
            ),
            (
                "compare-regressed",
                Outcome::Compared {
                    report: compare_scorecards(&failed, Some(&passed)),
                    candidate: failed.clone(),
                    baseline: Some(passed.clone()),
                    allow_first_run: false,
                },
            ),
            (
                "compare-checkfailed",
                Outcome::Compared {
                    report: compare_scorecards(&failed, Some(&failed)),
                    candidate: failed.clone(),
                    baseline: Some(failed),
                    allow_first_run: false,
                },
            ),
            (
                "compare-noevidence",
                Outcome::Compared {
                    report: compare_scorecards(&nothing, Some(&nothing)),
                    candidate: nothing.clone(),
                    baseline: Some(nothing),
                    allow_first_run: false,
                },
            ),
            (
                "compare-firstrun",
                Outcome::Compared {
                    report: compare_scorecards(&passed, None),
                    candidate: passed.clone(),
                    baseline: None,
                    allow_first_run: false,
                },
            ),
            (
                "compare-firstrun-allowed",
                Outcome::Compared {
                    report: compare_scorecards(&passed, None),
                    candidate: passed,
                    baseline: None,
                    allow_first_run: true,
                },
            ),
            (
                "compare-incomparable",
                Outcome::Compared {
                    report: compare_scorecards(&stricter, Some(&one_pin)),
                    candidate: stricter,
                    baseline: Some(one_pin),
                    allow_first_run: false,
                },
            ),
        ]
    }

    /// The exact report bytes for every state, so renaming a field, reordering
    /// one or dropping one cannot pass. The pin and case ids are interpolated
    /// from the values under test rather than written out: the digests are
    /// frozen by the library's own encoding tests, and what this pins is the
    /// report.
    /// The golden table interpolates the version, so it cannot catch a wrong
    /// one. This can.
    #[test]
    fn every_report_carries_this_binarys_version() {
        let reported = json(&Outcome::Versioned);
        assert!(
            reported.contains(&format!(
                r#""tool_version":"{}""#,
                env!("CARGO_PKG_VERSION")
            )),
            "{reported}"
        );
        // Not only on `version`: a scorecard's provenance is the point.
        let scored = json(&Outcome::Scored {
            scorecard: score(&["search"], &[], None, &passing()),
            run: passing().id(),
            saved: None,
        });
        assert!(
            scored.contains(&format!(
                r#""tool_version":"{}""#,
                env!("CARGO_PKG_VERSION")
            )),
            "{scored}"
        );
    }

    #[test]
    fn the_report_bytes_are_pinned_for_every_state() {
        let scored = pinned(&["search"], &[], Some(100));
        let pin = scored.pin_id().to_string();
        let case = scored.case_id().to_string();
        let other = pinned(&["search"], &["plan"], Some(100))
            .pin_id()
            .to_string();
        let stating_nothing = nothing_stated();
        let empty_pin = stating_nothing.pin_id().to_string();
        let empty_case = stating_nothing.case_id().to_string();

        let golden: Vec<(&str, String)> = vec![
            (
                "version",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"version","status":"Ok","code":0}"#.to_owned(),
            ),
            (
                "help",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"help","status":"Ok","code":0}"#.to_owned(),
            ),
            (
                "help-unasked",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"help","status":"Usage","code":64}"#.to_owned(),
            ),
            (
                "pin",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"pin","status":"Ok","code":0,"pin":"{pin}","case":"{case}"}}"#
                ),
            ),
            (
                "approve-added",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"approve","status":"Ok","code":0,"pin":"{pin}","approval":"Added","superseded":null}}"#
                ),
            ),
            (
                "approve-unchanged",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"approve","status":"Ok","code":0,"pin":"{pin}","approval":"Unchanged","superseded":null}}"#
                ),
            ),
            (
                "approve-superseded",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"approve","status":"Ok","code":0,"pin":"{pin}","approval":"Superseded","superseded":"{other}"}}"#
                ),
            ),
            (
                "demote",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"demote","status":"Ok","code":0,"pin":"{pin}"}}"#
                ),
            ),
            (
                "list-empty",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"list","status":"Ok","code":0,"prod_only":true,"pins":[]}"#.to_owned(),
            ),
            (
                "list-one",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"list","status":"Ok","code":0,"prod_only":false,"pins":[{{"pin":"{pin}","case":"{case}","wording":"Evaluate a recorded deployment check.","facts":["The regression suite passed."],"tools":["search"],"steps":[],"latency_ms":100,"approved":true}}]}}"#
                ),
            ),
            (
                "score-passed",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"score","status":"Passed","code":0,"passed":true,"evaluated_checks":3,"passed_checks":3,"failed_checks":0,"run":"run-v1-sha256:07548d1986a7dd1ebe0737c6d3e44fec5c27bd966ffb39ac5551786d9911f42a","saved":"baseline","scores":[{{"pin":"{pin}","case":"{case}","passed":true,"checks":{{"RequiredFacts":"Passed","RequiredTools":"Passed","Trajectory":"NotEvaluated","Latency":"Passed"}}}}]}}"#
                ),
            ),
            (
                "score-checkfailed",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"score","status":"CheckFailed","code":4,"passed":false,"evaluated_checks":3,"passed_checks":2,"failed_checks":1,"run":"run-v1-sha256:a84c889b1324c2143538962fd765a8c7c405ea69ec5e388f6a60a4ba40afb368","saved":null,"scores":[{{"pin":"{pin}","case":"{case}","passed":false,"checks":{{"RequiredFacts":"Passed","RequiredTools":"Failed","Trajectory":"NotEvaluated","Latency":"Passed"}}}}]}}"#
                ),
            ),
            (
                "score-noevidence",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"score","status":"NoEvidence","code":5,"passed":false,"evaluated_checks":0,"passed_checks":0,"failed_checks":0,"run":"run-v1-sha256:07548d1986a7dd1ebe0737c6d3e44fec5c27bd966ffb39ac5551786d9911f42a","saved":null,"scores":[{{"pin":"{empty_pin}","case":"{empty_case}","passed":false,"checks":{{"RequiredFacts":"NotEvaluated","RequiredTools":"NotEvaluated","Trajectory":"NotEvaluated","Latency":"NotEvaluated"}}}}]}}"#
                ),
            ),
            (
                "compare-improved",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"compare","status":"Improved","code":0,"outcome":"Improved","incomparability":null,"baseline_passed_checks":2,"candidate_passed_checks":3,"candidate_failed_checks":0,"candidate_evaluated_checks":3,"allow_first_run":false,"baseline_only":[],"candidate_only":[]}"#.to_owned(),
            ),
            (
                "compare-unchanged",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"compare","status":"Unchanged","code":0,"outcome":"Unchanged","incomparability":null,"baseline_passed_checks":3,"candidate_passed_checks":3,"candidate_failed_checks":0,"candidate_evaluated_checks":3,"allow_first_run":false,"baseline_only":[],"candidate_only":[]}"#.to_owned(),
            ),
            (
                "compare-regressed",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"compare","status":"Regressed","code":1,"outcome":"Regressed","incomparability":null,"baseline_passed_checks":3,"candidate_passed_checks":2,"candidate_failed_checks":1,"candidate_evaluated_checks":3,"allow_first_run":false,"baseline_only":[],"candidate_only":[]}"#.to_owned(),
            ),
            (
                "compare-checkfailed",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"compare","status":"CheckFailed","code":4,"outcome":"Unchanged","incomparability":null,"baseline_passed_checks":2,"candidate_passed_checks":2,"candidate_failed_checks":1,"candidate_evaluated_checks":3,"allow_first_run":false,"baseline_only":[],"candidate_only":[]}"#.to_owned(),
            ),
            (
                "compare-noevidence",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"compare","status":"NoEvidence","code":5,"outcome":"Unchanged","incomparability":null,"baseline_passed_checks":0,"candidate_passed_checks":0,"candidate_failed_checks":0,"candidate_evaluated_checks":0,"allow_first_run":false,"baseline_only":[],"candidate_only":[]}"#.to_owned(),
            ),
            (
                "compare-firstrun",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"compare","status":"FirstRun","code":3,"outcome":"FirstRun","incomparability":null,"baseline_passed_checks":null,"candidate_passed_checks":3,"candidate_failed_checks":0,"candidate_evaluated_checks":3,"allow_first_run":false,"baseline_only":[],"candidate_only":[]}"#.to_owned(),
            ),
            (
                "compare-firstrun-allowed",
                r#"{"format":"hertz-report-v1","tool_version":"<V>","command":"compare","status":"FirstRun","code":0,"outcome":"FirstRun","incomparability":null,"baseline_passed_checks":null,"candidate_passed_checks":3,"candidate_failed_checks":0,"candidate_evaluated_checks":3,"allow_first_run":true,"baseline_only":[],"candidate_only":[]}"#.to_owned(),
            ),
            (
                "compare-incomparable",
                format!(
                    r#"{{"format":"hertz-report-v1","tool_version":"<V>","command":"compare","status":"Incomparable","code":2,"outcome":"Incomparable","incomparability":"StatedRequirementsDiffer","baseline_passed_checks":3,"candidate_passed_checks":4,"candidate_failed_checks":0,"candidate_evaluated_checks":4,"allow_first_run":false,"baseline_only":["{pin}"],"candidate_only":["{other}"]}}"#
                ),
            ),
        ];

        let golden: Vec<(&str, String)> = golden
            .into_iter()
            .map(|(label, expected)| (label, expected.replace("<V>", crate::json::VERSION)))
            .collect();

        let actual: Vec<(&str, String)> = every_state()
            .iter()
            .map(|(label, outcome)| (*label, json(outcome)))
            .collect();
        assert_eq!(
            actual.len(),
            golden.len(),
            "every_state and the golden table must list the same states"
        );
        for ((label, actual), (golden_label, golden)) in actual.iter().zip(&golden) {
            assert_eq!(label, golden_label);
            assert_eq!(actual, golden, "{label}");
        }
    }

    #[test]
    fn an_explanation_is_written_for_a_closed_gate_and_withheld_for_an_open_one() {
        for (label, outcome) in every_state() {
            let status = outcome.status();
            let mut err = Vec::new();
            outcome.explain(None, status, &mut err).unwrap();
            let explained = !err.is_empty();
            // `version` joins `help`: a meta command whose human form is the
            // text on stderr, reaching no verdict and opening no gate.
            let expected = !status.gate_open()
                || matches!(outcome, Outcome::Helped { .. } | Outcome::Versioned)
                || matches!(
                    outcome,
                    Outcome::Approved {
                        approval: Approval::Superseded(_),
                        ..
                    }
                );
            assert_eq!(
                explained,
                expected,
                "{label}: {}",
                String::from_utf8_lossy(&err)
            );
        }
    }

    #[test]
    fn the_usage_text_names_the_re_baseline_path_and_promises_no_agent() {
        assert!(super::USAGE.contains("hertz score --run baseline.run --save baseline"));
        assert!(super::USAGE.contains("never runs an agent and never calls a model"));
        assert!(super::USAGE.contains("--allow-first-run"));
    }
}
