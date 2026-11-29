//! What a command produced, the status it maps to, and the two things a caller
//! reads: one JSON object on stdout and human text on stderr.

use crate::{
    json::{self, Object},
    status::Status,
};
use hertz_evaluator::{
    Approval, Case, CaseId, CaseStore, CheckKind, CheckOutcome, ComparisonOutcome,
    ComparisonReport, FileStore, Incomparability, Pin, PinId, PinStore, Scorecard,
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
        saved: Option<String>,
    },
    Compared {
        report: ComparisonReport,
        candidate: Scorecard,
        baseline: Option<Scorecard>,
        allow_first_run: bool,
    },
}

impl Outcome {
    pub(crate) const fn command(&self) -> &'static str {
        match self {
            Self::Helped { .. } => "help",
            Self::Pinned { .. } => "pin",
            Self::Approved { .. } => "approve",
            Self::Demoted { .. } => "demote",
            Self::Listed { .. } => "list",
            Self::Scored { .. } => "score",
            Self::Compared { .. } => "compare",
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
            Self::Pinned { .. } | Self::Approved { .. } | Self::Demoted { .. } => Status::Ok,
            Self::Listed { .. } => Status::Ok,
            Self::Scored { scorecard, .. } => scored_status(scorecard),
            Self::Compared {
                report,
                allow_first_run,
                ..
            } => compared_status(report, *allow_first_run),
        }
    }

    /// Writes the `hertz-report-v1` object, without its newline.
    pub(crate) fn write_json(&self, out: &mut dyn Write, status: Status) -> io::Result<()> {
        let mut object = Object::new(out)?;
        object.text("format", json::FORMAT)?;
        object.text("command", self.command())?;
        object.text("status", status.name())?;
        object.number("code", u64::from(status.code()))?;
        match self {
            Self::Helped { .. } => {}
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
            Self::Scored { scorecard, saved } => {
                object.boolean("passed", scorecard.passed())?;
                object.number("evaluated_checks", scorecard.evaluated_checks() as u64)?;
                object.number("passed_checks", scorecard.passed_checks() as u64)?;
                object.number("failed_checks", scorecard.failed_checks() as u64)?;
                object.optional_text("saved", saved.as_deref())?;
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
                })?;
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
            Self::Scored { scorecard, .. } if status == Status::CheckFailed => {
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
            Self::Scored { scorecard, .. } if status == Status::NoEvidence => writeln!(
                err,
                "no evidence: {} scored pins judged nothing, so there is nothing to open a gate on",
                scorecard.cases().len()
            ),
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
                    writeln!(
                        err,
                        "incomparable: {}",
                        match report.outcome() {
                            ComparisonOutcome::Incomparable(Incomparability::CaseSetDiffers) =>
                                "the two scorecards do not cover the same cases",
                            _ => "the same cases were scored against a different pin",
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
                        "  two pins over one wording mean a requirement was edited. Re-baseline \
                         deliberately: hertz score --run baseline.run --save baseline"
                    )
                }
                Status::FirstRun => writeln!(
                    err,
                    "no baseline is saved yet. Save one deliberately: \
                     hertz score --run baseline.run --save baseline"
                ),
                _ => Ok(()),
            },
            _ => Ok(()),
        }
    }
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

/// A comparison's status, which is not its outcome.
///
/// The candidate's own verdict is consulted first. A candidate that fails
/// exactly what the baseline failed is `Unchanged`, which is the truth about
/// the delta and not an open gate, so a harness that calls only `compare` would
/// otherwise read exit `0` and ship a failing run. The outcome still travels in
/// the JSON, so nothing the library distinguished is lost.
fn compared_status(report: &ComparisonReport, allow_first_run: bool) -> Status {
    if report.candidate_failed_checks() > 0 {
        return Status::CheckFailed;
    }
    if report.candidate_evaluated_checks() == 0 {
        return Status::NoEvidence;
    }
    match report.outcome() {
        ComparisonOutcome::Improved => Status::Improved,
        ComparisonOutcome::Unchanged => Status::Unchanged,
        ComparisonOutcome::Regressed => Status::Regressed,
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

--store defaults to .hertz. Repeated --fact, --tool, --step and --pin
accumulate in order. score with no --pin scores every approved pin; a --pin
names an unapproved one for review, so no gate scores one by accident.

Exit codes. 0 the gate is open, and it covers a run that improved as well as
one that did not change. 1 regressed. 2 incomparable. 3 no baseline yet, which
--allow-first-run relaxes to 0 while the JSON still reports FirstRun. 4 a
stated requirement failed. 5 no evidence. 64 and above mean this tool failed
and reached no verdict, never a verdict about a run: 64 usage, 65 undecodable
input, 66 a missing input, 74 an I/O or store failure.

One newline-terminated hertz-report-v1 JSON object goes to stdout. Its status
field carries every state the library distinguishes, including the ones the
exit code groups together. This text and every explanation go to stderr.

A recorded run file is hertz-run-v1. An unknown key is refused:

  hertz-run-v1
  output=The regression suite passed.
  tool=search
  step=plan
  elapsed_ms=80

Re-baselining. Nothing content-addresses a recorded run, so a saved scorecard
is not a self-sufficient baseline. After any requirement edit, re-score the
baseline's recorded run under the new pins:

  hertz score --run baseline.run --save baseline

Keep the recorded run bytes, not only the scorecard.
";

#[cfg(test)]
mod tests {
    use super::{compared_status, only_in, scored_status, Outcome};
    use crate::status::Status;
    use hertz_evaluator::{
        compare_scorecards, score_run, Case, CaseStore, ComparisonOutcome, InMemoryStore, Pin,
        PinStore, PinnedCase, RecordedRun, Scorecard,
    };
    use std::time::Duration;

    /// A scorecard comes only from `score_run` or the store, never from a
    /// literal built here: comparison trusts the pin id, and that is sound only
    /// because every path that produces one validates the surface against its
    /// pin.
    fn score(tools: &[&str], steps: &[&str], latency: Option<u64>, run: &RecordedRun) -> Scorecard {
        score_run(run, &[pinned(tools, steps, latency)])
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
        let scorecard = score_run(&passing(), &[]);
        assert_eq!(scored_status(&scorecard), Status::NoEvidence);
        assert_eq!(scored_status(&scorecard).code(), 5);
    }

    #[test]
    fn a_failed_check_outranks_no_evidence_when_a_scorecard_holds_both() {
        let scorecard = score_run(
            &failing(),
            &[nothing_stated(), pinned(&["report"], &[], None)],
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
        assert_eq!(compared_status(&report, false), Status::CheckFailed);
        assert_eq!(compared_status(&report, false).code(), 4);
    }

    #[test]
    fn a_comparison_of_two_scorecards_that_judged_nothing_does_not_open_the_gate() {
        let candidate = score_run(&passing(), &[nothing_stated()]);
        let baseline = score_run(&passing(), &[nothing_stated()]);
        let report = compare_scorecards(&candidate, Some(&baseline));

        assert_eq!(report.outcome(), ComparisonOutcome::Unchanged);
        assert_eq!(report.candidate_evaluated_checks(), 0);
        assert_eq!(compared_status(&report, false), Status::NoEvidence);
    }

    #[test]
    fn an_improvement_and_a_standstill_both_open_the_gate() {
        let candidate = score(&["search"], &[], Some(100), &passing());
        let baseline = score(&["search"], &[], Some(100), &failing());

        let improved = compare_scorecards(&candidate, Some(&baseline));
        assert_eq!(improved.outcome(), ComparisonOutcome::Improved);
        assert_eq!(improved.candidate_failed_checks(), 0);
        assert_eq!(compared_status(&improved, false), Status::Improved);
        assert_eq!(compared_status(&improved, false).code(), 0);

        let unchanged = compare_scorecards(&candidate, Some(&candidate));
        assert_eq!(unchanged.outcome(), ComparisonOutcome::Unchanged);
        assert_eq!(compared_status(&unchanged, false), Status::Unchanged);
        assert_eq!(compared_status(&unchanged, false).code(), 0);
    }

    /// Both scorecards were scored against one pin, so they evaluated the same
    /// checks and a lower passed count is a check that went from passed to
    /// failed. Consulting the candidate's own verdict first therefore reports
    /// `4`, and `compare` never reaches `1`.
    #[test]
    fn under_one_pin_a_regression_is_always_a_newly_failed_check_so_compare_reports_four() {
        let candidate = score(&["search"], &[], Some(100), &failing());
        let baseline = score(&["search"], &[], Some(100), &passing());
        let report = compare_scorecards(&candidate, Some(&baseline));

        assert_eq!(report.outcome(), ComparisonOutcome::Regressed);
        assert_eq!(report.candidate_failed_checks(), 1);
        assert_eq!(
            report.candidate_evaluated_checks(),
            baseline.evaluated_checks()
        );
        assert_eq!(compared_status(&report, false), Status::CheckFailed);
        assert_eq!(compared_status(&report, false).code(), 4);
    }

    #[test]
    fn a_first_run_is_relaxed_only_in_its_code() {
        let candidate = score(&["search"], &[], None, &passing());
        let report = compare_scorecards(&candidate, None);
        assert_eq!(report.outcome(), ComparisonOutcome::FirstRun);
        assert_eq!(compared_status(&report, false).code(), 3);
        assert_eq!(compared_status(&report, true).code(), 0);
        assert_eq!(compared_status(&report, true).name(), "FirstRun");
    }

    #[test]
    fn a_tightened_requirement_is_incomparable_and_names_both_pins() {
        let candidate = score(&["search"], &[], None, &passing());
        let baseline = score(&["search", "search"], &[], None, &passing());
        let report = compare_scorecards(&candidate, Some(&baseline));
        assert_eq!(compared_status(&report, false), Status::Incomparable);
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

    #[test]
    fn a_scored_report_carries_the_counts_and_one_entry_per_pin() {
        let scorecard = score(&["search"], &[], Some(100), &passing());
        let pin = scorecard.cases()[0].pin_id().to_string();
        let case = scorecard.cases()[0].case_id().to_string();
        let outcome = Outcome::Scored {
            scorecard,
            saved: Some("candidate".to_owned()),
        };
        assert_eq!(
            json(&outcome),
            format!(
                concat!(
                    r#"{{"format":"hertz-report-v1","command":"score","status":"Passed","code":0,"#,
                    r#""passed":true,"evaluated_checks":3,"passed_checks":3,"failed_checks":0,"#,
                    r#""saved":"candidate","scores":[{{"pin":"{pin}","case":"{case}","#,
                    r#""passed":true,"checks":{{"RequiredFacts":"Passed","#,
                    r#""RequiredTools":"Passed","Trajectory":"NotEvaluated","#,
                    r#""Latency":"Passed"}}}}]}}"#,
                ),
                pin = pin,
                case = case
            )
        );
    }

    #[test]
    fn a_compared_report_carries_the_candidates_own_counts_beside_the_outcome() {
        let candidate = score(&["report"], &[], None, &failing());
        let baseline = score(&["report"], &[], None, &failing());
        let report = compare_scorecards(&candidate, Some(&baseline));
        let outcome = Outcome::Compared {
            report,
            candidate,
            baseline: Some(baseline),
            allow_first_run: false,
        };
        assert_eq!(
            json(&outcome),
            r#"{"format":"hertz-report-v1","command":"compare","status":"CheckFailed","code":4,"outcome":"Unchanged","incomparability":null,"baseline_passed_checks":1,"candidate_passed_checks":1,"candidate_failed_checks":1,"candidate_evaluated_checks":2,"allow_first_run":false,"baseline_only":[],"candidate_only":[]}"#
        );
    }

    #[test]
    fn an_incomparable_report_names_the_pins_on_each_side() {
        let candidate = score(&["search"], &[], None, &passing());
        let baseline = score(&["search", "search"], &[], None, &passing());
        let report = compare_scorecards(&candidate, Some(&baseline));
        let candidate_pin = candidate.cases()[0].pin_id().to_string();
        let baseline_pin = baseline.cases()[0].pin_id().to_string();
        let outcome = Outcome::Compared {
            report,
            candidate,
            baseline: Some(baseline),
            allow_first_run: false,
        };
        let json = json(&outcome);
        assert!(
            json.contains(r#""status":"Incomparable","code":2"#),
            "{json}"
        );
        assert!(
            json.contains(r#""incomparability":"StatedRequirementsDiffer""#),
            "{json}"
        );
        assert!(
            json.contains(&format!(r#""baseline_only":["{baseline_pin}"]"#)),
            "{json}"
        );
        assert!(
            json.contains(&format!(r#""candidate_only":["{candidate_pin}"]"#)),
            "{json}"
        );
    }

    #[test]
    fn a_first_run_report_says_first_run_whatever_the_code_was_relaxed_to() {
        let candidate = score(&["search"], &[], None, &passing());
        let report = compare_scorecards(&candidate, None);
        for (allow, code) in [(false, "3"), (true, "0")] {
            let outcome = Outcome::Compared {
                report,
                candidate: candidate.clone(),
                baseline: None,
                allow_first_run: allow,
            };
            let json = json(&outcome);
            assert!(json.contains(r#""status":"FirstRun""#), "{json}");
            assert!(json.contains(r#""outcome":"FirstRun""#), "{json}");
            assert!(json.contains(&format!(r#""code":{code}"#)), "{json}");
            assert!(json.contains(r#""baseline_passed_checks":null"#), "{json}");
        }
    }

    #[test]
    fn every_report_opens_with_the_same_four_fields() {
        let scorecard = score(&["search"], &[], None, &passing());
        let report = compare_scorecards(&scorecard, None);
        let outcomes = [
            Outcome::Helped { requested: true },
            Outcome::Pinned {
                pin: scorecard.cases()[0].pin_id(),
                case: scorecard.cases()[0].case_id(),
            },
            Outcome::Demoted {
                pin: scorecard.cases()[0].pin_id(),
            },
            Outcome::Listed {
                pins: Vec::new(),
                prod_only: true,
            },
            Outcome::Scored {
                scorecard: scorecard.clone(),
                saved: None,
            },
            Outcome::Compared {
                report,
                candidate: scorecard,
                baseline: None,
                allow_first_run: false,
            },
        ];
        for outcome in &outcomes {
            let json = json(outcome);
            assert!(
                json.starts_with(&format!(
                    r#"{{"format":"hertz-report-v1","command":"{}","status":"#,
                    outcome.command()
                )),
                "{json}"
            );
            assert!(json.contains(r#""code":"#), "{json}");
            assert!(json.ends_with('}'), "{json}");
        }
    }

    #[test]
    fn an_explanation_is_written_for_a_closed_gate_and_withheld_for_an_open_one() {
        let failing_card = score(&["report"], &[], None, &failing());
        let passing_card = score(&["search"], &[], None, &passing());
        for (outcome, expect_text) in [
            (
                Outcome::Scored {
                    scorecard: failing_card,
                    saved: None,
                },
                true,
            ),
            (
                Outcome::Scored {
                    scorecard: passing_card,
                    saved: None,
                },
                false,
            ),
        ] {
            let mut err = Vec::new();
            outcome.explain(None, outcome.status(), &mut err).unwrap();
            assert_eq!(!err.is_empty(), expect_text, "{}", outcome.command());
        }
    }

    #[test]
    fn the_usage_text_names_the_re_baseline_path_and_promises_no_agent() {
        assert!(super::USAGE.contains("hertz score --run baseline.run --save baseline"));
        assert!(super::USAGE.contains("never runs an agent and never calls a model"));
        assert!(super::USAGE.contains("--allow-first-run"));
    }
}
