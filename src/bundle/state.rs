//! Terminal & checkpoint state machine, cross-attempt resume chain
//! validation, and duration/output gap rules for `hertz-eval-bundle-v1`.

use super::schema::{
    BundleError, BundleErrorCode, BundlePolicy, ErrorLocator, EventKind, EventRecord,
    ExpectedState, IncompleteFinding, RunRecord, SampleKey,
};
use std::collections::{BTreeMap, BTreeSet};

/// Host execution status for a single attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostStatus {
    Completed,
    AwaitingApproval,
    Suspended,
    Aborted,
    Failed,
    Pending,
}

impl HostStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "completed" => Some(Self::Completed),
            "awaiting_approval" => Some(Self::AwaitingApproval),
            "suspended" => Some(Self::Suspended),
            "aborted" => Some(Self::Aborted),
            "failed" => Some(Self::Failed),
            "pending" => Some(Self::Pending),
            _ => None,
        }
    }
}

/// Per-attempt completeness verdict after state-machine and policy evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptVerdict {
    Complete,
    Pending,
    Incomplete,
}

/// Resolves the effective host status for an attempt.
///
/// Credible approval-wait evidence (`status: "awaiting_approval"` or
/// `awaiting_approval: true`) prevents an `aborted` `run_end` event (or `aborted`
/// host status) from overwriting `AwaitingApproval`.
pub(crate) fn resolve_host_status(
    run: &RunRecord,
    attempt_events: &[(usize, &EventRecord)],
) -> HostStatus {
    let base = HostStatus::parse(&run.status).unwrap_or(HostStatus::Failed);
    let has_aborted_end = attempt_events.iter().any(|(_, ev)| {
        ev.event_type == EventKind::RunEnd && ev.status.as_deref() == Some("aborted")
    });
    if run.awaiting_approval == Some(true)
        && matches!(base, HostStatus::AwaitingApproval | HostStatus::Aborted)
    {
        return HostStatus::AwaitingApproval;
    }
    if base == HostStatus::AwaitingApproval && has_aborted_end {
        return HostStatus::AwaitingApproval;
    }
    base
}

/// Whether `run_start` is required for `status`.
pub(crate) const fn requires_run_start(status: HostStatus) -> bool {
    !matches!(status, HostStatus::Pending)
}

/// Whether `run_end` is required for `status`.
///
/// `Pending`, `Suspended`, and `AwaitingApproval` are non-terminal states and
/// may omit `run_end`.
pub(crate) const fn requires_run_end(status: HostStatus) -> bool {
    matches!(
        status,
        HostStatus::Completed | HostStatus::Aborted | HostStatus::Failed
    )
}

pub(crate) fn attempt_locator(path: &str, line: Option<usize>, run: &RunRecord) -> ErrorLocator {
    let mut loc = ErrorLocator::file(path).with_sample_key(run.sample_key.clone());
    if let Some(l) = line {
        loc = loc.with_line(l);
    }
    if let Some(aid) = &run.attempt_id {
        loc = loc.with_attempt_id(aid.clone());
    }
    loc
}

/// Validates cross-attempt resume chains and shared `runtime_run_id` invariants.
pub(crate) fn validate_resume_chains(
    runs: &[RunRecord],
    by_attempt_id: &BTreeMap<String, usize>,
    errors: &mut Vec<BundleError>,
) {
    let mut runtime_owners: BTreeMap<&str, (&SampleKey, &str)> = BTreeMap::new();

    for (idx, run) in runs.iter().enumerate() {
        let line = idx + 1;

        if let Some(rid) = run.runtime_run_id.as_deref() {
            match runtime_owners.get(rid) {
                Some(&(owner_sample, owner_task)) => {
                    if owner_sample != &run.sample_key || owner_task != run.task_id {
                        errors.push(BundleError::new(
                            BundleErrorCode::SchemaViolation,
                            attempt_locator("runs.jsonl", Some(line), run)
                                .with_field("runtime_run_id"),
                            format!(
                                "contradictory runtime_run_id `{rid}` shared across different sample or task"
                            ),
                        ));
                    }
                }
                None => {
                    runtime_owners.insert(rid, (&run.sample_key, &run.task_id));
                }
            }
        }

        if run.predecessor_attempt_id.is_none() && run.resume_basis.is_some() {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                attempt_locator("runs.jsonl", Some(line), run).with_field("resume_basis"),
                "resume_basis specified without predecessor_attempt_id",
            ));
        }

        let Some(pred_id) = run.predecessor_attempt_id.as_deref() else {
            continue;
        };

        if run.attempt_id.is_none() {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                attempt_locator("runs.jsonl", Some(line), run).with_field("attempt_id"),
                "resumed attempt with predecessor_attempt_id must specify attempt_id",
            ));
        }

        if run.resume_basis.is_none() {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                attempt_locator("runs.jsonl", Some(line), run).with_field("resume_basis"),
                "resumed attempt with predecessor_attempt_id is missing resume_basis",
            ));
        }

        let Some(&pred_idx) = by_attempt_id.get(pred_id) else {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                attempt_locator("runs.jsonl", Some(line), run)
                    .with_field("predecessor_attempt_id"),
                format!("missing predecessor_attempt_id `{pred_id}` in runs.jsonl"),
            ));
            continue;
        };

        let pred = &runs[pred_idx];
        if pred.sample_key != run.sample_key || pred.task_id != run.task_id {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                attempt_locator("runs.jsonl", Some(line), run)
                    .with_field("predecessor_attempt_id"),
                format!(
                    "predecessor_attempt_id `{pred_id}` belongs to a different sample_key or task_id"
                ),
            ));
        }

        if let (Some(curr_rid), Some(pred_rid)) =
            (run.runtime_run_id.as_deref(), pred.runtime_run_id.as_deref())
        {
            if curr_rid != pred_rid {
                errors.push(BundleError::new(
                    BundleErrorCode::SchemaViolation,
                    attempt_locator("runs.jsonl", Some(line), run).with_field("runtime_run_id"),
                    format!(
                        "contradictory runtime_run_id `{curr_rid}` vs predecessor `{pred_rid}`"
                    ),
                ));
            }
        }
    }

    // Detect cycles in predecessor_attempt_id links.
    let mut cycle_reported = BTreeSet::new();
    for (idx, run) in runs.iter().enumerate() {
        if run.predecessor_attempt_id.is_none() {
            continue;
        }
        let mut visited = BTreeSet::new();
        let mut curr = idx;
        while visited.insert(curr) {
            let Some(pred_id) = runs[curr].predecessor_attempt_id.as_deref() else {
                break;
            };
            let Some(&next_idx) = by_attempt_id.get(pred_id) else {
                break;
            };
            if visited.contains(&next_idx) {
                if cycle_reported.insert(curr) {
                    errors.push(BundleError::new(
                        BundleErrorCode::SchemaViolation,
                        attempt_locator("runs.jsonl", Some(curr + 1), &runs[curr])
                            .with_field("predecessor_attempt_id"),
                        format!("cycle detected in predecessor_attempt_id chain at `{pred_id}`"),
                    ));
                }
                break;
            }
            curr = next_idx;
        }
    }
}

/// Checks policy-mandated duration and final-output presence rules.
pub(crate) fn check_policy_gaps(
    run_line: usize,
    run: &RunRecord,
    host_status: HostStatus,
    policy: &BundlePolicy,
    findings: &mut Vec<IncompleteFinding>,
    is_incomplete: &mut bool,
) {
    if policy.require_active_duration
        && host_status != HostStatus::Pending
        && run.active_ms.or(run.duration_ms).is_none()
    {
        *is_incomplete = true;
        findings.push(IncompleteFinding::new(
            "missing_active_duration",
            attempt_locator("runs.jsonl", Some(run_line), run).with_field("active_ms"),
            "attempt is missing active duration (active_ms or duration_ms)",
        ));
    }

    if policy.require_final_output
        && host_status == HostStatus::Completed
        && run.committed_output.is_none()
    {
        *is_incomplete = true;
        findings.push(IncompleteFinding::new(
            "missing_final_output",
            attempt_locator("runs.jsonl", Some(run_line), run).with_field("committed_output"),
            "completed attempt is missing committed_output",
        ));
    }
}

/// Evaluates an attempt's [`HostStatus`] against its expected state label.
pub(crate) fn evaluate_attempt_verdict(
    run_line: usize,
    run: &RunRecord,
    host_status: HostStatus,
    expected: Option<ExpectedState>,
    is_incomplete: bool,
    findings: &mut Vec<IncompleteFinding>,
) -> AttemptVerdict {
    if is_incomplete {
        return AttemptVerdict::Incomplete;
    }

    match (host_status, expected) {
        (HostStatus::Pending, _) => AttemptVerdict::Pending,
        (HostStatus::Suspended, Some(ExpectedState::Suspended)) => AttemptVerdict::Complete,
        (HostStatus::Suspended, _) => AttemptVerdict::Pending,
        (HostStatus::AwaitingApproval, Some(ExpectedState::AwaitingApproval)) => {
            AttemptVerdict::Complete
        }
        (HostStatus::AwaitingApproval, _) => AttemptVerdict::Pending,
        (
            HostStatus::Completed | HostStatus::Aborted | HostStatus::Failed,
            Some(ExpectedState::AwaitingApproval),
        ) => {
            findings.push(IncompleteFinding::new(
                "checkpoint_mismatch",
                attempt_locator("runs.jsonl", Some(run_line), run).with_field("status"),
                "expected awaiting_approval checkpoint, but attempt reached terminal state",
            ));
            AttemptVerdict::Incomplete
        }
        (
            HostStatus::Completed | HostStatus::Aborted | HostStatus::Failed,
            Some(ExpectedState::Suspended),
        ) => {
            findings.push(IncompleteFinding::new(
                "checkpoint_mismatch",
                attempt_locator("runs.jsonl", Some(run_line), run).with_field("status"),
                "expected suspended checkpoint, but attempt reached terminal state",
            ));
            AttemptVerdict::Incomplete
        }
        (HostStatus::Completed | HostStatus::Aborted | HostStatus::Failed, _) => {
            AttemptVerdict::Complete
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::bundle::{
        reconcile::reconcile,
        schema::{
            BundlePolicy, BundleStatus, EventKind, EventRecord, LabelsSet, PreregisteredSample,
            PreregisteredSet, RunRecord, SampleKey,
        },
    };
    use std::collections::BTreeMap;

    fn key(scenario: &str, repeat: &str) -> SampleKey {
        SampleKey {
            scenario_id: scenario.to_owned(),
            repeat_id: repeat.to_owned(),
        }
    }

    fn prereg(items: Vec<(&str, &str, &str, &str)>) -> PreregisteredSet {
        PreregisteredSet {
            input_snapshot_id: "snap-1".to_owned(),
            expected_samples: items
                .into_iter()
                .map(|(scen, rep, task, pin)| PreregisteredSample {
                    sample_key: key(scen, rep),
                    task_id: task.to_owned(),
                    pin_id: pin.to_owned(),
                })
                .collect(),
        }
    }

    fn base_run(scen: &str, rep: &str, attempt: &str, task: &str, status: &str) -> RunRecord {
        RunRecord {
            sample_key: key(scen, rep),
            attempt_id: Some(attempt.to_owned()),
            task_id: task.to_owned(),
            pin_id: "pin-1".to_owned(),
            status: status.to_owned(),
            duration_ms: Some(10),
            active_ms: Some(10),
            approval_wait_ms: None,
            awaiting_approval: None,
            runtime_run_id: None,
            predecessor_attempt_id: None,
            resume_basis: None,
            committed_output: Some("ok".to_owned()),
            dropped_events: 0,
            gaps: Vec::new(),
            v1_projection: None,
            non_projectable_reason: None,
        }
    }

    fn ev(
        scen: &str,
        rep: &str,
        attempt: &str,
        seq: u64,
        kind: EventKind,
        status: Option<&str>,
    ) -> EventRecord {
        EventRecord {
            sample_key: key(scen, rep),
            attempt_id: Some(attempt.to_owned()),
            seq: Some(seq),
            event_type: kind,
            timestamp_ms: seq * 10,
            tool: None,
            tool_call_id: None,
            status: status.map(str::to_owned),
        }
    }

    fn labels(pairs: &[(&str, &str)]) -> LabelsSet {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert((*k).to_owned(), (*v).to_owned());
        }
        LabelsSet { labels: map }
    }

    fn strict_policy() -> BundlePolicy {
        BundlePolicy {
            policy_id: Some("strict".to_owned()),
            offline_only: true,
            require_active_duration: true,
            require_final_output: true,
        }
    }

    #[test]
    fn aborted_and_failed_with_complete_evidence_yield_complete() {
        let p = prereg(vec![
            ("s1", "r1", "t1", "pin-1"),
            ("s2", "r1", "t2", "pin-1"),
        ]);
        let mut r1 = base_run("s1", "r1", "a1", "t1", "aborted");
        r1.committed_output = None;
        let mut r2 = base_run("s2", "r1", "a2", "t2", "failed");
        r2.committed_output = None;
        let events = vec![
            ev("s1", "r1", "a1", 1, EventKind::RunStart, None),
            ev("s1", "r1", "a1", 2, EventKind::RunEnd, Some("aborted")),
            ev("s2", "r1", "a2", 1, EventKind::RunStart, None),
            ev("s2", "r1", "a2", 2, EventKind::RunEnd, Some("failed")),
        ];
        let report = reconcile(
            &p,
            &LabelsSet::default(),
            &strict_policy(),
            &[r1, r2],
            &events,
        );
        assert_eq!(report.status, BundleStatus::Complete, "{:?}", report.reasons);
        assert_eq!(report.expected, 2);
        assert_eq!(report.actual, 2);
    }

    #[test]
    fn credible_approval_wait_is_not_overwritten_by_aborted_end_event() {
        let p = prereg(vec![("s1", "r1", "t1", "pin-1")]);
        let mut r = base_run("s1", "r1", "a1", "t1", "awaiting_approval");
        r.awaiting_approval = Some(true);
        r.approval_wait_ms = Some(500);
        let events = vec![
            ev("s1", "r1", "a1", 1, EventKind::RunStart, None),
            ev("s1", "r1", "a1", 2, EventKind::RunEnd, Some("aborted")),
        ];

        let ok_report = reconcile(
            &p,
            &labels(&[("s1", "awaiting_approval")]),
            &strict_policy(),
            &[r.clone()],
            &events,
        );
        assert_eq!(
            ok_report.status,
            BundleStatus::Complete,
            "{:?}",
            ok_report.reasons
        );
        assert_eq!(ok_report.actual, 1);

        let pending_report = reconcile(
            &p,
            &labels(&[("s1", "completed")]),
            &strict_policy(),
            &[r],
            &events,
        );
        assert_eq!(pending_report.status, BundleStatus::Incomplete);
        assert_eq!(pending_report.pending, vec![key("s1", "r1")]);
        assert_eq!(pending_report.actual, 0);
    }

    #[test]
    fn empty_committed_text_is_valid_while_missing_final_output_is_incomplete() {
        let p = prereg(vec![("s1", "r1", "t1", "pin-1")]);
        let events = vec![
            ev("s1", "r1", "a1", 1, EventKind::RunStart, None),
            ev("s1", "r1", "a1", 2, EventKind::RunEnd, Some("completed")),
        ];

        let mut empty_out = base_run("s1", "r1", "a1", "t1", "completed");
        empty_out.committed_output = Some(String::new());
        let ok = reconcile(
            &p,
            &LabelsSet::default(),
            &strict_policy(),
            &[empty_out],
            &events,
        );
        assert_eq!(ok.status, BundleStatus::Complete, "{:?}", ok.reasons);

        let mut missing_out = base_run("s1", "r1", "a1", "t1", "completed");
        missing_out.committed_output = None;
        let inc = reconcile(
            &p,
            &LabelsSet::default(),
            &strict_policy(),
            &[missing_out],
            &events,
        );
        assert_eq!(inc.status, BundleStatus::Incomplete);
        assert!(inc
            .findings
            .iter()
            .any(|f| f.kind == "missing_final_output"
                && f.locator.field.as_deref() == Some("committed_output")));
    }

    #[test]
    fn zero_active_duration_is_valid_while_unknown_duration_is_incomplete() {
        let p = prereg(vec![("s1", "r1", "t1", "pin-1")]);
        let events = vec![
            ev("s1", "r1", "a1", 1, EventKind::RunStart, None),
            ev("s1", "r1", "a1", 2, EventKind::RunEnd, Some("completed")),
        ];

        let mut zero_dur = base_run("s1", "r1", "a1", "t1", "completed");
        zero_dur.active_ms = Some(0);
        zero_dur.duration_ms = None;
        let ok = reconcile(
            &p,
            &LabelsSet::default(),
            &strict_policy(),
            &[zero_dur],
            &events,
        );
        assert_eq!(ok.status, BundleStatus::Complete, "{:?}", ok.reasons);

        let mut unknown_dur = base_run("s1", "r1", "a1", "t1", "completed");
        unknown_dur.active_ms = None;
        unknown_dur.duration_ms = None;
        unknown_dur.approval_wait_ms = Some(900);
        let inc = reconcile(
            &p,
            &LabelsSet::default(),
            &strict_policy(),
            &[unknown_dur],
            &events,
        );
        assert_eq!(inc.status, BundleStatus::Incomplete);
        assert!(inc
            .findings
            .iter()
            .any(|f| f.kind == "missing_active_duration"
                && f.locator.field.as_deref() == Some("active_ms")));
    }

    #[test]
    fn cross_task_resume_and_cycle_are_invalid() {
        let p = prereg(vec![
            ("s1", "r1", "t1", "pin-1"),
            ("s2", "r1", "t2", "pin-1"),
        ]);
        let a1 = base_run("s1", "r1", "a1", "t1", "suspended");
        let mut a2 = base_run("s2", "r1", "a2", "t2", "completed");
        a2.predecessor_attempt_id = Some("a1".to_owned());
        a2.resume_basis = Some("checkpoint".to_owned());

        let cross_task = reconcile(
            &p,
            &LabelsSet::default(),
            &BundlePolicy::default(),
            &[a1, a2],
            &[],
        );
        assert_eq!(cross_task.status, BundleStatus::Invalid);
        assert!(cross_task
            .errors
            .iter()
            .any(|e| e.locator.field.as_deref() == Some("predecessor_attempt_id")));

        let p_cycle = prereg(vec![("s1", "r1", "t1", "pin-1")]);
        let mut c1 = base_run("s1", "r1", "a1", "t1", "suspended");
        c1.predecessor_attempt_id = Some("a2".to_owned());
        c1.resume_basis = Some("checkpoint".to_owned());
        let mut c2 = base_run("s1", "r1", "a2", "t1", "completed");
        c2.predecessor_attempt_id = Some("a1".to_owned());
        c2.resume_basis = Some("checkpoint".to_owned());
        let cyclic = reconcile(
            &p_cycle,
            &LabelsSet::default(),
            &BundlePolicy::default(),
            &[c1, c2],
            &[],
        );
        assert_eq!(cyclic.status, BundleStatus::Invalid);
        assert!(cyclic
            .reasons
            .iter()
            .any(|r| r.contains("cycle detected")));
    }
}
