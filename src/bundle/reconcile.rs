//! Preregistered sample accounting, per-attempt `tool_call_id` pairing, and
//! sequence/drop/gap reconciliation for `hertz-eval-bundle-v1`.

use super::{
    projection::verify_attempt_projection,
    schema::{
        BundleError, BundleErrorCode, BundlePolicy, BundleStatus, ErrorLocator, EventKind,
        EventRecord, ExpectedState, IncompleteFinding, LabelsSet, PreregisteredSample,
        PreregisteredSet, RunRecord, SampleKey, VerifyReport, EVIDENCE_DISCLAIMER, FORMAT_VERSION,
    },
    state::{
        attempt_locator, check_policy_gaps, evaluate_attempt_verdict, requires_run_end,
        requires_run_start, resolve_host_status, validate_resume_chains, AttemptVerdict,
        HostStatus,
    },
};
use std::collections::{BTreeMap, BTreeSet};

struct RunIndex {
    by_attempt_id: BTreeMap<String, usize>,
    by_sample: BTreeMap<SampleKey, Vec<usize>>,
}

pub(crate) fn reconcile(
    preregistered: &PreregisteredSet,
    labels: &LabelsSet,
    policy: &BundlePolicy,
    runs: &[RunRecord],
    events: &[EventRecord],
) -> VerifyReport {
    let mut errors = Vec::new();
    let expected_map = index_preregistered(preregistered, &mut errors);
    let run_index = index_runs(runs, &expected_map, &mut errors);
    if errors.is_empty() {
        validate_resume_chains(runs, &run_index.by_attempt_id, &mut errors);
    }
    let routed_events = route_events(events, &expected_map, runs, &run_index, &mut errors);

    if !errors.is_empty() {
        return invalid_report(expected_map.len(), 0, errors);
    }

    let mut attempt_verdicts = Vec::with_capacity(runs.len());
    let mut findings = Vec::new();
    for (idx, run) in runs.iter().enumerate() {
        let expected_state = labels.expected_state_for(&run.sample_key);
        let is_single_attempt = run_index
            .by_sample
            .get(&run.sample_key)
            .map_or(0, Vec::len)
            == 1
            && run.predecessor_attempt_id.is_none();
        let verdict = reconcile_attempt(
            AttemptInput {
                line: idx + 1,
                run,
                expected_state,
                is_single_attempt,
            },
            policy,
            &routed_events[idx],
            &mut errors,
            &mut findings,
        );
        attempt_verdicts.push(verdict);
    }

    if !errors.is_empty() {
        return invalid_report(expected_map.len(), 0, errors);
    }

    let expected = expected_map.len();
    let mut actual = 0;
    let mut missing = Vec::new();
    let mut pending = Vec::new();

    for key in expected_map.keys() {
        let Some(run_indices) = run_index.by_sample.get(key) else {
            missing.push(key.clone());
            continue;
        };

        let mut has_completed = false;
        let mut has_pending = false;
        let mut has_incomplete = false;
        for &run_idx in run_indices {
            match attempt_verdicts[run_idx] {
                AttemptVerdict::Complete => has_completed = true,
                AttemptVerdict::Pending => has_pending = true,
                AttemptVerdict::Incomplete => has_incomplete = true,
            }
        }

        if has_completed && !has_incomplete {
            actual += 1;
        } else if has_pending && !has_incomplete && !has_completed {
            pending.push(key.clone());
        } else if !has_incomplete && !has_completed && !has_pending {
            let mut loc = ErrorLocator::file("runs.jsonl").with_sample_key(key.clone());
            if let Some(&first_idx) = run_indices.first() {
                loc = loc.with_line(first_idx + 1);
                if let Some(aid) = &runs[first_idx].attempt_id {
                    loc = loc.with_attempt_id(aid.clone());
                }
            }
            findings.push(IncompleteFinding::new(
                "no_completed_attempt",
                loc,
                format!("sample `{key}` has no completed attempt"),
            ));
        }
    }

    let mut reasons = Vec::new();
    if !missing.is_empty() {
        reasons.push(format!(
            "{} expected sample(s) missing from runs.jsonl",
            missing.len()
        ));
    }
    if !pending.is_empty() {
        reasons.push(format!("{} expected sample(s) still pending", pending.len()));
    }
    for finding in &findings {
        reasons.push(finding.format_reason());
    }

    let status = if missing.is_empty() && pending.is_empty() && findings.is_empty() {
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
        findings,
        errors: Vec::new(),
        disclaimer: EVIDENCE_DISCLAIMER.to_owned(),
    }
}

pub(crate) fn invalid_report(
    expected: usize,
    actual: usize,
    errors: Vec<BundleError>,
) -> VerifyReport {
    let reasons = errors.iter().map(BundleError::format_reason).collect();
    VerifyReport {
        format: FORMAT_VERSION.to_owned(),
        status: BundleStatus::Invalid,
        expected,
        actual,
        missing: Vec::new(),
        pending: Vec::new(),
        reasons,
        findings: Vec::new(),
        errors,
        disclaimer: EVIDENCE_DISCLAIMER.to_owned(),
    }
}

fn index_preregistered<'a>(
    preregistered: &'a PreregisteredSet,
    errors: &mut Vec<BundleError>,
) -> BTreeMap<SampleKey, &'a PreregisteredSample> {
    let mut expected_map = BTreeMap::new();
    if preregistered.expected_samples.is_empty() {
        errors.push(BundleError::new(
            BundleErrorCode::SchemaViolation,
            ErrorLocator::file("preregistered.json").with_field("expected_samples"),
            "preregistered.json expected_samples must not be empty",
        ));
        return expected_map;
    }

    for sample in &preregistered.expected_samples {
        if expected_map
            .insert(sample.sample_key.clone(), sample)
            .is_some()
        {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("preregistered.json")
                    .with_field("expected_samples")
                    .with_sample_key(sample.sample_key.clone()),
                format!(
                    "duplicate expected sample `{}` in preregistered.json",
                    sample.sample_key
                ),
            ));
        }
    }
    expected_map
}

fn index_runs(
    runs: &[RunRecord],
    expected_map: &BTreeMap<SampleKey, &PreregisteredSample>,
    errors: &mut Vec<BundleError>,
) -> RunIndex {
    let mut by_attempt_id = BTreeMap::new();
    let mut by_sample: BTreeMap<SampleKey, Vec<usize>> = BTreeMap::new();
    let mut without_attempt_id = BTreeSet::new();

    for (idx, run) in runs.iter().enumerate() {
        let line = idx + 1;
        let Some(spec) = expected_map.get(&run.sample_key) else {
            let mut loc = ErrorLocator::file("runs.jsonl")
                .with_line(line)
                .with_sample_key(run.sample_key.clone());
            if let Some(aid) = &run.attempt_id {
                loc = loc.with_attempt_id(aid.clone());
            }
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                loc,
                format!("unexpected sample `{}` in runs.jsonl", run.sample_key),
            ));
            continue;
        };

        if run.task_id != spec.task_id || run.pin_id != spec.pin_id {
            let field = if run.task_id != spec.task_id {
                "task_id"
            } else {
                "pin_id"
            };
            let mut loc = ErrorLocator::file("runs.jsonl")
                .with_line(line)
                .with_field(field)
                .with_sample_key(run.sample_key.clone());
            if let Some(aid) = &run.attempt_id {
                loc = loc.with_attempt_id(aid.clone());
            }
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                loc,
                format!(
                    "sample `{}` {field} mismatch against preregistered.json",
                    run.sample_key
                ),
            ));
            continue;
        }

        match &run.attempt_id {
            Some(aid) => {
                if by_attempt_id.insert(aid.clone(), idx).is_some() {
                    errors.push(BundleError::new(
                        BundleErrorCode::SchemaViolation,
                        ErrorLocator::file("runs.jsonl")
                            .with_line(line)
                            .with_sample_key(run.sample_key.clone())
                            .with_attempt_id(aid.clone()),
                        format!("duplicate attempt_id `{aid}` in runs.jsonl"),
                    ));
                    continue;
                }
                if without_attempt_id.contains(&run.sample_key) {
                    errors.push(BundleError::new(
                        BundleErrorCode::SchemaViolation,
                        ErrorLocator::file("runs.jsonl")
                            .with_line(line)
                            .with_sample_key(run.sample_key.clone())
                            .with_attempt_id(aid.clone()),
                        format!(
                            "sample `{}` mixes runs with and without attempt_id",
                            run.sample_key
                        ),
                    ));
                    continue;
                }
            }
            None => {
                if !without_attempt_id.insert(run.sample_key.clone())
                    || by_sample.contains_key(&run.sample_key)
                {
                    errors.push(BundleError::new(
                        BundleErrorCode::SchemaViolation,
                        ErrorLocator::file("runs.jsonl")
                            .with_line(line)
                            .with_sample_key(run.sample_key.clone()),
                        format!(
                            "duplicate run record for sample `{}` without attempt_id",
                            run.sample_key
                        ),
                    ));
                    continue;
                }
            }
        }

        by_sample.entry(run.sample_key.clone()).or_default().push(idx);
    }

    RunIndex {
        by_attempt_id,
        by_sample,
    }
}

fn route_events<'a>(
    events: &'a [EventRecord],
    expected_map: &BTreeMap<SampleKey, &PreregisteredSample>,
    runs: &[RunRecord],
    run_index: &RunIndex,
    errors: &mut Vec<BundleError>,
) -> Vec<Vec<(usize, &'a EventRecord)>> {
    let mut per_run = vec![Vec::new(); runs.len()];

    for (idx, event) in events.iter().enumerate() {
        let line = idx + 1;
        if !expected_map.contains_key(&event.sample_key) {
            let mut loc = ErrorLocator::file("events.jsonl")
                .with_line(line)
                .with_sample_key(event.sample_key.clone());
            if let Some(aid) = &event.attempt_id {
                loc = loc.with_attempt_id(aid.clone());
            }
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                loc,
                format!("unexpected sample `{}` in events.jsonl", event.sample_key),
            ));
            continue;
        }

        if let Some(aid) = &event.attempt_id {
            let Some(&run_idx) = run_index.by_attempt_id.get(aid) else {
                errors.push(BundleError::new(
                    BundleErrorCode::SchemaViolation,
                    ErrorLocator::file("events.jsonl")
                        .with_line(line)
                        .with_sample_key(event.sample_key.clone())
                        .with_attempt_id(aid.clone()),
                    format!("dangling event reference: attempt_id `{aid}` not found in runs.jsonl"),
                ));
                continue;
            };
            if runs[run_idx].sample_key != event.sample_key {
                errors.push(BundleError::new(
                    BundleErrorCode::SchemaViolation,
                    ErrorLocator::file("events.jsonl")
                        .with_line(line)
                        .with_sample_key(event.sample_key.clone())
                        .with_attempt_id(aid.clone()),
                    format!(
                        "event sample_key `{}` does not match run sample_key `{}` for attempt `{aid}`",
                        event.sample_key, runs[run_idx].sample_key
                    ),
                ));
                continue;
            }
            per_run[run_idx].push((line, event));
        } else {
            let Some(run_indices) = run_index.by_sample.get(&event.sample_key) else {
                errors.push(BundleError::new(
                    BundleErrorCode::SchemaViolation,
                    ErrorLocator::file("events.jsonl")
                        .with_line(line)
                        .with_sample_key(event.sample_key.clone()),
                    format!(
                        "dangling event reference: no run record for sample `{}`",
                        event.sample_key
                    ),
                ));
                continue;
            };
            if run_indices.len() != 1 || runs[run_indices[0]].attempt_id.is_some() {
                errors.push(BundleError::new(
                    BundleErrorCode::SchemaViolation,
                    ErrorLocator::file("events.jsonl")
                        .with_line(line)
                        .with_field("attempt_id")
                        .with_sample_key(event.sample_key.clone()),
                    format!(
                        "event for sample `{}` is missing attempt_id",
                        event.sample_key
                    ),
                ));
                continue;
            }
            per_run[run_indices[0]].push((line, event));
        }
    }

    per_run
}

struct AttemptInput<'a> {
    line: usize,
    run: &'a RunRecord,
    expected_state: Option<ExpectedState>,
    is_single_attempt: bool,
}

fn reconcile_attempt(
    input: AttemptInput<'_>,
    policy: &BundlePolicy,
    attempt_events: &[(usize, &EventRecord)],
    errors: &mut Vec<BundleError>,
    findings: &mut Vec<IncompleteFinding>,
) -> AttemptVerdict {
    let AttemptInput {
        line: run_line,
        run,
        expected_state,
        is_single_attempt,
    } = input;
    let mut is_incomplete = false;

    if run.dropped_events > 0 {
        is_incomplete = true;
        findings.push(IncompleteFinding::new(
            "dropped_events",
            attempt_locator("runs.jsonl", Some(run_line), run).with_field("dropped_events"),
            format!(
                "attempt recorded {} dropped event(s)",
                run.dropped_events
            ),
        ));
    }

    for gap in &run.gaps {
        is_incomplete = true;
        findings.push(IncompleteFinding::new(
            "sequence_gap",
            attempt_locator("runs.jsonl", Some(run_line), run)
                .with_field("gaps")
                .with_seq(gap.from_seq),
            format!("attempt recorded explicit gap {}..={}", gap.from_seq, gap.to_seq),
        ));
    }

    let ordered_events = reconcile_sequence(run, attempt_events, errors, findings, &mut is_incomplete);
    let host_status = resolve_host_status(run, &ordered_events);
    reconcile_events_and_tools(
        run,
        host_status,
        &ordered_events,
        errors,
        findings,
        &mut is_incomplete,
    );
    check_policy_gaps(run_line, run, host_status, policy, findings, &mut is_incomplete);
    verify_attempt_projection(
        run_line,
        run,
        host_status,
        is_single_attempt,
        is_incomplete,
        &ordered_events,
        errors,
    );

    evaluate_attempt_verdict(
        run_line,
        run,
        host_status,
        expected_state,
        is_incomplete,
        findings,
    )
}

fn reconcile_sequence<'a>(
    run: &RunRecord,
    attempt_events: &[(usize, &'a EventRecord)],
    errors: &mut Vec<BundleError>,
    findings: &mut Vec<IncompleteFinding>,
    is_incomplete: &mut bool,
) -> Vec<(usize, &'a EventRecord)> {
    let has_any_seq = attempt_events.iter().any(|(_, ev)| ev.seq.is_some());
    let has_all_seq = attempt_events.iter().all(|(_, ev)| ev.seq.is_some());

    if has_any_seq && !has_all_seq {
        for &(line, ev) in attempt_events {
            if ev.seq.is_none() {
                errors.push(BundleError::new(
                    BundleErrorCode::SchemaViolation,
                    attempt_locator("events.jsonl", Some(line), run).with_field("seq"),
                    "event is missing `seq` in an attempt where other events specify `seq`",
                ));
            }
        }
        return attempt_events.to_vec();
    }

    if !has_any_seq {
        return attempt_events.to_vec();
    }

    let mut seen_seqs = BTreeSet::new();
    for &(line, ev) in attempt_events {
        let seq = ev.seq.expect("checked all events have seq");
        if !seen_seqs.insert(seq) {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                attempt_locator("events.jsonl", Some(line), run).with_seq(seq),
                format!("duplicate event seq `{seq}` in attempt"),
            ));
        }
    }

    let mut ordered = attempt_events.to_vec();
    ordered.sort_by_key(|&(line, ev)| (ev.seq.unwrap_or(0), line));

    if let Some(&(first_line, first_ev)) = ordered.first() {
        let first_seq = first_ev.seq.expect("checked all events have seq");
        if first_seq > 1 {
            *is_incomplete = true;
            findings.push(IncompleteFinding::new(
                "sequence_gap",
                attempt_locator("events.jsonl", Some(first_line), run).with_seq(first_seq),
                format!("event sequence starts at `{first_seq}` (expected 0 or 1)"),
            ));
        }
    }

    for pair in ordered.windows(2) {
        let prev_seq = pair[0].1.seq.expect("checked all events have seq");
        let (curr_line, curr_ev) = pair[1];
        let curr_seq = curr_ev.seq.expect("checked all events have seq");
        if curr_seq > prev_seq + 1 {
            *is_incomplete = true;
            findings.push(IncompleteFinding::new(
                "sequence_gap",
                attempt_locator("events.jsonl", Some(curr_line), run).with_seq(prev_seq + 1),
                format!(
                    "missing event sequence between `{prev_seq}` and `{curr_seq}`"
                ),
            ));
        }
    }

    ordered
}

fn reconcile_events_and_tools(
    run: &RunRecord,
    host_status: HostStatus,
    ordered_events: &[(usize, &EventRecord)],
    errors: &mut Vec<BundleError>,
    findings: &mut Vec<IncompleteFinding>,
    is_incomplete: &mut bool,
) {
    let mut run_start_count = 0usize;
    let mut run_end_count = 0usize;
    let mut started_calls: BTreeMap<String, (usize, Option<String>, Option<u64>)> = BTreeMap::new();
    let mut ended_calls: BTreeSet<String> = BTreeSet::new();
    let mut anon_started: Vec<(usize, Option<String>, Option<u64>)> = Vec::new();

    for &(line, ev) in ordered_events {
        match ev.event_type {
            EventKind::RunStart => {
                run_start_count += 1;
                if run_start_count > 1 {
                    let mut loc = attempt_locator("events.jsonl", Some(line), run);
                    if let Some(seq) = ev.seq {
                        loc = loc.with_seq(seq);
                    }
                    errors.push(BundleError::new(
                        BundleErrorCode::SchemaViolation,
                        loc,
                        "duplicate run_start event in attempt",
                    ));
                }
            }
            EventKind::RunEnd => {
                run_end_count += 1;
                if run_end_count > 1 {
                    let mut loc = attempt_locator("events.jsonl", Some(line), run);
                    if let Some(seq) = ev.seq {
                        loc = loc.with_seq(seq);
                    }
                    errors.push(BundleError::new(
                        BundleErrorCode::SchemaViolation,
                        loc,
                        "duplicate run_end event in attempt",
                    ));
                }
            }
            EventKind::ToolExecutionStart => {
                if let Some(call_id) = &ev.tool_call_id {
                    if started_calls.contains_key(call_id) || ended_calls.contains(call_id) {
                        let mut loc = attempt_locator("events.jsonl", Some(line), run)
                            .with_tool_call_id(call_id.clone());
                        if let Some(seq) = ev.seq {
                            loc = loc.with_seq(seq);
                        }
                        errors.push(BundleError::new(
                            BundleErrorCode::SchemaViolation,
                            loc,
                            format!("duplicate tool_execution_start for tool_call_id `{call_id}`"),
                        ));
                    } else {
                        started_calls.insert(call_id.clone(), (line, ev.tool.clone(), ev.seq));
                    }
                } else {
                    anon_started.push((line, ev.tool.clone(), ev.seq));
                }
            }
            EventKind::ToolExecutionEnd => {
                if let Some(call_id) = &ev.tool_call_id {
                    if ended_calls.contains(call_id) {
                        let mut loc = attempt_locator("events.jsonl", Some(line), run)
                            .with_tool_call_id(call_id.clone());
                        if let Some(seq) = ev.seq {
                            loc = loc.with_seq(seq);
                        }
                        errors.push(BundleError::new(
                            BundleErrorCode::SchemaViolation,
                            loc,
                            format!("duplicate tool_execution_end for tool_call_id `{call_id}`"),
                        ));
                    } else if let Some((_start_line, start_tool, _start_seq)) =
                        started_calls.remove(call_id)
                    {
                        if start_tool.is_some() && ev.tool.is_some() && start_tool != ev.tool {
                            let mut loc = attempt_locator("events.jsonl", Some(line), run)
                                .with_tool_call_id(call_id.clone())
                                .with_field("tool");
                            if let Some(seq) = ev.seq {
                                loc = loc.with_seq(seq);
                            }
                            errors.push(BundleError::new(
                                BundleErrorCode::SchemaViolation,
                                loc,
                                format!(
                                    "tool name mismatch for tool_call_id `{call_id}`"
                                ),
                            ));
                        }
                        ended_calls.insert(call_id.clone());
                    } else {
                        let mut loc = attempt_locator("events.jsonl", Some(line), run)
                            .with_tool_call_id(call_id.clone());
                        if let Some(seq) = ev.seq {
                            loc = loc.with_seq(seq);
                        }
                        errors.push(BundleError::new(
                            BundleErrorCode::SchemaViolation,
                            loc,
                            format!(
                                "orphan tool_execution_end without matching tool_execution_start for tool_call_id `{call_id}`"
                            ),
                        ));
                    }
                } else if let Some(pos) = anon_started
                    .iter()
                    .position(|(_, start_tool, _)| *start_tool == ev.tool)
                {
                    anon_started.remove(pos);
                } else {
                    let mut loc = attempt_locator("events.jsonl", Some(line), run);
                    if let Some(seq) = ev.seq {
                        loc = loc.with_seq(seq);
                    }
                    errors.push(BundleError::new(
                        BundleErrorCode::SchemaViolation,
                        loc,
                        "orphan tool_execution_end without matching tool_execution_start",
                    ));
                }
            }
            EventKind::RetryScheduled => {}
        }
    }

    for (call_id, (start_line, _tool, start_seq)) in started_calls {
        *is_incomplete = true;
        let mut loc = attempt_locator("events.jsonl", Some(start_line), run)
            .with_tool_call_id(call_id.clone());
        if let Some(seq) = start_seq {
            loc = loc.with_seq(seq);
        }
        findings.push(IncompleteFinding::new(
            "missing_tool_execution_end",
            loc,
            format!("missing tool_execution_end for tool_call_id `{call_id}`"),
        ));
    }

    for (start_line, _tool, start_seq) in anon_started {
        *is_incomplete = true;
        let mut loc = attempt_locator("events.jsonl", Some(start_line), run);
        if let Some(seq) = start_seq {
            loc = loc.with_seq(seq);
        }
        findings.push(IncompleteFinding::new(
            "missing_tool_execution_end",
            loc,
            "missing tool_execution_end for started tool execution",
        ));
    }

    if requires_run_start(host_status) && run_start_count == 0 {
        *is_incomplete = true;
        findings.push(IncompleteFinding::new(
            "missing_run_start",
            attempt_locator("events.jsonl", None, run),
            "attempt is missing run_start event",
        ));
    }
    if requires_run_end(host_status) && run_end_count == 0 {
        *is_incomplete = true;
        findings.push(IncompleteFinding::new(
            "missing_run_end",
            attempt_locator("events.jsonl", None, run),
            "attempt is missing run_end event",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::reconcile;
    use crate::bundle::schema::{
        BundlePolicy, BundleStatus, EventKind, EventRecord, LabelsSet, PreregisteredSample,
        PreregisteredSet, RunRecord, SampleKey, SeqGap,
    };

    fn rec(
        p: &PreregisteredSet,
        runs: &[RunRecord],
        events: &[EventRecord],
    ) -> crate::bundle::schema::VerifyReport {
        reconcile(p, &LabelsSet::default(), &BundlePolicy::default(), runs, events)
    }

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

    fn run(
        scen: &str,
        rep: &str,
        attempt: Option<&str>,
        task: &str,
        pin: &str,
        status: &str,
    ) -> RunRecord {
        RunRecord {
            sample_key: key(scen, rep),
            attempt_id: attempt.map(str::to_owned),
            task_id: task.to_owned(),
            pin_id: pin.to_owned(),
            status: status.to_owned(),
            duration_ms: Some(10),
            active_ms: None,
            approval_wait_ms: None,
            awaiting_approval: None,
            runtime_run_id: None,
            predecessor_attempt_id: None,
            resume_basis: None,
            committed_output: None,
            dropped_events: 0,
            gaps: Vec::new(),
            v1_projection: None,
            non_projectable_reason: None,
        }
    }

    fn event(
        sample: (&str, &str),
        attempt: Option<&str>,
        seq: Option<u64>,
        kind: EventKind,
        tool_call: Option<(&str, &str)>,
        status: Option<&str>,
    ) -> EventRecord {
        EventRecord {
            sample_key: key(sample.0, sample.1),
            attempt_id: attempt.map(str::to_owned),
            seq,
            event_type: kind,
            timestamp_ms: seq.unwrap_or(0) * 10,
            tool: tool_call.map(|(t, _)| t.to_owned()),
            tool_call_id: tool_call.map(|(_, id)| id.to_owned()),
            status: status.map(str::to_owned),
        }
    }

    #[test]
    fn empty_preregistered_set_is_invalid() {
        let p = prereg(vec![]);
        let report = rec(&p, &[], &[]);
        assert_eq!(report.status, BundleStatus::Invalid);
        assert!(report
            .reasons
            .iter()
            .any(|r| r.contains("expected_samples must not be empty")));
    }

    #[test]
    fn whole_batch_missing_is_incomplete() {
        let p = prereg(vec![
            ("s1", "r1", "t1", "p1"),
            ("s1", "r2", "t1", "p1"),
        ]);
        let report = rec(&p, &[], &[]);
        assert_eq!(report.status, BundleStatus::Incomplete);
        assert_eq!(report.expected, 2);
        assert_eq!(report.actual, 0);
        assert_eq!(report.missing, vec![key("s1", "r1"), key("s1", "r2")]);
    }

    #[test]
    fn same_scenario_different_repeats_are_tracked_independently() {
        let p = prereg(vec![
            ("s1", "r1", "t1", "p1"),
            ("s1", "r2", "t1", "p1"),
        ]);
        let runs = vec![run("s1", "r1", Some("a1"), "t1", "p1", "completed")];
        let events = vec![
            event(("s1", "r1"), Some("a1"), Some(1), EventKind::RunStart, None, None),
            event(("s1", "r1"), Some("a1"), Some(2), EventKind::RunEnd, None, None),
        ];
        let report = rec(&p, &runs, &events);
        assert_eq!(report.status, BundleStatus::Incomplete);
        assert_eq!(report.expected, 2);
        assert_eq!(report.actual, 1);
        assert_eq!(report.missing, vec![key("s1", "r2")]);
    }

    #[test]
    fn multi_attempt_deduplicates_actual_count_per_sample_key() {
        let p = prereg(vec![("s1", "r1", "t1", "p1")]);
        let runs = vec![
            run("s1", "r1", Some("a1"), "t1", "p1", "failed"),
            run("s1", "r1", Some("a2"), "t1", "p1", "completed"),
        ];
        let events = vec![
            event(("s1", "r1"), Some("a1"), Some(1), EventKind::RunStart, None, None),
            event(("s1", "r1"), Some("a1"), Some(2), EventKind::RetryScheduled, None, None),
            event(("s1", "r1"), Some("a1"), Some(3), EventKind::RunEnd, None, None),
            event(("s1", "r1"), Some("a2"), Some(1), EventKind::RunStart, None, None),
            event(("s1", "r1"), Some("a2"), Some(2), EventKind::RunEnd, None, None),
        ];
        let report = rec(&p, &runs, &events);
        assert_eq!(report.status, BundleStatus::Complete, "{:?}", report.reasons);
        assert_eq!(report.expected, 1);
        assert_eq!(report.actual, 1);
    }

    #[test]
    fn rejects_task_to_sample_mismatch_and_dangling_event_ref() {
        let p = prereg(vec![("s1", "r1", "t1", "p1")]);
        let bad_task_runs = vec![run("s1", "r1", Some("a1"), "t-wrong", "p1", "completed")];
        let r1 = rec(&p, &bad_task_runs, &[]);
        assert_eq!(r1.status, BundleStatus::Invalid);
        assert!(r1.errors.iter().any(|e| {
            e.locator.sample_key == Some(key("s1", "r1"))
                && e.locator.attempt_id.as_deref() == Some("a1")
                && e.locator.field.as_deref() == Some("task_id")
        }));

        let ok_runs = vec![run("s1", "r1", Some("a1"), "t1", "p1", "completed")];
        let dangling_events = vec![event(
            ("s1", "r1"),
            Some("a-missing"),
            Some(1),
            EventKind::RunStart,
            None,
            None,
        )];
        let r2 = rec(&p, &ok_runs, &dangling_events);
        assert_eq!(r2.status, BundleStatus::Invalid);
        assert!(r2.errors.iter().any(|e| {
            e.locator.sample_key == Some(key("s1", "r1"))
                && e.locator.attempt_id.as_deref() == Some("a-missing")
                && e.message.contains("dangling")
        }));
    }

    #[test]
    fn interleaved_tools_and_tool_error_with_retry_is_complete() {
        let p = prereg(vec![("s1", "r1", "t1", "p1")]);
        let runs = vec![run("s1", "r1", Some("a1"), "t1", "p1", "completed")];
        let events = vec![
            event(("s1", "r1"), Some("a1"), Some(1), EventKind::RunStart, None, None),
            event(("s1", "r1"), Some("a1"), Some(2), EventKind::ToolExecutionStart, Some(("search", "c1")), None),
            event(("s1", "r1"), Some("a1"), Some(3), EventKind::ToolExecutionStart, Some(("fetch", "c2")), None),
            event(("s1", "r1"), Some("a1"), Some(4), EventKind::ToolExecutionEnd, Some(("fetch", "c2")), Some("error")),
            event(("s1", "r1"), Some("a1"), Some(5), EventKind::RetryScheduled, None, None),
            event(("s1", "r1"), Some("a1"), Some(6), EventKind::ToolExecutionEnd, Some(("search", "c1")), Some("ok")),
            event(("s1", "r1"), Some("a1"), Some(7), EventKind::RunEnd, None, None),
        ];
        let report = rec(&p, &runs, &events);
        assert_eq!(report.status, BundleStatus::Complete, "{:?}", report.reasons);
        assert_eq!(report.actual, 1);
    }

    #[test]
    fn missing_tool_end_and_explicit_gaps_are_incomplete_with_locators() {
        let p = prereg(vec![("s1", "r1", "t1", "p1")]);
        let mut r = run("s1", "r1", Some("a1"), "t1", "p1", "completed");
        r.dropped_events = 1;
        r.gaps.push(SeqGap {
            from_seq: 3,
            to_seq: 3,
        });
        let events = vec![
            event(("s1", "r1"), Some("a1"), Some(1), EventKind::RunStart, None, None),
            event(("s1", "r1"), Some("a1"), Some(2), EventKind::ToolExecutionStart, Some(("search", "c1")), None),
            event(("s1", "r1"), Some("a1"), Some(4), EventKind::RunEnd, None, None),
        ];
        let report = rec(&p, &[r], &events);
        assert_eq!(report.status, BundleStatus::Incomplete);
        assert!(report.findings.iter().any(|f| {
            f.kind == "missing_tool_execution_end"
                && f.locator.sample_key == Some(key("s1", "r1"))
                && f.locator.attempt_id.as_deref() == Some("a1")
                && f.locator.tool_call_id.as_deref() == Some("c1")
        }));
        assert!(report.findings.iter().any(|f| f.kind == "dropped_events"));
        assert!(report.findings.iter().any(|f| f.kind == "sequence_gap"));
    }

    #[test]
    fn invalid_precedence_over_incomplete_on_duplicate_seq_or_orphan_tool_end() {
        let p = prereg(vec![
            ("s1", "r1", "t1", "p1"),
            ("s1", "r2", "t1", "p1"),
        ]);
        let runs = vec![run("s1", "r1", Some("a1"), "t1", "p1", "completed")];
        // r2 is missing (incomplete), but r1 has duplicate seq (invalid) -> invalid wins
        let events = vec![
            event(("s1", "r1"), Some("a1"), Some(1), EventKind::RunStart, None, None),
            event(("s1", "r1"), Some("a1"), Some(1), EventKind::ToolExecutionEnd, Some(("search", "c-orphan")), Some("ok")),
            event(("s1", "r1"), Some("a1"), Some(2), EventKind::RunEnd, None, None),
        ];
        let report = rec(&p, &runs, &events);
        assert_eq!(report.status, BundleStatus::Invalid);
        assert!(report.errors.iter().any(|e| e.locator.seq == Some(1)));
        assert!(report
            .errors
            .iter()
            .any(|e| e.locator.tool_call_id.as_deref() == Some("c-orphan")));
    }
}
