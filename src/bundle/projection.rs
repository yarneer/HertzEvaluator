//! Lossless `hertz-run-v1` projection reconstruction and verification.
//!
//! # Identity Separation
//!
//! Three distinct identifier kinds appear in `hertz-eval-bundle-v1` and must
//! never be conflated:
//! - `runtime_run_id`: an opaque host execution identifier (e.g. `"rt-1"`),
//!   used only to correlate resumed attempts within a bundle.
//! - Manifest SHA-256 digests: raw 64-hex digests over artifact file bytes.
//! - Content-addressed [`RunId`]: `run-v1-sha256:<hex>` computed from the
//!   frozen `hertz-evaluator.run.v1` canonical encoding of
//!   `(output, tools, steps, elapsed)`.

use super::{
    fs::{read_regular_file, validate_relative_path},
    json::{parse_bytes, parse_jsonl_bytes, Value},
    schema::{
        BundleError, BundleErrorCode, BundleManifest, ErrorLocator, EventKind, EventRecord,
        PinsSet, PreregisteredSet, RunRecord, SampleKey,
    },
    state::{attempt_locator, resolve_host_status, HostStatus},
};
use crate::{PinId, RecordedRun, RunId};
use std::{fmt, path::Path, str::FromStr, time::Duration};

const V1_HEADER: &str = "hertz-run-v1";

/// Why a bundle attempt cannot be losslessly projected onto `hertz-run-v1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NonProjectableReason {
    IncompleteEvidence,
    NonCompletedStatus(HostStatus),
    CrossAttemptResume,
    MissingActiveDuration,
    MissingCommittedOutput,
    TrailingCarriageReturn,
    MissingToolName,
    InvalidToolName,
}

impl fmt::Display for NonProjectableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncompleteEvidence => f.write_str("attempt has incomplete evidence"),
            Self::NonCompletedStatus(status) => {
                write!(f, "attempt status `{status:?}` is not completed")
            }
            Self::CrossAttemptResume => {
                f.write_str("cross-attempt resume chain requires multi-attempt merge")
            }
            Self::MissingActiveDuration => f.write_str("attempt is missing active_ms"),
            Self::MissingCommittedOutput => f.write_str("attempt is missing committed_output"),
            Self::TrailingCarriageReturn => {
                f.write_str("committed_output contains a trailing `\\r` stripped by str::lines()")
            }
            Self::MissingToolName => {
                f.write_str("tool_execution_start event is missing tool name")
            }
            Self::InvalidToolName => f.write_str("tool name contains `\\n` or `\\r`"),
        }
    }
}

/// Result of attempting to reconstruct a `RecordedRun` from bundle evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProjectionOutcome {
    Projectable(RecordedRun),
    NonProjectable(NonProjectableReason),
}

/// Error returned when extracting a projectable sample for offline scoring.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExtractRunError {
    SampleNotFound(SampleKey),
    PinMismatch(String),
    NonProjectable(String),
    Bundle(BundleError),
}

impl fmt::Display for ExtractRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SampleNotFound(key) => {
                write!(f, "sample `{key}` not found in preregistered.json")
            }
            Self::PinMismatch(msg) | Self::NonProjectable(msg) => f.write_str(msg),
            Self::Bundle(err) => f.write_str(&err.format_reason()),
        }
    }
}

/// Decodes `hertz-run-v1` text into a [`RecordedRun`] using the frozen v1 rules.
pub fn decode_v1_run(text: &str) -> Result<RecordedRun, String> {
    let mut lines = text.lines();
    match lines.next() {
        Some(V1_HEADER) => {}
        Some(other) => return Err(format!("line 1 must be `{V1_HEADER}`, found `{other}`")),
        None => return Err(format!("the input is empty: line 1 must be `{V1_HEADER}`")),
    }

    let mut output: Option<String> = None;
    let mut tools = Vec::new();
    let mut steps = Vec::new();
    let mut elapsed_ms: Option<u64> = None;

    for (number, line) in lines.enumerate().map(|(index, line)| (index + 2, line)) {
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {number}: `{line}` is not `key=value`"));
        };
        match key {
            "output" => match &mut output {
                Some(existing) => {
                    existing.push('\n');
                    existing.push_str(value);
                }
                None => output = Some(value.to_owned()),
            },
            "tool" => tools.push(value.to_owned()),
            "step" => steps.push(value.to_owned()),
            "elapsed_ms" => {
                if elapsed_ms.is_some() {
                    return Err(format!("line {number}: elapsed_ms appears more than once"));
                }
                elapsed_ms = Some(value.parse().map_err(|error| {
                    format!(
                        "line {number}: elapsed_ms `{value}` is not a count of milliseconds: {error}"
                    )
                })?);
            }
            unknown => {
                return Err(format!(
                    "line {number}: unknown key `{unknown}` in {V1_HEADER}"
                ))
            }
        }
    }

    let output = output.ok_or_else(|| {
        "no output= line. A run with an empty transcript is written `output=`".to_owned()
    })?;
    let elapsed_ms =
        elapsed_ms.ok_or_else(|| "no elapsed_ms= line: a run has an elapsed time".to_owned())?;

    Ok(RecordedRun::new(
        output,
        tools,
        steps,
        Duration::from_millis(elapsed_ms),
    ))
}

/// Encodes a [`RecordedRun`] into `hertz-run-v1` text.
pub fn encode_v1_run(run: &RecordedRun) -> String {
    let mut out = String::from(V1_HEADER);
    out.push('\n');
    for line in run.output().split('\n') {
        out.push_str("output=");
        out.push_str(line);
        out.push('\n');
    }
    for tool in run.tools() {
        out.push_str("tool=");
        out.push_str(tool);
        out.push('\n');
    }
    for step in run.trajectory() {
        out.push_str("step=");
        out.push_str(step);
        out.push('\n');
    }
    out.push_str(&format!("elapsed_ms={}\n", run.elapsed().as_millis()));
    out
}

/// Returns `true` if any `\n`-delimited line ends with `\r`, which `str::lines()`
/// would strip when decoding `hertz-run-v1`.
fn has_trailing_cr(output: &str) -> bool {
    output.split('\n').any(|line| line.ends_with('\r'))
}

/// Reconstructs a [`RecordedRun`] from a single attempt's record and ordered events.
pub fn reconstruct_recorded_run(
    run: &RunRecord,
    host_status: HostStatus,
    is_single_attempt: bool,
    is_incomplete: bool,
    ordered_events: &[(usize, &EventRecord)],
) -> ProjectionOutcome {
    if is_incomplete {
        return ProjectionOutcome::NonProjectable(NonProjectableReason::IncompleteEvidence);
    }
    if host_status != HostStatus::Completed {
        return ProjectionOutcome::NonProjectable(NonProjectableReason::NonCompletedStatus(
            host_status,
        ));
    }
    if !is_single_attempt || run.predecessor_attempt_id.is_some() {
        return ProjectionOutcome::NonProjectable(NonProjectableReason::CrossAttemptResume);
    }
    let Some(active_ms) = run.active_ms else {
        return ProjectionOutcome::NonProjectable(NonProjectableReason::MissingActiveDuration);
    };
    let Some(output) = &run.committed_output else {
        return ProjectionOutcome::NonProjectable(NonProjectableReason::MissingCommittedOutput);
    };
    if has_trailing_cr(output) {
        return ProjectionOutcome::NonProjectable(NonProjectableReason::TrailingCarriageReturn);
    }

    let mut tools = Vec::new();
    let mut steps = Vec::with_capacity(ordered_events.len());
    for &(_, ev) in ordered_events {
        steps.push(ev.event_type.as_str().to_owned());
        if ev.event_type == EventKind::ToolExecutionStart {
            let Some(tool) = &ev.tool else {
                return ProjectionOutcome::NonProjectable(NonProjectableReason::MissingToolName);
            };
            if tool.contains('\n') || tool.contains('\r') {
                return ProjectionOutcome::NonProjectable(NonProjectableReason::InvalidToolName);
            }
            tools.push(tool.clone());
        }
    }

    ProjectionOutcome::Projectable(RecordedRun::new(
        output.clone(),
        tools,
        steps,
        Duration::from_millis(active_ms),
    ))
}

/// Verifies `v1_projection` consistency against reconstructed run evidence.
pub(crate) fn verify_attempt_projection(
    run_line: usize,
    run: &RunRecord,
    host_status: HostStatus,
    is_single_attempt: bool,
    is_incomplete: bool,
    ordered_events: &[(usize, &EventRecord)],
    errors: &mut Vec<BundleError>,
) {
    let Some(proj) = &run.v1_projection else {
        return;
    };

    // Preserve backward compatibility with e1-01 fixtures that predate
    // committed_output, active_ms, run_bytes, and run_id.
    let is_legacy_e1_01 = run.committed_output.is_none()
        && proj.run_bytes.is_none()
        && proj.run_id.is_none()
        && run.non_projectable_reason.is_none()
        && host_status == HostStatus::Completed
        && is_single_attempt
        && !is_incomplete;
    if is_legacy_e1_01 {
        return;
    }

    if run.non_projectable_reason.is_some() {
        errors.push(BundleError::new(
            BundleErrorCode::SchemaViolation,
            attempt_locator("runs.jsonl", Some(run_line), run).with_field("v1_projection"),
            "v1_projection must not be present when non_projectable_reason is set",
        ));
        return;
    }

    let reconstructed = match reconstruct_recorded_run(
        run,
        host_status,
        is_single_attempt,
        is_incomplete,
        ordered_events,
    ) {
        ProjectionOutcome::Projectable(rec) => rec,
        ProjectionOutcome::NonProjectable(reason) => {
            errors.push(BundleError::new(
                BundleErrorCode::SchemaViolation,
                attempt_locator("runs.jsonl", Some(run_line), run).with_field("v1_projection"),
                format!("v1_projection present for non-projectable run: {reason}"),
            ));
            return;
        }
    };

    if proj.output != reconstructed.output() {
        errors.push(BundleError::new(
            BundleErrorCode::SchemaViolation,
            attempt_locator("runs.jsonl", Some(run_line), run)
                .with_field("v1_projection.output"),
            "v1_projection.output disagrees with committed_output",
        ));
    }
    if proj.tools != reconstructed.tools() {
        errors.push(BundleError::new(
            BundleErrorCode::SchemaViolation,
            attempt_locator("runs.jsonl", Some(run_line), run).with_field("v1_projection.tools"),
            "v1_projection.tools disagrees with tool_execution_start events",
        ));
    }
    if proj.steps != reconstructed.trajectory() {
        errors.push(BundleError::new(
            BundleErrorCode::SchemaViolation,
            attempt_locator("runs.jsonl", Some(run_line), run).with_field("v1_projection.steps"),
            "v1_projection.steps disagrees with recorded event trajectory",
        ));
    }
    if proj.elapsed_ms != reconstructed.elapsed().as_millis() as u64 {
        errors.push(BundleError::new(
            BundleErrorCode::SchemaViolation,
            attempt_locator("runs.jsonl", Some(run_line), run)
                .with_field("v1_projection.elapsed_ms"),
            "v1_projection.elapsed_ms disagrees with active_ms",
        ));
    }

    if let Some(raw_bytes) = &proj.run_bytes {
        match decode_v1_run(raw_bytes) {
            Ok(decoded) => {
                if decoded != reconstructed || decoded.id() != reconstructed.id() {
                    errors.push(BundleError::new(
                        BundleErrorCode::SchemaViolation,
                        attempt_locator("runs.jsonl", Some(run_line), run)
                            .with_field("v1_projection.run_bytes"),
                        "v1_projection.run_bytes decodes to a different RecordedRun than reconstructed",
                    ));
                }
            }
            Err(err) => {
                errors.push(BundleError::new(
                    BundleErrorCode::SchemaViolation,
                    attempt_locator("runs.jsonl", Some(run_line), run)
                        .with_field("v1_projection.run_bytes"),
                    format!("invalid v1_projection.run_bytes: {err}"),
                ));
            }
        }
    }

    if let Some(rid_str) = &proj.run_id {
        match RunId::from_str(rid_str) {
            Ok(parsed_rid) => {
                if parsed_rid != reconstructed.id() {
                    errors.push(BundleError::new(
                        BundleErrorCode::DigestMismatch,
                        attempt_locator("runs.jsonl", Some(run_line), run)
                            .with_field("v1_projection.run_id"),
                        format!(
                            "v1_projection.run_id mismatch: expected {}, got {parsed_rid}",
                            reconstructed.id()
                        ),
                    ));
                }
            }
            Err(err) => {
                errors.push(BundleError::new(
                    BundleErrorCode::SchemaViolation,
                    attempt_locator("runs.jsonl", Some(run_line), run)
                        .with_field("v1_projection.run_id"),
                    format!("invalid v1_projection.run_id `{rid_str}`: {err}"),
                ));
            }
        }
    }
}

/// Extracts a projectable [`RecordedRun`] and scene-bound [`PinId`] from a
/// verified `Complete` bundle for offline single-case scoring.
pub fn extract_projectable_sample(
    bundle_dir: &Path,
    materials_dir: &Path,
    sample_key: &SampleKey,
) -> Result<(RecordedRun, PinId), ExtractRunError> {
    let manifest_val = read_json(bundle_dir, Path::new("manifest.json"), "manifest.json")?;
    let manifest = BundleManifest::from_value(&manifest_val).map_err(|e| {
        ExtractRunError::Bundle(BundleError::new(
            BundleErrorCode::SchemaViolation,
            ErrorLocator::file("manifest.json"),
            e.message,
        ))
    })?;

    let prereg_rel = validate_relative_path(&manifest.preregistered_ref)
        .map_err(ExtractRunError::Bundle)?;
    let prereg_val = read_json(materials_dir, &prereg_rel, &manifest.preregistered_ref)?;
    let prereg = PreregisteredSet::from_value(&prereg_val).map_err(|e| {
        ExtractRunError::Bundle(BundleError::new(
            BundleErrorCode::SchemaViolation,
            ErrorLocator::file(&manifest.preregistered_ref),
            e.message,
        ))
    })?;

    let spec = prereg
        .expected_samples
        .iter()
        .find(|s| &s.sample_key == sample_key)
        .ok_or_else(|| ExtractRunError::SampleNotFound(sample_key.clone()))?;

    let pins_val = read_json(materials_dir, Path::new("pins.json"), "pins.json")?;
    let pins = PinsSet::from_value(&pins_val).map_err(|e| {
        ExtractRunError::Bundle(BundleError::new(
            BundleErrorCode::SchemaViolation,
            ErrorLocator::file("pins.json"),
            e.message,
        ))
    })?;

    if !pins.pin_ids.contains(&spec.pin_id) {
        return Err(ExtractRunError::PinMismatch(format!(
            "sample `{sample_key}` pin `{}` is not bound in materials/pins.json",
            spec.pin_id
        )));
    }

    let pin_id = PinId::from_str(&spec.pin_id).map_err(|e| {
        ExtractRunError::PinMismatch(format!(
            "sample `{sample_key}` has invalid pin_id `{}`: {e}",
            spec.pin_id
        ))
    })?;

    let run_values = read_jsonl(bundle_dir, Path::new("runs.jsonl"), "runs.jsonl")?;
    let mut sample_runs = Vec::new();
    for (idx, val) in run_values.iter().enumerate() {
        let rec = RunRecord::from_value(val, &format!("runs.jsonl[{}]", idx + 1)).map_err(|e| {
            ExtractRunError::Bundle(BundleError::new(
                BundleErrorCode::SchemaViolation,
                ErrorLocator::file("runs.jsonl").with_line(idx + 1),
                e.message,
            ))
        })?;
        if &rec.sample_key == sample_key {
            sample_runs.push(rec);
        }
    }

    if sample_runs.len() != 1 {
        return Err(ExtractRunError::NonProjectable(format!(
            "sample `{sample_key}` has {} attempts and cannot be projected to hertz-run-v1",
            sample_runs.len()
        )));
    }
    let run = &sample_runs[0];

    let event_values = read_jsonl(bundle_dir, Path::new("events.jsonl"), "events.jsonl")?;
    let mut events = Vec::new();
    for (idx, val) in event_values.iter().enumerate() {
        let ev =
            EventRecord::from_value(val, &format!("events.jsonl[{}]", idx + 1)).map_err(|e| {
                ExtractRunError::Bundle(BundleError::new(
                    BundleErrorCode::SchemaViolation,
                    ErrorLocator::file("events.jsonl").with_line(idx + 1),
                    e.message,
                ))
            })?;
        if &ev.sample_key == sample_key && ev.attempt_id == run.attempt_id {
            events.push((idx + 1, ev));
        }
    }
    events.sort_by_key(|(line, ev)| (ev.seq.unwrap_or(0), *line));
    let ordered_refs: Vec<(usize, &EventRecord)> =
        events.iter().map(|(line, ev)| (*line, ev)).collect();

    let host_status = resolve_host_status(run, &ordered_refs);
    match reconstruct_recorded_run(run, host_status, true, false, &ordered_refs) {
        ProjectionOutcome::Projectable(recorded) => Ok((recorded, pin_id)),
        ProjectionOutcome::NonProjectable(reason) => {
            let detail = match &run.non_projectable_reason {
                Some(explicit) => format!("{reason} ({explicit})"),
                None => reason.to_string(),
            };
            Err(ExtractRunError::NonProjectable(format!(
                "sample `{sample_key}` is not projectable to hertz-run-v1: {detail}"
            )))
        }
    }
}

fn read_json(root: &Path, rel: &Path, label: &str) -> Result<Value, ExtractRunError> {
    let bytes = read_regular_file(root, rel, label).map_err(ExtractRunError::Bundle)?;
    parse_bytes(&bytes).map_err(|err| {
        ExtractRunError::Bundle(BundleError::new(
            BundleErrorCode::MalformedJson,
            ErrorLocator::file(label),
            err.message,
        ))
    })
}

fn read_jsonl(root: &Path, rel: &Path, label: &str) -> Result<Vec<Value>, ExtractRunError> {
    let bytes = read_regular_file(root, rel, label).map_err(ExtractRunError::Bundle)?;
    parse_jsonl_bytes(&bytes).map_err(|err| {
        ExtractRunError::Bundle(BundleError::new(
            BundleErrorCode::MalformedJson,
            ErrorLocator::file(label),
            err.message,
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::{
        decode_v1_run, encode_v1_run, reconstruct_recorded_run, verify_attempt_projection,
        NonProjectableReason, ProjectionOutcome,
    };
    use crate::{
        bundle::{
            schema::{EventKind, EventRecord, OptionalV1Projection, RunRecord, SampleKey},
            state::HostStatus,
        },
        RecordedRun,
    };
    use std::time::Duration;

    fn sample_key() -> SampleKey {
        SampleKey {
            scenario_id: "scen-1".to_owned(),
            repeat_id: "repeat-1".to_owned(),
        }
    }

    fn base_run(output: Option<&str>, active_ms: Option<u64>) -> RunRecord {
        RunRecord {
            sample_key: sample_key(),
            attempt_id: Some("att-1".to_owned()),
            task_id: "task-1".to_owned(),
            pin_id: "pin-1".to_owned(),
            status: "completed".to_owned(),
            duration_ms: active_ms,
            active_ms,
            approval_wait_ms: None,
            awaiting_approval: None,
            runtime_run_id: Some("rt-exec-1".to_owned()),
            predecessor_attempt_id: None,
            resume_basis: None,
            committed_output: output.map(str::to_owned),
            dropped_events: 0,
            gaps: Vec::new(),
            v1_projection: None,
            non_projectable_reason: None,
        }
    }

    fn ev(seq: u64, kind: EventKind, tool: Option<&str>) -> EventRecord {
        EventRecord {
            sample_key: sample_key(),
            attempt_id: Some("att-1".to_owned()),
            seq: Some(seq),
            event_type: kind,
            timestamp_ms: seq * 10,
            tool: tool.map(str::to_owned),
            tool_call_id: None,
            status: None,
        }
    }

    #[test]
    fn projectable_multiline_and_explicit_empty_output_round_trip() {
        for text in ["", "line one\nline two", "a=b\n\nc"] {
            let run = base_run(Some(text), Some(42));
            let events = [
                ev(0, EventKind::RunStart, None),
                ev(1, EventKind::ToolExecutionStart, Some("search")),
                ev(2, EventKind::ToolExecutionEnd, Some("search")),
                ev(3, EventKind::RunEnd, None),
            ];
            let ordered: Vec<_> = events.iter().enumerate().map(|(i, e)| (i + 1, e)).collect();

            let ProjectionOutcome::Projectable(rec) =
                reconstruct_recorded_run(&run, HostStatus::Completed, true, false, &ordered)
            else {
                panic!("expected projectable");
            };
            assert_eq!(rec.output(), text);
            assert_eq!(rec.tools(), &["search"]);
            assert_eq!(
                rec.trajectory(),
                &[
                    "run_start",
                    "tool_execution_start",
                    "tool_execution_end",
                    "run_end"
                ]
            );
            assert_eq!(rec.elapsed(), Duration::from_millis(42));

            let encoded = encode_v1_run(&rec);
            let decoded = decode_v1_run(&encoded).unwrap();
            assert_eq!(decoded, rec);
            assert_eq!(decoded.id(), rec.id());
        }
    }

    #[test]
    fn trailing_cr_is_non_projectable() {
        for text in ["hello\r\nworld", "hello\r"] {
            let run = base_run(Some(text), Some(10));
            let outcome =
                reconstruct_recorded_run(&run, HostStatus::Completed, true, false, &[]);
            assert_eq!(
                outcome,
                ProjectionOutcome::NonProjectable(NonProjectableReason::TrailingCarriageReturn)
            );
        }
    }

    #[test]
    fn unknown_active_duration_is_non_projectable() {
        let mut run = base_run(Some("ok"), None);
        run.duration_ms = Some(99);
        assert_eq!(
            reconstruct_recorded_run(&run, HostStatus::Completed, true, false, &[]),
            ProjectionOutcome::NonProjectable(NonProjectableReason::MissingActiveDuration)
        );
    }

    #[test]
    fn non_completed_status_and_cross_attempt_resume_are_non_projectable() {
        for status in [
            HostStatus::AwaitingApproval,
            HostStatus::Suspended,
            HostStatus::Aborted,
            HostStatus::Failed,
            HostStatus::Pending,
        ] {
            let run = base_run(Some("ok"), Some(10));
            assert_eq!(
                reconstruct_recorded_run(&run, status, true, false, &[]),
                ProjectionOutcome::NonProjectable(NonProjectableReason::NonCompletedStatus(status))
            );
        }

        let mut resumed = base_run(Some("ok"), Some(10));
        resumed.predecessor_attempt_id = Some("att-0".to_owned());
        assert_eq!(
            reconstruct_recorded_run(&resumed, HostStatus::Completed, false, false, &[]),
            ProjectionOutcome::NonProjectable(NonProjectableReason::CrossAttemptResume)
        );
    }

    #[test]
    fn tampered_run_id_or_output_fails_verification() {
        let expected = RecordedRun::new(
            "ok",
            ["search"],
            ["run_start", "tool_execution_start", "tool_execution_end", "run_end"],
            Duration::from_millis(42),
        );
        let events = [
            ev(0, EventKind::RunStart, None),
            ev(1, EventKind::ToolExecutionStart, Some("search")),
            ev(2, EventKind::ToolExecutionEnd, Some("search")),
            ev(3, EventKind::RunEnd, None),
        ];
        let ordered: Vec<_> = events.iter().enumerate().map(|(i, e)| (i + 1, e)).collect();

        let mut run = base_run(Some("ok"), Some(42));
        run.v1_projection = Some(OptionalV1Projection {
            output: "ok".to_owned(),
            tools: vec!["search".to_owned()],
            steps: vec![
                "run_start".to_owned(),
                "tool_execution_start".to_owned(),
                "tool_execution_end".to_owned(),
                "run_end".to_owned(),
            ],
            elapsed_ms: 42,
            run_bytes: Some(encode_v1_run(&expected)),
            run_id: Some(
                "run-v1-sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .to_owned(),
            ),
        });
        let mut errors = Vec::new();
        verify_attempt_projection(1, &run, HostStatus::Completed, true, false, &ordered, &mut errors);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].format_reason().contains("v1_projection.run_id"));
    }
}
