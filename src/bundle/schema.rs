//! Typed domain model and strict decoders for `hertz-eval-bundle-v1`.

use super::json::Value;
use std::{collections::BTreeMap, fmt};

/// Frozen bundle format identifier for version 1.
pub const FORMAT_VERSION: &str = "hertz-eval-bundle-v1";

/// Explicit disclaimer included in every [`VerifyReport`].
pub const EVIDENCE_DISCLAIMER: &str = "Bundle verification checks evidence completeness and structural integrity only; it is not a business pass verdict.";

/// Stable error classification for `invalid` bundle verification reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleErrorCode {
    PathTraversal,
    SymlinkRejected,
    NonRegularFile,
    UndeclaredFile,
    MissingFile,
    DuplicateManifestEntry,
    DigestMismatch,
    LengthMismatch,
    InvalidUtf8,
    MalformedJson,
    DuplicateJsonKey,
    UnknownField,
    SchemaViolation,
}

impl BundleErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PathTraversal => "path_traversal",
            Self::SymlinkRejected => "symlink_rejected",
            Self::NonRegularFile => "non_regular_file",
            Self::UndeclaredFile => "undeclared_file",
            Self::MissingFile => "missing_file",
            Self::DuplicateManifestEntry => "duplicate_manifest_entry",
            Self::DigestMismatch => "digest_mismatch",
            Self::LengthMismatch => "length_mismatch",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::MalformedJson => "malformed_json",
            Self::DuplicateJsonKey => "duplicate_json_key",
            Self::UnknownField => "unknown_field",
            Self::SchemaViolation => "schema_violation",
        }
    }
}

/// Structural locator for a bundle verification error or finding (never contains raw payloads).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErrorLocator {
    pub path: String,
    pub line: Option<usize>,
    pub field: Option<String>,
    pub sample_key: Option<SampleKey>,
    pub attempt_id: Option<String>,
    pub tool_call_id: Option<String>,
    pub seq: Option<u64>,
}

impl ErrorLocator {
    pub fn file(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            line: None,
            field: None,
            sample_key: None,
            attempt_id: None,
            tool_call_id: None,
            seq: None,
        }
    }

    pub fn with_line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    pub fn with_sample_key(mut self, sample_key: SampleKey) -> Self {
        self.sample_key = Some(sample_key);
        self
    }

    pub fn with_attempt_id(mut self, attempt_id: impl Into<String>) -> Self {
        self.attempt_id = Some(attempt_id.into());
        self
    }

    pub fn with_tool_call_id(mut self, tool_call_id: impl Into<String>) -> Self {
        self.tool_call_id = Some(tool_call_id.into());
        self
    }

    pub fn with_seq(mut self, seq: u64) -> Self {
        self.seq = Some(seq);
        self
    }
}

impl fmt::Display for ErrorLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path)?;
        if let Some(line) = self.line {
            write!(f, ":{line}")?;
        }
        if let Some(field) = &self.field {
            write!(f, " ({field})")?;
        }
        if let Some(sample_key) = &self.sample_key {
            write!(f, " sample={sample_key}")?;
        }
        if let Some(attempt_id) = &self.attempt_id {
            write!(f, " attempt={attempt_id}")?;
        }
        if let Some(tool_call_id) = &self.tool_call_id {
            write!(f, " tool_call={tool_call_id}")?;
        }
        if let Some(seq) = self.seq {
            write!(f, " seq={seq}")?;
        }
        Ok(())
    }
}

/// Structured finding for an `incomplete` bundle verification report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncompleteFinding {
    pub kind: String,
    pub locator: ErrorLocator,
    pub message: String,
}

impl IncompleteFinding {
    pub fn new(
        kind: impl Into<String>,
        locator: ErrorLocator,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            locator,
            message: message.into(),
        }
    }

    pub fn format_reason(&self) -> String {
        format!("[{}] {}: {}", self.kind, self.locator, self.message)
    }
}

/// Structured bundle verification failure without sensitive payload echo.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundleError {
    pub code: BundleErrorCode,
    pub locator: Box<ErrorLocator>,
    pub message: String,
}

impl BundleError {
    pub fn new(code: BundleErrorCode, locator: ErrorLocator, message: impl Into<String>) -> Self {
        Self {
            code,
            locator: Box::new(locator),
            message: message.into(),
        }
    }

    pub fn format_reason(&self) -> String {
        format!("[{}] {}: {}", self.code.as_str(), self.locator, self.message)
    }
}

/// Classification of a schema validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchemaErrorKind {
    UnknownField,
    Violation,
}

/// Error returned when a parsed JSON value violates the `hertz-eval-bundle-v1` schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchemaError {
    pub kind: SchemaErrorKind,
    pub field: Option<String>,
    pub message: String,
}

impl SchemaError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            kind: SchemaErrorKind::Violation,
            field: None,
            message: message.into(),
        }
    }

    pub(crate) fn unknown_field(field: impl Into<String>, ctx: &str) -> Self {
        let field = field.into();
        Self {
            kind: SchemaErrorKind::UnknownField,
            field: Some(field.clone()),
            message: format!("{ctx} contains unknown field `{field}`"),
        }
    }
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SchemaError {}

/// Unique key identifying one sample execution within an experiment.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SampleKey {
    pub scenario_id: String,
    pub repeat_id: String,
}

impl SampleKey {
    pub fn from_value(value: &Value, ctx: &str) -> Result<Self, SchemaError> {
        let obj = req_object(value, ctx)?;
        reject_unknown_fields(obj, &["scenario_id", "repeat_id"], ctx)?;
        Ok(Self {
            scenario_id: req_nonempty_str(obj, "scenario_id", ctx)?,
            repeat_id: req_nonempty_str(obj, "repeat_id", ctx)?,
        })
    }
}

impl fmt::Display for SampleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.scenario_id, self.repeat_id)
    }
}

/// Deployment state of an optional model-backed capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CapabilityState {
    Disabled,
    Enabled {
        deployment: String,
        service_id: String,
        model: String,
        adapter_version: String,
    },
}

impl CapabilityState {
    pub fn from_value(value: &Value, ctx: &str) -> Result<Self, SchemaError> {
        let obj = req_object(value, ctx)?;
        let enabled = req_bool(obj, "enabled", ctx)?;
        if !enabled {
            reject_unknown_fields(obj, &["enabled"], ctx)?;
            return Ok(Self::Disabled);
        }
        reject_unknown_fields(
            obj,
            &[
                "enabled",
                "deployment",
                "service_id",
                "model",
                "adapter_version",
            ],
            ctx,
        )?;
        let deployment = req_nonempty_str(obj, "deployment", ctx)?;
        if !matches!(deployment.as_str(), "local" | "cloud" | "hybrid") {
            return Err(SchemaError::new(format!(
                "{ctx}.deployment must be one of `local`, `cloud`, `hybrid`, got `{deployment}`"
            )));
        }
        Ok(Self::Enabled {
            deployment,
            service_id: req_nonempty_str(obj, "service_id", ctx)?,
            model: req_nonempty_str(obj, "model", ctx)?,
            adapter_version: req_nonempty_str(obj, "adapter_version", ctx)?,
        })
    }
}

/// Declared model-backed capabilities for a bundle run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityDecl {
    pub embedding: CapabilityState,
    pub decision: CapabilityState,
}

impl CapabilityDecl {
    pub fn from_value(value: &Value) -> Result<Self, SchemaError> {
        let obj = req_object(value, "capabilities")?;
        reject_unknown_fields(obj, &["embedding", "decision"], "capabilities")?;
        let embedding = obj
            .get("embedding")
            .ok_or_else(|| SchemaError::new("capabilities missing `embedding`"))?;
        let decision = obj
            .get("decision")
            .ok_or_else(|| SchemaError::new("capabilities missing `decision`"))?;
        Ok(Self {
            embedding: CapabilityState::from_value(embedding, "capabilities.embedding")?,
            decision: CapabilityState::from_value(decision, "capabilities.decision")?,
        })
    }
}

/// Integrity entry for a single bundle artifact in `manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestFile {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

impl ManifestFile {
    pub fn from_value(value: &Value, ctx: &str) -> Result<Self, SchemaError> {
        let obj = req_object(value, ctx)?;
        reject_unknown_fields(obj, &["path", "bytes", "sha256"], ctx)?;
        let path = req_nonempty_str(obj, "path", ctx)?;
        let bytes = req_u64(obj, "bytes", ctx)?;
        let sha256 = req_sha256(obj, "sha256", ctx)?;
        Ok(Self {
            path,
            bytes,
            sha256,
        })
    }
}

/// Top-level `manifest.json` contract for `hertz-eval-bundle-v1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundleManifest {
    pub format: String,
    pub experiment_id: String,
    pub preregistered_ref: String,
    pub preregistered_sha256: String,
    pub config_id: String,
    pub env_id: String,
    pub files: Vec<ManifestFile>,
}

impl BundleManifest {
    pub fn from_value(value: &Value) -> Result<Self, SchemaError> {
        let obj = req_object(value, "manifest")?;
        reject_unknown_fields(
            obj,
            &[
                "format",
                "experiment_id",
                "preregistered_ref",
                "preregistered_sha256",
                "config_id",
                "env_id",
                "files",
            ],
            "manifest",
        )?;
        let format = req_nonempty_str(obj, "format", "manifest")?;
        let experiment_id = req_nonempty_str(obj, "experiment_id", "manifest")?;
        let preregistered_ref = req_nonempty_str(obj, "preregistered_ref", "manifest")?;
        let preregistered_sha256 = req_sha256(obj, "preregistered_sha256", "manifest")?;
        let config_id = req_nonempty_str(obj, "config_id", "manifest")?;
        let env_id = req_nonempty_str(obj, "env_id", "manifest")?;
        let files_arr = req_array(obj, "files", "manifest")?;
        let mut files = Vec::with_capacity(files_arr.len());
        for (idx, item) in files_arr.iter().enumerate() {
            files.push(ManifestFile::from_value(
                item,
                &format!("manifest.files[{idx}]"),
            )?);
        }
        Ok(Self {
            format,
            experiment_id,
            preregistered_ref,
            preregistered_sha256,
            config_id,
            env_id,
            files,
        })
    }
}

/// One preregistered sample expectation in `materials/preregistered.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreregisteredSample {
    pub sample_key: SampleKey,
    pub task_id: String,
    pub pin_id: String,
}

impl PreregisteredSample {
    pub fn from_value(value: &Value, ctx: &str) -> Result<Self, SchemaError> {
        let obj = req_object(value, ctx)?;
        reject_unknown_fields(obj, &["sample_key", "task_id", "pin_id"], ctx)?;
        let key_val = obj
            .get("sample_key")
            .ok_or_else(|| SchemaError::new(format!("{ctx} missing `sample_key`")))?;
        Ok(Self {
            sample_key: SampleKey::from_value(key_val, &format!("{ctx}.sample_key"))?,
            task_id: req_nonempty_str(obj, "task_id", ctx)?,
            pin_id: req_nonempty_str(obj, "pin_id", ctx)?,
        })
    }
}

/// Preregistered sample set from `materials/preregistered.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreregisteredSet {
    pub input_snapshot_id: String,
    pub expected_samples: Vec<PreregisteredSample>,
}

impl PreregisteredSet {
    pub fn from_value(value: &Value) -> Result<Self, SchemaError> {
        let obj = req_object(value, "preregistered")?;
        reject_unknown_fields(
            obj,
            &["input_snapshot_id", "expected_samples"],
            "preregistered",
        )?;
        let input_snapshot_id = req_nonempty_str(obj, "input_snapshot_id", "preregistered")?;
        let samples_arr = req_array(obj, "expected_samples", "preregistered")?;
        let mut expected_samples = Vec::with_capacity(samples_arr.len());
        for (idx, item) in samples_arr.iter().enumerate() {
            expected_samples.push(PreregisteredSample::from_value(
                item,
                &format!("preregistered.expected_samples[{idx}]"),
            )?);
        }
        Ok(Self {
            input_snapshot_id,
            expected_samples,
        })
    }
}

/// Optional projection onto `hertz-run-v1` scoring fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OptionalV1Projection {
    pub output: String,
    pub tools: Vec<String>,
    pub steps: Vec<String>,
    pub elapsed_ms: u64,
    pub run_bytes: Option<String>,
    pub run_id: Option<String>,
}

impl OptionalV1Projection {
    pub fn from_value(value: &Value, ctx: &str) -> Result<Self, SchemaError> {
        let obj = req_object(value, ctx)?;
        reject_unknown_fields(
            obj,
            &["output", "tools", "steps", "elapsed_ms", "run_bytes", "run_id"],
            ctx,
        )?;
        Ok(Self {
            output: req_str(obj, "output", ctx)?,
            tools: req_string_vec(obj, "tools", ctx)?,
            steps: req_string_vec(obj, "steps", ctx)?,
            elapsed_ms: req_u64(obj, "elapsed_ms", ctx)?,
            run_bytes: opt_str(obj, "run_bytes", ctx)?,
            run_id: opt_nonempty_str(obj, "run_id", ctx)?,
        })
    }
}

/// Explicit sequence gap recorded on a `RunRecord`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeqGap {
    pub from_seq: u64,
    pub to_seq: u64,
}

impl SeqGap {
    pub fn from_value(value: &Value, ctx: &str) -> Result<Self, SchemaError> {
        let obj = req_object(value, ctx)?;
        reject_unknown_fields(obj, &["from_seq", "to_seq"], ctx)?;
        let from_seq = req_u64(obj, "from_seq", ctx)?;
        let to_seq = req_u64(obj, "to_seq", ctx)?;
        if to_seq < from_seq {
            return Err(SchemaError::new(format!(
                "{ctx}.to_seq ({to_seq}) must be >= from_seq ({from_seq})"
            )));
        }
        Ok(Self { from_seq, to_seq })
    }
}

/// Expected terminal or checkpoint state from `materials/labels.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpectedState {
    Completed,
    AwaitingApproval,
    Suspended,
    Aborted,
    Failed,
}

impl ExpectedState {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "completed" => Some(Self::Completed),
            "awaiting_approval" => Some(Self::AwaitingApproval),
            "suspended" => Some(Self::Suspended),
            "aborted" => Some(Self::Aborted),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Parsed `materials/labels.json` mapping scenario or sample keys to labels.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LabelsSet {
    pub labels: BTreeMap<String, String>,
}

impl LabelsSet {
    pub fn from_value(value: &Value) -> Result<Self, SchemaError> {
        let obj = req_object(value, "labels.json")?;
        reject_unknown_fields(obj, &["labels"], "labels.json")?;
        let mut labels = BTreeMap::new();
        if let Some(val) = obj.get("labels") {
            let map = req_object(val, "labels.json.labels")?;
            for (k, v) in map {
                let s = v.as_str().ok_or_else(|| {
                    SchemaError::new(format!("labels.json.labels.{k} must be a string"))
                })?;
                labels.insert(k.clone(), s.to_owned());
            }
        }
        Ok(Self { labels })
    }

    /// Returns an explicit expected state for `sample_key` if `labels.json`
    /// specifies a recognized state for the sample (`scenario:repeat`) or scenario.
    pub fn expected_state_for(&self, sample_key: &SampleKey) -> Option<ExpectedState> {
        let full_key = sample_key.to_string();
        let raw = self
            .labels
            .get(&full_key)
            .or_else(|| self.labels.get(&sample_key.scenario_id))?;
        ExpectedState::parse(raw)
    }
}

/// Parsed `materials/policy.json` governing evidence and timing requirements.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BundlePolicy {
    pub policy_id: Option<String>,
    pub offline_only: bool,
    pub require_active_duration: bool,
    pub require_final_output: bool,
}

impl BundlePolicy {
    pub fn from_value(value: &Value) -> Result<Self, SchemaError> {
        let obj = req_object(value, "policy.json")?;
        reject_unknown_fields(
            obj,
            &[
                "policy_id",
                "offline_only",
                "require_active_duration",
                "require_final_output",
            ],
            "policy.json",
        )?;
        let policy_id = opt_nonempty_str(obj, "policy_id", "policy.json")?;
        let offline_only = opt_bool(obj, "offline_only", "policy.json")?.unwrap_or(false);
        let require_active_duration =
            opt_bool(obj, "require_active_duration", "policy.json")?.unwrap_or(false);
        let require_final_output =
            opt_bool(obj, "require_final_output", "policy.json")?.unwrap_or(false);
        Ok(Self {
            policy_id,
            offline_only,
            require_active_duration,
            require_final_output,
        })
    }
}

/// One recorded run entry in `runs.jsonl`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunRecord {
    pub sample_key: SampleKey,
    pub attempt_id: Option<String>,
    pub task_id: String,
    pub pin_id: String,
    pub status: String,
    pub duration_ms: Option<u64>,
    pub active_ms: Option<u64>,
    pub approval_wait_ms: Option<u64>,
    pub awaiting_approval: Option<bool>,
    pub runtime_run_id: Option<String>,
    pub predecessor_attempt_id: Option<String>,
    pub resume_basis: Option<String>,
    pub committed_output: Option<String>,
    pub dropped_events: u64,
    pub gaps: Vec<SeqGap>,
    pub v1_projection: Option<OptionalV1Projection>,
    pub non_projectable_reason: Option<String>,
}

impl RunRecord {
    pub fn from_value(value: &Value, ctx: &str) -> Result<Self, SchemaError> {
        let obj = req_object(value, ctx)?;
        reject_unknown_fields(
            obj,
            &[
                "sample_key",
                "attempt_id",
                "task_id",
                "pin_id",
                "status",
                "duration_ms",
                "active_ms",
                "approval_wait_ms",
                "awaiting_approval",
                "runtime_run_id",
                "predecessor_attempt_id",
                "resume_basis",
                "committed_output",
                "dropped_events",
                "gaps",
                "v1_projection",
                "non_projectable_reason",
            ],
            ctx,
        )?;
        let key_val = obj
            .get("sample_key")
            .ok_or_else(|| SchemaError::new(format!("{ctx} missing `sample_key`")))?;
        let attempt_id = opt_nonempty_str(obj, "attempt_id", ctx)?;
        let status = req_nonempty_str(obj, "status", ctx)?;
        if !matches!(
            status.as_str(),
            "completed" | "awaiting_approval" | "suspended" | "aborted" | "failed" | "pending"
        ) {
            return Err(SchemaError::new(format!(
                "{ctx}.status must be one of `completed`, `awaiting_approval`, `suspended`, `aborted`, `failed`, `pending`, got `{status}`"
            )));
        }
        let duration_ms = opt_u64(obj, "duration_ms", ctx)?;
        let active_ms = opt_u64(obj, "active_ms", ctx)?;
        let approval_wait_ms = opt_u64(obj, "approval_wait_ms", ctx)?;
        let awaiting_approval = opt_bool(obj, "awaiting_approval", ctx)?;
        let runtime_run_id = opt_nonempty_str(obj, "runtime_run_id", ctx)?;
        let predecessor_attempt_id = opt_nonempty_str(obj, "predecessor_attempt_id", ctx)?;
        let resume_basis = opt_nonempty_str(obj, "resume_basis", ctx)?;
        if let Some(ref basis) = resume_basis {
            if !matches!(
                basis.as_str(),
                "approval_granted"
                    | "checkpoint"
                    | "suspended_resume"
                    | "retry"
                    | "continuation"
                    | "manual_resume"
            ) {
                return Err(SchemaError::new(format!(
                    "{ctx}.resume_basis `{basis}` is not a recognized resume basis"
                )));
            }
        }
        let committed_output = opt_str(obj, "committed_output", ctx)?;
        let dropped_events = match obj.get("dropped_events") {
            None | Some(Value::Null) => 0,
            Some(_) => req_u64(obj, "dropped_events", ctx)?,
        };
        let gaps = match obj.get("gaps") {
            None | Some(Value::Null) => Vec::new(),
            Some(_) => {
                let items = req_array(obj, "gaps", ctx)?;
                let mut out = Vec::with_capacity(items.len());
                for (idx, item) in items.iter().enumerate() {
                    out.push(SeqGap::from_value(item, &format!("{ctx}.gaps[{idx}]"))?);
                }
                out
            }
        };
        let v1_projection = match obj.get("v1_projection") {
            None | Some(Value::Null) => None,
            Some(val) => Some(OptionalV1Projection::from_value(
                val,
                &format!("{ctx}.v1_projection"),
            )?),
        };
        let non_projectable_reason = opt_nonempty_str(obj, "non_projectable_reason", ctx)?;
        Ok(Self {
            sample_key: SampleKey::from_value(key_val, &format!("{ctx}.sample_key"))?,
            attempt_id,
            task_id: req_nonempty_str(obj, "task_id", ctx)?,
            pin_id: req_nonempty_str(obj, "pin_id", ctx)?,
            status,
            duration_ms,
            active_ms,
            approval_wait_ms,
            awaiting_approval,
            runtime_run_id,
            predecessor_attempt_id,
            resume_basis,
            committed_output,
            dropped_events,
            gaps,
            v1_projection,
            non_projectable_reason,
        })
    }
}

/// Closed event vocabulary for `events.jsonl`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    RunStart,
    ToolExecutionStart,
    ToolExecutionEnd,
    RetryScheduled,
    RunEnd,
}

impl EventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunStart => "run_start",
            Self::ToolExecutionStart => "tool_execution_start",
            Self::ToolExecutionEnd => "tool_execution_end",
            Self::RetryScheduled => "retry_scheduled",
            Self::RunEnd => "run_end",
        }
    }

    pub fn parse(s: &str, ctx: &str) -> Result<Self, SchemaError> {
        match s {
            "run_start" => Ok(Self::RunStart),
            "tool_execution_start" => Ok(Self::ToolExecutionStart),
            "tool_execution_end" => Ok(Self::ToolExecutionEnd),
            "retry_scheduled" => Ok(Self::RetryScheduled),
            "run_end" => Ok(Self::RunEnd),
            other => Err(SchemaError::new(format!(
                "{ctx}.event_type `{other}` is not in the closed event vocabulary"
            ))),
        }
    }
}

/// One event entry in `events.jsonl`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventRecord {
    pub sample_key: SampleKey,
    pub attempt_id: Option<String>,
    pub seq: Option<u64>,
    pub event_type: EventKind,
    pub timestamp_ms: u64,
    pub tool: Option<String>,
    pub tool_call_id: Option<String>,
    pub status: Option<String>,
}

impl EventRecord {
    pub fn from_value(value: &Value, ctx: &str) -> Result<Self, SchemaError> {
        let obj = req_object(value, ctx)?;
        reject_unknown_fields(
            obj,
            &[
                "sample_key",
                "attempt_id",
                "seq",
                "event_type",
                "timestamp_ms",
                "tool",
                "tool_call_id",
                "status",
            ],
            ctx,
        )?;
        let key_val = obj
            .get("sample_key")
            .ok_or_else(|| SchemaError::new(format!("{ctx} missing `sample_key`")))?;
        let attempt_id = opt_nonempty_str(obj, "attempt_id", ctx)?;
        let seq = match obj.get("seq") {
            None | Some(Value::Null) => None,
            Some(_) => Some(req_u64(obj, "seq", ctx)?),
        };
        let event_str = req_nonempty_str(obj, "event_type", ctx)?;
        Ok(Self {
            sample_key: SampleKey::from_value(key_val, &format!("{ctx}.sample_key"))?,
            attempt_id,
            seq,
            event_type: EventKind::parse(&event_str, ctx)?,
            timestamp_ms: req_u64(obj, "timestamp_ms", ctx)?,
            tool: opt_str(obj, "tool", ctx)?,
            tool_call_id: opt_nonempty_str(obj, "tool_call_id", ctx)?,
            status: opt_nonempty_str(obj, "status", ctx)?,
        })
    }
}

/// Evidence completeness status of a verified bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleStatus {
    Complete,
    Incomplete,
    Invalid,
}

impl BundleStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Invalid => "invalid",
        }
    }
}

/// Offline verification report produced by `verify_bundle`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyReport {
    pub format: String,
    pub status: BundleStatus,
    pub expected: usize,
    pub actual: usize,
    pub missing: Vec<SampleKey>,
    pub pending: Vec<SampleKey>,
    pub reasons: Vec<String>,
    pub findings: Vec<IncompleteFinding>,
    pub errors: Vec<BundleError>,
    pub disclaimer: String,
}

/// Parsed `materials/pins.json` listing scene-bound pin identifiers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PinsSet {
    pub pin_ids: std::collections::BTreeSet<String>,
}

impl PinsSet {
    pub fn from_value(value: &Value) -> Result<Self, SchemaError> {
        let obj = req_object(value, "pins.json")?;
        reject_unknown_fields(obj, &["pins"], "pins.json")?;
        let mut pin_ids = std::collections::BTreeSet::new();
        if let Some(pins) = obj.get("pins") {
            let items = pins
                .as_array()
                .ok_or_else(|| SchemaError::new("pins.json.pins must be an array"))?;
            for (idx, item) in items.iter().enumerate() {
                let ctx = format!("pins.json.pins[{idx}]");
                let item_obj = req_object(item, &ctx)?;
                reject_unknown_fields(item_obj, &["pin_id", "description"], &ctx)?;
                let pin_id = req_nonempty_str(item_obj, "pin_id", &ctx)?;
                if let Some(desc) = item_obj.get("description") {
                    if desc.as_str().is_none() {
                        return Err(SchemaError::new(format!(
                            "{ctx}.description must be a string"
                        )));
                    }
                }
                pin_ids.insert(pin_id);
            }
        }
        Ok(Self { pin_ids })
    }
}

/// Validates auxiliary material JSON files (`inputs.json`, `labels.json`,
/// `policy.json`, `pins.json`) for object shape, typed fields, and unknown keys.
pub fn validate_material_json(name: &str, value: &Value) -> Result<(), SchemaError> {
    let obj = req_object(value, name)?;
    match name {
        "inputs.json" => {
            reject_unknown_fields(obj, &["scenarios"], name)?;
            if let Some(scenarios) = obj.get("scenarios") {
                let items = scenarios.as_array().ok_or_else(|| {
                    SchemaError::new(format!("{name}.scenarios must be an array"))
                })?;
                for (idx, item) in items.iter().enumerate() {
                    let ctx = format!("{name}.scenarios[{idx}]");
                    let item_obj = req_object(item, &ctx)?;
                    reject_unknown_fields(item_obj, &["scenario_id", "prompt"], &ctx)?;
                    req_nonempty_str(item_obj, "scenario_id", &ctx)?;
                    req_str(item_obj, "prompt", &ctx)?;
                }
            }
        }
        "labels.json" => {
            LabelsSet::from_value(value)?;
        }
        "pins.json" => {
            PinsSet::from_value(value)?;
        }
        "policy.json" => {
            BundlePolicy::from_value(value)?;
        }
        _ => {}
    }
    Ok(())
}

fn reject_unknown_fields(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), SchemaError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(SchemaError::unknown_field(key, ctx));
        }
    }
    Ok(())
}

pub(crate) fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn req_object<'a>(value: &'a Value, ctx: &str) -> Result<&'a BTreeMap<String, Value>, SchemaError> {
    value
        .as_object()
        .ok_or_else(|| SchemaError::new(format!("{ctx} must be a JSON object")))
}

fn req_str(obj: &BTreeMap<String, Value>, key: &str, ctx: &str) -> Result<String, SchemaError> {
    let val = obj
        .get(key)
        .ok_or_else(|| SchemaError::new(format!("{ctx} missing `{key}`")))?;
    val.as_str()
        .map(str::to_owned)
        .ok_or_else(|| SchemaError::new(format!("{ctx}.{key} must be a string")))
}

fn req_nonempty_str(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<String, SchemaError> {
    let s = req_str(obj, key, ctx)?;
    if s.is_empty() {
        return Err(SchemaError::new(format!("{ctx}.{key} must not be empty")));
    }
    Ok(s)
}

fn opt_str(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<String>, SchemaError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => val
            .as_str()
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| SchemaError::new(format!("{ctx}.{key} must be a string or null"))),
    }
}

fn opt_nonempty_str(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<String>, SchemaError> {
    match opt_str(obj, key, ctx)? {
        Some(s) if s.is_empty() => Err(SchemaError::new(format!("{ctx}.{key} must not be empty"))),
        other => Ok(other),
    }
}

fn req_sha256(obj: &BTreeMap<String, Value>, key: &str, ctx: &str) -> Result<String, SchemaError> {
    let s = req_nonempty_str(obj, key, ctx)?;
    if !is_valid_sha256_hex(&s) {
        return Err(SchemaError::new(format!(
            "{ctx}.{key} must be 64 lowercase hex characters"
        )));
    }
    Ok(s)
}

fn req_u64(obj: &BTreeMap<String, Value>, key: &str, ctx: &str) -> Result<u64, SchemaError> {
    let val = obj
        .get(key)
        .ok_or_else(|| SchemaError::new(format!("{ctx} missing `{key}`")))?;
    val.as_number()
        .and_then(|n| n.as_u64())
        .ok_or_else(|| SchemaError::new(format!("{ctx}.{key} must be a non-negative integer")))
}

fn opt_u64(obj: &BTreeMap<String, Value>, key: &str, ctx: &str) -> Result<Option<u64>, SchemaError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => val
            .as_number()
            .and_then(|n| n.as_u64())
            .map(Some)
            .ok_or_else(|| SchemaError::new(format!("{ctx}.{key} must be a non-negative integer"))),
    }
}

fn req_bool(obj: &BTreeMap<String, Value>, key: &str, ctx: &str) -> Result<bool, SchemaError> {
    let val = obj
        .get(key)
        .ok_or_else(|| SchemaError::new(format!("{ctx} missing `{key}`")))?;
    val.as_bool()
        .ok_or_else(|| SchemaError::new(format!("{ctx}.{key} must be a boolean")))
}

fn opt_bool(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<bool>, SchemaError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => val
            .as_bool()
            .map(Some)
            .ok_or_else(|| SchemaError::new(format!("{ctx}.{key} must be a boolean"))),
    }
}

fn req_array<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<&'a [Value], SchemaError> {
    let val = obj
        .get(key)
        .ok_or_else(|| SchemaError::new(format!("{ctx} missing `{key}`")))?;
    val.as_array()
        .ok_or_else(|| SchemaError::new(format!("{ctx}.{key} must be an array")))
}

fn req_string_vec(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<Vec<String>, SchemaError> {
    let items = req_array(obj, key, ctx)?;
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| SchemaError::new(format!("{ctx}.{key}[{idx}] must be a string")))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        super::json::parse_str, CapabilityDecl, CapabilityState, EventKind, EventRecord,
    };

    #[test]
    fn capability_disabled_requires_no_model_or_key_metadata() {
        let val = parse_str(r#"{"embedding":{"enabled":false},"decision":{"enabled":false}}"#)
            .unwrap();
        let decl = CapabilityDecl::from_value(&val).unwrap();
        assert_eq!(decl.embedding, CapabilityState::Disabled);
        assert_eq!(decl.decision, CapabilityState::Disabled);
    }

    #[test]
    fn capability_enabled_supports_local_cloud_and_hybrid() {
        for mode in ["local", "cloud", "hybrid"] {
            let raw = format!(
                r#"{{
                    "embedding": {{"enabled": true, "deployment": "{mode}", "service_id": "svc-1", "model": "m-1", "adapter_version": "v1"}},
                    "decision": {{"enabled": false}}
                }}"#
            );
            let decl = CapabilityDecl::from_value(&parse_str(&raw).unwrap()).unwrap();
            assert_eq!(
                decl.embedding,
                CapabilityState::Enabled {
                    deployment: mode.to_owned(),
                    service_id: "svc-1".to_owned(),
                    model: "m-1".to_owned(),
                    adapter_version: "v1".to_owned(),
                }
            );
        }
    }

    #[test]
    fn capability_enabled_rejects_unknown_deployment_or_missing_metadata() {
        let bad_mode = parse_str(
            r#"{"embedding":{"enabled":true,"deployment":"edge","service_id":"s","model":"m","adapter_version":"1"},"decision":{"enabled":false}}"#,
        )
        .unwrap();
        assert!(CapabilityDecl::from_value(&bad_mode).is_err());

        let missing_model = parse_str(
            r#"{"embedding":{"enabled":true,"deployment":"local","service_id":"s","adapter_version":"1"},"decision":{"enabled":false}}"#,
        )
        .unwrap();
        assert!(CapabilityDecl::from_value(&missing_model).is_err());
    }

    #[test]
    fn event_record_enforces_closed_vocabulary() {
        let ok = parse_str(
            r#"{"sample_key":{"scenario_id":"s1","repeat_id":"r1"},"event_type":"run_start","timestamp_ms":0}"#,
        )
        .unwrap();
        let rec = EventRecord::from_value(&ok, "events[0]").unwrap();
        assert_eq!(rec.event_type, EventKind::RunStart);

        let bad = parse_str(
            r#"{"sample_key":{"scenario_id":"s1","repeat_id":"r1"},"event_type":"unknown_event","timestamp_ms":0}"#,
        )
        .unwrap();
        assert!(EventRecord::from_value(&bad, "events[0]").is_err());
    }
}
