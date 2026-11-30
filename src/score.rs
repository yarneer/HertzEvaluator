use crate::{
    encoding::{
        parse_digest, put_duration, put_string, put_strings, put_u64, write_digest, ParseIdError,
    },
    CaseId, PinId, PinnedCase,
};
use sha2::{Digest, Sha256};
use std::{error::Error, fmt, str::FromStr, time::Duration};

const RUN_ID_PREFIX: &[u8] = b"hertz-evaluator.run.v1\0";
const RUN_ID_TEXT: &str = "run-v1-sha256:";
const SUITE_ID_PREFIX: &[u8] = b"hertz-evaluator.suite.v1\0";
const SUITE_ID_TEXT: &str = "suite-v1-sha256:";
const MAX_SNAPSHOT_BYTES: usize = 256;

/// One completed run, recorded before scoring begins.
///
/// A run is immutable, and its id is computed once from the content below, so
/// no field can change under an id.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedRun {
    id: RunId,
    output: String,
    tools: Vec<String>,
    trajectory: Vec<String>,
    elapsed: Duration,
}

impl RecordedRun {
    /// Creates a recorded run without starting an agent or making a model call.
    pub fn new(
        output: impl Into<String>,
        tools: impl IntoIterator<Item = impl Into<String>>,
        trajectory: impl IntoIterator<Item = impl Into<String>>,
        elapsed: Duration,
    ) -> Self {
        let output = output.into();
        let tools: Vec<String> = tools.into_iter().map(Into::into).collect();
        let trajectory: Vec<String> = trajectory.into_iter().map(Into::into).collect();
        Self {
            id: RunId::of(&output, &tools, &trajectory, elapsed),
            output,
            tools,
            trajectory,
            elapsed,
        }
    }

    /// Returns this run's content address.
    pub const fn id(&self) -> RunId {
        self.id
    }

    pub(crate) fn output(&self) -> &str {
        &self.output
    }

    pub(crate) fn tools(&self) -> &[String] {
        &self.tools
    }

    pub(crate) fn trajectory(&self) -> &[String] {
        &self.trajectory
    }

    pub(crate) const fn elapsed(&self) -> Duration {
        self.elapsed
    }
}

/// A version-1, SHA-256 content address for a [`RecordedRun`].
///
/// The encoding is frozen and documented in the crate root. A `RunId` is a
/// different kind of value from a [`CaseId`] or a [`PinId`]: they do not
/// convert, and their text forms carry different prefixes.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RunId([u8; 32]);

impl RunId {
    /// Returns the underlying SHA-256 digest.
    pub const fn digest(self) -> [u8; 32] {
        self.0
    }

    pub(crate) const fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    fn of(output: &str, tools: &[String], trajectory: &[String], elapsed: Duration) -> Self {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(RUN_ID_PREFIX);
        put_string(&mut encoded, output);
        put_strings(&mut encoded, tools);
        put_strings(&mut encoded, trajectory);
        put_duration(&mut encoded, Some(elapsed));
        Self(Sha256::digest(encoded).into())
    }
}

impl fmt::Display for RunId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_digest(formatter, RUN_ID_TEXT, &self.0)
    }
}

impl FromStr for RunId {
    type Err = ParseIdError;

    /// Parses the display form, the only public way to build a `RunId` from text.
    ///
    /// A digest arriving from outside is therefore checked for its kind and its
    /// shape before it can name a run.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        parse_digest(RUN_ID_TEXT, text).map(Self)
    }
}

/// A version-1, SHA-256 content address for the set of pins a scorecard judged
/// against.
///
/// The encoding is frozen and documented in the crate root. A pin listed twice
/// counts once, and the address depends on the set of pins and not on the order
/// they come in, so a suite assembled in two different orders has one `SuiteId`.
/// A `SuiteId` is a different kind of value from a [`CaseId`], a [`PinId`] or a
/// [`RunId`]: they do not convert, and their text forms carry different
/// prefixes. The suite address does not decide whether two scorecards are
/// comparable; [`crate::compare_scorecards`] reads only the cases and pins each
/// one judged.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SuiteId([u8; 32]);

impl SuiteId {
    /// Returns the underlying SHA-256 digest.
    pub const fn digest(self) -> [u8; 32] {
        self.0
    }

    pub(crate) const fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    pub(crate) fn of(pins: impl Iterator<Item = PinId>) -> Self {
        let mut digests: Vec<_> = pins.map(PinId::digest).collect();
        digests.sort_unstable();
        digests.dedup();
        let mut encoded = Vec::new();
        encoded.extend_from_slice(SUITE_ID_PREFIX);
        put_u64(&mut encoded, digests.len() as u64);
        for digest in &digests {
            encoded.extend_from_slice(digest);
        }
        Self(Sha256::digest(encoded).into())
    }
}

impl fmt::Display for SuiteId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_digest(formatter, SUITE_ID_TEXT, &self.0)
    }
}

impl FromStr for SuiteId {
    type Err = ParseIdError;

    /// Parses the display form, the only public way to build a `SuiteId` from
    /// text.
    ///
    /// A digest arriving from outside is therefore checked for its kind and its
    /// shape before it can name a suite.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        parse_digest(SUITE_ID_TEXT, text).map(Self)
    }
}

/// The identity of the snapshot that produced a run, supplied by the caller.
///
/// The evaluator records a `SnapshotId` and never interprets it. It never runs
/// an agent, so it cannot verify what produced a run, and the correctness of
/// the identifier is the caller's responsibility. [`SnapshotId::new`] refuses
/// only what cannot be stored and printed safely.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SnapshotId(String);

impl SnapshotId {
    /// Builds a snapshot identifier that reads back exactly as `text`.
    ///
    /// Refuses an empty text, a text longer than 256 bytes, and a text holding
    /// a control character, in that order.
    pub fn new(text: impl Into<String>) -> Result<Self, InvalidSnapshot> {
        let text = text.into();
        if text.is_empty() {
            return Err(InvalidSnapshot::Empty);
        }
        if text.len() > MAX_SNAPSHOT_BYTES {
            return Err(InvalidSnapshot::TooLong(text.len()));
        }
        if let Some(index) = text
            .char_indices()
            .find_map(|(index, character)| character.is_control().then_some(index))
        {
            return Err(InvalidSnapshot::Control(index));
        }
        Ok(Self(text))
    }

    /// Returns the identifier as it was supplied.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SnapshotId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Why [`SnapshotId::new`] refused a snapshot identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidSnapshot {
    /// The identifier is empty.
    Empty,
    /// The identifier is longer than 256 bytes. The payload is its byte length.
    TooLong(usize),
    /// The identifier holds a control character. The payload is the byte index
    /// of the first one.
    Control(usize),
}

impl fmt::Display for InvalidSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("snapshot identifier is empty"),
            Self::TooLong(length) => {
                write!(
                    formatter,
                    "snapshot identifier is {length} bytes, over the {MAX_SNAPSHOT_BYTES}-byte limit"
                )
            }
            Self::Control(index) => {
                write!(
                    formatter,
                    "snapshot identifier holds a control character at byte {index}"
                )
            }
        }
    }
}

impl Error for InvalidSnapshot {}

/// A deterministic check category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckKind {
    RequiredFacts,
    RequiredTools,
    Trajectory,
    Latency,
}

impl CheckKind {
    /// Every kind, in the fixed order of [`CaseScore::checks`].
    ///
    /// The one declaration of check order. A stored scorecard records its
    /// outcomes by position in this order, so the file format carries no check
    /// category of its own and a stored category cannot contradict the position
    /// it was written at.
    pub const ALL: [CheckKind; 4] = [
        CheckKind::RequiredFacts,
        CheckKind::RequiredTools,
        CheckKind::Trajectory,
        CheckKind::Latency,
    ];
}

/// What one deterministic check concluded about a recorded run.
///
/// A check is evaluated when, and only when, the pin states a requirement for
/// it, which is [`PinnedCase::evaluates`]. Without a requirement there is
/// nothing to compare the run against, so the check reports
/// [`CheckOutcome::NotEvaluated`] rather than passing on an empty requirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckOutcome {
    /// The pin stated a requirement and the run satisfied it.
    Passed,
    /// The pin stated a requirement and the run did not satisfy it.
    Failed,
    /// The pin stated no requirement, so the run was not judged.
    NotEvaluated,
}

/// The result of one deterministic check category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckResult {
    kind: CheckKind,
    outcome: CheckOutcome,
}

impl CheckResult {
    /// Returns the check category.
    pub const fn kind(&self) -> CheckKind {
        self.kind
    }

    /// Returns what this check concluded.
    pub const fn outcome(&self) -> CheckOutcome {
        self.outcome
    }

    /// Returns whether the pin stated a requirement that the run satisfied.
    ///
    /// A check with no requirement to compare against is not a pass.
    pub const fn passed(&self) -> bool {
        matches!(self.outcome, CheckOutcome::Passed)
    }

    /// Returns whether the pin stated a requirement that the run missed.
    pub const fn failed(&self) -> bool {
        matches!(self.outcome, CheckOutcome::Failed)
    }

    /// Returns whether the pin stated a requirement at all.
    pub const fn evaluated(&self) -> bool {
        !matches!(self.outcome, CheckOutcome::NotEvaluated)
    }
}

/// All check results for one pinned case.
///
/// This records the [`PinId`] it was scored against beside the [`CaseId`]. The
/// pin id says which requirements were applied, and the case id cannot be
/// recovered from it, so a comparison needs both to tell "a different case"
/// apart from "the same case held to a different standard".
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaseScore {
    pin_id: PinId,
    case_id: CaseId,
    checks: [CheckResult; 4],
}

impl CaseScore {
    /// Returns the exact pin this case was scored against.
    pub const fn pin_id(&self) -> PinId {
        self.pin_id
    }

    /// Returns the exact case version scored, which is the case the pin names.
    pub const fn case_id(&self) -> CaseId {
        self.case_id
    }

    /// Returns one result for each deterministic check category, in
    /// [`CheckKind::ALL`] order.
    pub const fn checks(&self) -> &[CheckResult; 4] {
        &self.checks
    }

    /// Returns whether this case is evidence that the run was correct.
    ///
    /// This requires both that no check failed and that at least one check was
    /// evaluated. A case whose every check reports
    /// [`CheckOutcome::NotEvaluated`] states no requirement at all, so it
    /// verified nothing and cannot stand in for a pass. Counting it as one is
    /// what let pins with no tool, trajectory, or latency requirement score the
    /// same as pins that met every requirement they stated.
    pub fn passed(&self) -> bool {
        self.checks.iter().any(CheckResult::passed) && !self.checks.iter().any(CheckResult::failed)
    }

    /// Returns how many checks were evaluated against a stated requirement.
    pub fn evaluated_checks(&self) -> usize {
        self.checks.iter().filter(|check| check.evaluated()).count()
    }

    /// Returns how many checks passed a stated requirement.
    pub fn passed_checks(&self) -> usize {
        self.checks.iter().filter(|check| check.passed()).count()
    }

    /// Returns how many checks missed a stated requirement.
    pub fn failed_checks(&self) -> usize {
        self.checks.iter().filter(|check| check.failed()).count()
    }
}

/// Deterministic results for one recorded run and a pinned set of cases.
///
/// A scorecard names the run it judged, the set of pins it judged against, and
/// the snapshot that produced the run when the caller named one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Scorecard {
    run: RunId,
    suite: SuiteId,
    snapshot: Option<SnapshotId>,
    cases: Vec<CaseScore>,
}

impl Scorecard {
    /// Returns the recorded run this scorecard judged.
    pub const fn run_id(&self) -> RunId {
        self.run
    }

    /// Returns the address of the set of pins this scorecard judged against.
    pub const fn suite_id(&self) -> SuiteId {
        self.suite
    }

    /// Returns the snapshot identifier supplied when the run was scored.
    pub fn snapshot(&self) -> Option<&SnapshotId> {
        self.snapshot.as_ref()
    }

    /// Returns case results in the same order as the pinned input.
    pub fn cases(&self) -> &[CaseScore] {
        &self.cases
    }

    /// Returns whether every pinned case passed, by [`CaseScore::passed`].
    ///
    /// An empty scorecard does not pass. A suite that scored no case, like a
    /// case whose every check was not evaluated, produced no evidence, and a
    /// regression gate must not open on none.
    pub fn passed(&self) -> bool {
        !self.cases.is_empty() && self.cases.iter().all(CaseScore::passed)
    }

    /// Returns how many checks were evaluated against a stated requirement.
    pub fn evaluated_checks(&self) -> usize {
        self.cases.iter().map(CaseScore::evaluated_checks).sum()
    }

    /// Returns how many checks passed a stated requirement.
    pub fn passed_checks(&self) -> usize {
        self.cases.iter().map(CaseScore::passed_checks).sum()
    }

    /// Returns how many checks missed a stated requirement.
    ///
    /// A gate that reads only a comparison needs this, because a delta
    /// describes the two runs and not the candidate: failing exactly what the
    /// baseline failed is no change and still a failure.
    pub fn failed_checks(&self) -> usize {
        self.cases.iter().map(CaseScore::failed_checks).sum()
    }

    /// Rebuilds a stored scorecard, trusting nothing the bytes claim.
    ///
    /// The second of the two ways a scorecard comes into being, beside
    /// [`score_run`], so the agreement between a pin and the outcomes recorded
    /// under it is enforced in exactly two places and nowhere else. Each row is
    /// a resolved pin and its four recorded outcomes in [`CheckKind::ALL`]
    /// order. A row that disagrees with [`PinnedCase::evaluates`] about whether
    /// a check was evaluated is refused, which is what lets a comparison trust
    /// the [`PinId`] alone.
    pub(crate) fn restore(
        run: &RecordedRun,
        stored_suite: SuiteId,
        snapshot: Option<SnapshotId>,
        rows: Vec<(PinnedCase, [CheckOutcome; 4])>,
    ) -> Result<Self, RestoreError> {
        let suite = SuiteId::of(rows.iter().map(|(pinned, _)| pinned.pin_id()));
        if suite != stored_suite {
            return Err(RestoreError::SuiteMismatch);
        }
        let mut cases = Vec::with_capacity(rows.len());
        for (pinned, outcomes) in rows {
            let mut checks = CheckKind::ALL.map(|kind| CheckResult {
                kind,
                outcome: CheckOutcome::NotEvaluated,
            });
            for (check, outcome) in checks.iter_mut().zip(outcomes) {
                if pinned.evaluates(check.kind) != (outcome != CheckOutcome::NotEvaluated) {
                    return Err(RestoreError::SurfaceMismatch {
                        pin: pinned.pin_id(),
                        kind: check.kind,
                    });
                }
                check.outcome = outcome;
            }
            cases.push(CaseScore {
                pin_id: pinned.pin_id(),
                case_id: pinned.case_id(),
                checks,
            });
        }
        Ok(Self {
            run: run.id(),
            suite,
            snapshot,
            cases,
        })
    }
}

/// A stored scorecard that contradicts the pin it names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RestoreError {
    SurfaceMismatch { pin: PinId, kind: CheckKind },
    SuiteMismatch,
}

impl fmt::Display for RestoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SurfaceMismatch { pin, kind } => write!(
                formatter,
                "stored scorecard disagrees with {pin} about whether {kind:?} was evaluated"
            ),
            Self::SuiteMismatch => {
                formatter.write_str("stored scorecard suite id does not match its pins")
            }
        }
    }
}

/// Scores an already-recorded run without mutating storage.
///
/// Each check reports [`CheckOutcome::NotEvaluated`] when
/// [`PinnedCase::evaluates`] is false for it, so an unrecorded constraint never
/// reads as a satisfied one. The scorecard names `run` and the set of pins it
/// was judged against, and carries `snapshot` as supplied. Scoring makes no
/// network call and reads no clock.
pub fn score_run(
    run: &RecordedRun,
    pinned_cases: &[PinnedCase],
    snapshot: Option<SnapshotId>,
) -> Scorecard {
    let cases = pinned_cases
        .iter()
        .map(|pinned| CaseScore {
            pin_id: pinned.pin_id(),
            case_id: pinned.case_id(),
            checks: CheckKind::ALL.map(|kind| CheckResult {
                kind,
                outcome: if !pinned.evaluates(kind) {
                    CheckOutcome::NotEvaluated
                } else if satisfies(run, pinned, kind) {
                    CheckOutcome::Passed
                } else {
                    CheckOutcome::Failed
                },
            }),
        })
        .collect();
    Scorecard {
        run: run.id(),
        suite: SuiteId::of(pinned_cases.iter().map(PinnedCase::pin_id)),
        snapshot,
        cases,
    }
}

fn satisfies(run: &RecordedRun, pinned: &PinnedCase, kind: CheckKind) -> bool {
    match kind {
        CheckKind::RequiredFacts => pinned
            .case()
            .required_facts()
            .iter()
            .all(|fact| run.output.contains(fact)),
        CheckKind::RequiredTools => pinned
            .pin()
            .required_tools()
            .iter()
            .all(|tool| run.tools.contains(tool)),
        CheckKind::Trajectory => {
            is_ordered_subsequence(pinned.pin().required_trajectory(), &run.trajectory)
        }
        CheckKind::Latency => pinned
            .pin()
            .latency_ceiling()
            .is_some_and(|ceiling| run.elapsed <= ceiling),
    }
}

fn is_ordered_subsequence(required: &[String], actual: &[String]) -> bool {
    let mut position = 0;
    for step in required {
        let Some(offset) = actual[position..].iter().position(|item| item == step) else {
            return false;
        };
        position += offset + 1;
    }
    true
}
