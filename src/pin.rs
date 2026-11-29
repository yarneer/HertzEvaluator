use crate::{
    encoding::{parse_digest, put_strings, put_u64, write_digest, ParseIdError},
    Case, CaseId, CheckKind,
};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr, time::Duration};

const PIN_ID_PREFIX: &[u8] = b"hertz-evaluator.pin.v1\0";
const PIN_ID_TEXT: &str = "pin-v1-sha256:";

/// The deterministic run constraints that go with one case version.
///
/// A pin holds the three requirements a [`Case`](crate::Case) cannot: tool
/// names, ordered trajectory steps, and an inclusive latency ceiling. It names
/// its case by [`CaseId`], and that digest is part of its own address, so a
/// [`PinId`] addresses everything a run is judged against and approving a pin
/// approves all four checks.
///
/// A pin is immutable, and its id is computed once from the content below, so
/// no field can change under an id.
///
/// An empty list or a `None` ceiling states no requirement, and the check for
/// it reports [`CheckOutcome::NotEvaluated`](crate::CheckOutcome::NotEvaluated)
/// rather than passing on an empty requirement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pin {
    id: PinId,
    case: CaseId,
    required_tools: Vec<String>,
    required_trajectory: Vec<String>,
    latency_ceiling: Option<Duration>,
}

impl Pin {
    /// Creates a pin for a case version.
    ///
    /// This cannot fail. Whether `case` is registered is a question for the
    /// store that is asked when the pin is registered, not a property of the
    /// pin itself.
    pub fn new(
        case: CaseId,
        required_tools: impl IntoIterator<Item = impl Into<String>>,
        required_trajectory: impl IntoIterator<Item = impl Into<String>>,
        latency_ceiling: Option<Duration>,
    ) -> Self {
        let required_tools: Vec<String> = required_tools.into_iter().map(Into::into).collect();
        let required_trajectory: Vec<String> =
            required_trajectory.into_iter().map(Into::into).collect();
        Self {
            id: PinId::of(case, &required_tools, &required_trajectory, latency_ceiling),
            case,
            required_tools,
            required_trajectory,
            latency_ceiling,
        }
    }

    /// Returns this pin's content address.
    pub const fn id(&self) -> PinId {
        self.id
    }

    /// Returns the case version this pin scores.
    pub const fn case_id(&self) -> CaseId {
        self.case
    }

    /// Returns the tool names a run must have used, exactly as registered.
    ///
    /// An empty list states no requirement.
    pub fn required_tools(&self) -> &[String] {
        &self.required_tools
    }

    /// Returns the trajectory steps a run must contain in order, exactly as
    /// registered.
    ///
    /// An empty list states no requirement.
    pub fn required_trajectory(&self) -> &[String] {
        &self.required_trajectory
    }

    /// Returns the inclusive latency ceiling. `None` states no requirement.
    pub const fn latency_ceiling(&self) -> Option<Duration> {
        self.latency_ceiling
    }
}

/// A version-1, SHA-256 content address for a [`Pin`].
///
/// The encoding is frozen and documented in the crate root. A `PinId` is a
/// different kind of value from a [`CaseId`]: the two do not convert, and their
/// text forms carry different prefixes.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PinId([u8; 32]);

impl PinId {
    /// Creates an id from a SHA-256 digest, for reading one back out of the
    /// store's own bytes.
    ///
    /// Crate-private, because `FromStr` is the only route a caller has and it
    /// checks both the kind of id and the shape of the digest. Like
    /// [`CaseId::from_digest`], it does not imply that a pin with this id is
    /// registered.
    pub(crate) const fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// Returns the underlying SHA-256 digest.
    pub const fn digest(self) -> [u8; 32] {
        self.0
    }

    fn of(
        case: CaseId,
        required_tools: &[String],
        required_trajectory: &[String],
        latency_ceiling: Option<Duration>,
    ) -> Self {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(PIN_ID_PREFIX);
        encoded.extend_from_slice(&case.digest());
        put_strings(&mut encoded, required_tools);
        put_strings(&mut encoded, required_trajectory);
        match latency_ceiling {
            None => encoded.push(0),
            Some(ceiling) => {
                encoded.push(1);
                put_u64(&mut encoded, ceiling.as_secs());
                encoded.extend_from_slice(&ceiling.subsec_nanos().to_be_bytes());
            }
        }
        Self(Sha256::digest(encoded).into())
    }
}

impl fmt::Display for PinId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_digest(formatter, PIN_ID_TEXT, &self.0)
    }
}

impl FromStr for PinId {
    type Err = ParseIdError;

    /// Parses the display form, the only public way to build a `PinId`.
    ///
    /// A digest arriving from outside is therefore checked for its kind and its
    /// shape before it can name a pin.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        parse_digest(PIN_ID_TEXT, text).map(Self)
    }
}

/// A pin together with the exact case it names: the unit [`crate::score_run`]
/// scores a recorded run against.
///
/// There is no public constructor. It is obtained from
/// [`PinStore::load_pinned`](crate::PinStore::load_pinned), which reads the case
/// the pin names out of the same store, so a pin cannot be joined to the wrong
/// case and there is no mismatch for a caller to handle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedCase {
    pin: Pin,
    case: Case,
}

impl PinnedCase {
    pub(crate) const fn new(pin: Pin, case: Case) -> Self {
        Self { pin, case }
    }

    /// Returns the requirements being applied.
    pub const fn pin(&self) -> &Pin {
        &self.pin
    }

    /// Returns the case wording and required facts being applied.
    pub const fn case(&self) -> &Case {
        &self.case
    }

    /// Returns the address of the requirements being applied.
    pub const fn pin_id(&self) -> PinId {
        self.pin.id
    }

    /// Returns the address of the case version being applied.
    pub const fn case_id(&self) -> CaseId {
        self.pin.case
    }

    /// Returns whether this pin states a requirement for `kind`.
    ///
    /// The single definition of "evaluated". [`crate::score_run`] reports
    /// [`CheckOutcome::NotEvaluated`](crate::CheckOutcome::NotEvaluated)
    /// exactly when this is false, and a stored scorecard whose recorded
    /// outcomes disagree with this is refused on replay rather than believed.
    pub fn evaluates(&self, kind: CheckKind) -> bool {
        match kind {
            CheckKind::RequiredFacts => !self.case.required_facts().is_empty(),
            CheckKind::RequiredTools => !self.pin.required_tools.is_empty(),
            CheckKind::Trajectory => !self.pin.required_trajectory.is_empty(),
            CheckKind::Latency => self.pin.latency_ceiling.is_some(),
        }
    }
}
