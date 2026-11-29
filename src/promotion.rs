use crate::{CaseId, CheckKind, PinId, PinStore, PinnedCase, StoreError};

/// Promotion of exact pins.
///
/// This replaces promotion of a bare [`CaseId`], which approved the wording and
/// the required facts and left the tool, trajectory and latency requirements
/// unapproved, so approving a case said nothing about three of the four checks
/// a gate applies.
///
/// `prod` holds at most one pin per case. That is a statement about what a suite
/// is: "the standard this case is held to" is one definition, not a set a
/// harness has to choose from. Approving a second pin for a case therefore
/// replaces the first, and says so in its return value.
pub trait PinPromotion: PinStore {
    /// Approves a registered pin, making it the case's pin in `prod`.
    ///
    /// Approving the pin that is already approved is [`Approval::Unchanged`]
    /// and records nothing.
    ///
    /// Fails with [`StoreError::PinNotFound`] for an unregistered pin, and with
    /// [`StoreError::NoRequirementStated`] for a pin that states no requirement
    /// at all. Such a pin can only ever score as no evidence, so it is a
    /// reviewer's mistake, and this is the moment a reviewer is present to see
    /// it rather than the moment a gate has to decide what an empty standard
    /// means.
    fn approve(&mut self, id: &PinId) -> Result<Approval, StoreError>;

    /// Removes the pin from `prod` if it is the case's current pin, leaving it
    /// registered and loadable.
    ///
    /// Demoting a pin that is not currently approved, including one already
    /// superseded, succeeds and changes nothing. A demotion never revives an
    /// earlier pin.
    fn demote(&mut self, id: &PinId) -> Result<(), StoreError>;

    /// Returns the pin approved for `case`, if any.
    fn approved(&self, case: &CaseId) -> Option<PinId>;

    /// Returns every approved pin, ordered by the digest of the case it scores.
    ///
    /// One pin per case, in an order that does not move, so a gate's scorecard
    /// order is deterministic without the caller sorting anything.
    fn prod(&self) -> Vec<PinId>;

    /// Returns the approved suite as scoreable units, in [`PinPromotion::prod`]
    /// order.
    ///
    /// The one call that turns "what is approved" into input for
    /// [`crate::score_run`].
    fn prod_suite(&self) -> Result<Vec<PinnedCase>, StoreError> {
        self.prod().iter().map(|id| self.load_pinned(id)).collect()
    }
}

/// Refuses a pin that states no requirement at all.
pub(crate) fn require_a_stated_requirement(pinned: &PinnedCase) -> Result<(), StoreError> {
    if CheckKind::ALL.iter().any(|kind| pinned.evaluates(*kind)) {
        return Ok(());
    }
    Err(StoreError::NoRequirementStated(pinned.pin_id()))
}

/// What an approval changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Approval {
    /// The case had no approved pin and now has this one.
    Added,
    /// This pin was already the case's approved pin.
    Unchanged,
    /// This pin replaced the case's previously approved pin.
    ///
    /// Not an error, and not silent. A stricter or a looser pin is a new
    /// standard for the case, and the caller is told which one it displaced so
    /// that a suite cannot quietly change what it requires.
    Superseded(PinId),
}
