use crate::{Case, CaseId, CasePromotion, Pin, PinId, PinnedCase, Scorecard};
use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fmt,
};

/// Storage operations for immutable, content-addressed cases.
pub trait CaseStore {
    /// Registers a case and returns its stable content address.
    fn register(&mut self, case: Case) -> Result<CaseId, StoreError>;

    /// Loads the exact case addressed by `id`.
    fn load(&self, id: &CaseId) -> Result<Case, StoreError>;

    /// Returns every registered case id, ordered by digest.
    ///
    /// Without this a consumer cannot see what a store holds: it has to
    /// re-register a byte-identical case to recover its id, or keep a list of
    /// ids outside the store. A gate needs the list to pin what it scores.
    ///
    /// The order is the digest order, not insertion order, and it is stable
    /// across calls and across reopens, so a caller gets a deterministic case
    /// order without sorting. [`CasePromotion::prod`] returns a
    /// [`HashSet`](std::collections::HashSet) and therefore does not: a caller
    /// that scores the promoted set must sort it to get a deterministic
    /// scorecard order.
    fn registered(&self) -> Vec<CaseId>;
}

/// Storage operations for immutable, content-addressed pins.
///
/// A pin names a case, so a store that cannot resolve cases cannot resolve pins
/// either. That supertrait is what lets [`PinStore::load_pinned`] be a provided
/// method returning something scoreable, instead of leaving every caller to
/// join a pin to its case and get it wrong.
pub trait PinStore: CaseStore {
    /// Registers a pin and returns its stable content address.
    ///
    /// Fails with [`StoreError::NotFound`] when the pin's case is not
    /// registered in this store, so no stored pin dangles. Registering a
    /// byte-identical pin again returns the same id and stores nothing new.
    fn register_pin(&mut self, pin: Pin) -> Result<PinId, StoreError>;

    /// Loads the exact pin addressed by `id`.
    fn load_pin(&self, id: &PinId) -> Result<Pin, StoreError>;

    /// Returns every registered pin id, ordered by digest.
    ///
    /// The counterpart of [`CaseStore::registered`], and stable across calls
    /// and reopens for the same reason: a reviewer listing what a store holds
    /// gets the same order every time.
    fn pins(&self) -> Vec<PinId>;

    /// Loads a pin joined to the case it names: the unit [`crate::score_run`]
    /// takes.
    fn load_pinned(&self, id: &PinId) -> Result<PinnedCase, StoreError> {
        let pin = self.load_pin(id)?;
        let case = self.load(&pin.case_id())?;
        Ok(PinnedCase::new(pin, case))
    }
}

/// Storage operations for named deterministic scorecards.
pub trait ScorecardStore {
    /// Saves or replaces a scorecard under `name`.
    ///
    /// Fails with [`StoreError::PinNotFound`] when the scorecard names a pin
    /// this store has not registered. A stored scorecard is then always
    /// explainable from the store it sits in: each of its unevaluated checks
    /// can be traced back to a stored pin that stated no requirement. An
    /// unapproved pin is fine, so scoring a pin under review and saving the
    /// result stays possible.
    fn save_scorecard(&mut self, name: &str, scorecard: &Scorecard) -> Result<(), StoreError>;

    /// Loads the scorecard saved under `name`.
    fn load_scorecard(&self, name: &str) -> Result<Scorecard, StoreError>;
}

/// Ids in digest order, the stable order the listing methods promise.
///
/// Both id types order by their digest bytes, so one helper serves cases and
/// pins alike.
pub(crate) fn sorted<'a, T: Copy + Ord + 'a>(ids: impl Iterator<Item = &'a T>) -> Vec<T> {
    let mut ids: Vec<T> = ids.copied().collect();
    ids.sort_unstable();
    ids
}

/// Errors returned by a store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreError {
    /// No case is registered under this id.
    NotFound(CaseId),
    /// No pin is registered under this id.
    PinNotFound(PinId),
    /// Different content unexpectedly produced an occupied case id.
    HashCollision(CaseId),
    /// Different content unexpectedly produced an occupied pin id.
    PinHashCollision(PinId),
    /// No scorecard is stored under this name.
    ScorecardNotFound(String),
    /// A filesystem operation failed.
    Io(String),
    /// Stored bytes could not be decoded or failed validation.
    InvalidData(String),
    /// Stored bytes were written by an unsupported store format version.
    UnsupportedFormat(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(id) => write!(formatter, "case not found: {id}"),
            Self::PinNotFound(id) => write!(formatter, "pin not found: {id}"),
            Self::HashCollision(id) => write!(formatter, "case id collision: {id}"),
            Self::PinHashCollision(id) => write!(formatter, "pin id collision: {id}"),
            Self::ScorecardNotFound(name) => write!(formatter, "scorecard not found: {name}"),
            Self::Io(message) => write!(formatter, "file store I/O error: {message}"),
            Self::InvalidData(message) => write!(formatter, "invalid file store data: {message}"),
            Self::UnsupportedFormat(message) => {
                write!(formatter, "unsupported file store format: {message}")
            }
        }
    }
}

impl Error for StoreError {}

/// A process-local case store backed by memory.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    cases: HashMap<CaseId, Case>,
    pins: HashMap<PinId, Pin>,
    prod: HashSet<CaseId>,
    scorecards: HashMap<String, Scorecard>,
}

impl InMemoryStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl CaseStore for InMemoryStore {
    fn register(&mut self, case: Case) -> Result<CaseId, StoreError> {
        let id = case.id();
        match self.cases.get(&id) {
            Some(existing) if existing != &case => Err(StoreError::HashCollision(id)),
            Some(_) => Ok(id),
            None => {
                self.cases.insert(id, case);
                Ok(id)
            }
        }
    }

    fn registered(&self) -> Vec<CaseId> {
        sorted(self.cases.keys())
    }

    fn load(&self, id: &CaseId) -> Result<Case, StoreError> {
        self.cases.get(id).cloned().ok_or(StoreError::NotFound(*id))
    }
}

impl PinStore for InMemoryStore {
    fn register_pin(&mut self, pin: Pin) -> Result<PinId, StoreError> {
        if !self.cases.contains_key(&pin.case_id()) {
            return Err(StoreError::NotFound(pin.case_id()));
        }
        let id = pin.id();
        match self.pins.get(&id) {
            Some(existing) if existing != &pin => Err(StoreError::PinHashCollision(id)),
            Some(_) => Ok(id),
            None => {
                self.pins.insert(id, pin);
                Ok(id)
            }
        }
    }

    fn load_pin(&self, id: &PinId) -> Result<Pin, StoreError> {
        self.pins
            .get(id)
            .cloned()
            .ok_or(StoreError::PinNotFound(*id))
    }

    fn pins(&self) -> Vec<PinId> {
        sorted(self.pins.keys())
    }
}

impl CasePromotion for InMemoryStore {
    fn approve(&mut self, id: &CaseId) -> Result<(), StoreError> {
        if !self.cases.contains_key(id) {
            return Err(StoreError::NotFound(*id));
        }
        self.prod.insert(*id);
        Ok(())
    }

    fn demote(&mut self, id: &CaseId) -> Result<(), StoreError> {
        if !self.cases.contains_key(id) {
            return Err(StoreError::NotFound(*id));
        }
        self.prod.remove(id);
        Ok(())
    }

    fn prod(&self) -> &HashSet<CaseId> {
        &self.prod
    }
}

impl ScorecardStore for InMemoryStore {
    fn save_scorecard(&mut self, name: &str, scorecard: &Scorecard) -> Result<(), StoreError> {
        for case in scorecard.cases() {
            if !self.pins.contains_key(&case.pin_id()) {
                return Err(StoreError::PinNotFound(case.pin_id()));
            }
        }
        self.scorecards.insert(name.to_owned(), scorecard.clone());
        Ok(())
    }

    fn load_scorecard(&self, name: &str) -> Result<Scorecard, StoreError> {
        self.scorecards
            .get(name)
            .cloned()
            .ok_or_else(|| StoreError::ScorecardNotFound(name.to_owned()))
    }
}
