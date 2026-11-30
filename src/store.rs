use crate::{
    promotion::require_a_stated_requirement, Approval, Case, CaseId, Pin, PinId, PinPromotion,
    PinnedCase, RecordedRun, RunId, Scorecard,
};
use std::{
    collections::{BTreeMap, HashMap},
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
    /// order without sorting. [`PinPromotion::prod`] is ordered by case digest
    /// for the same reason, so neither listing leaves the caller to sort.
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

/// Storage operations for immutable, content-addressed recorded runs.
pub trait RunStore {
    /// Records a run and returns its stable content address.
    ///
    /// Recording an equal run again returns the same id and stores nothing new.
    fn record_run(&mut self, run: RecordedRun) -> Result<RunId, StoreError>;

    /// Loads the exact run addressed by `id`.
    fn load_run(&self, id: &RunId) -> Result<RecordedRun, StoreError>;
}

/// Storage operations for named deterministic scorecards.
pub trait ScorecardStore {
    /// Saves or replaces a scorecard under `name`.
    ///
    /// Fails with [`StoreError::PinNotFound`] when the scorecard names a pin
    /// this store has not registered, and with [`StoreError::RunNotFound`] when
    /// the run it judged is not recorded in this store. A stored scorecard is
    /// then always explainable from the store it sits in: each of its
    /// unevaluated checks can be traced back to a stored pin that stated no
    /// requirement, and the run it judged can be loaded and scored again. An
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
    /// This pin states no requirement, so it could only ever score as no
    /// evidence.
    NoRequirementStated(PinId),
    /// Different content unexpectedly produced an occupied case id.
    HashCollision(CaseId),
    /// Different content unexpectedly produced an occupied pin id.
    PinHashCollision(PinId),
    /// No run is recorded under this id.
    RunNotFound(RunId),
    /// Different content unexpectedly produced an occupied run id.
    RunHashCollision(RunId),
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
            Self::NoRequirementStated(id) => {
                write!(formatter, "pin states no requirement: {id}")
            }
            Self::HashCollision(id) => write!(formatter, "case id collision: {id}"),
            Self::PinHashCollision(id) => write!(formatter, "pin id collision: {id}"),
            Self::RunNotFound(id) => write!(formatter, "run not found: {id}"),
            Self::RunHashCollision(id) => write!(formatter, "run id collision: {id}"),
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
    /// At most one approved pin per case. The shape of the type is the rule.
    prod: BTreeMap<CaseId, PinId>,
    runs: HashMap<RunId, RecordedRun>,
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

impl RunStore for InMemoryStore {
    fn record_run(&mut self, run: RecordedRun) -> Result<RunId, StoreError> {
        let id = run.id();
        match self.runs.get(&id) {
            Some(existing) if existing != &run => Err(StoreError::RunHashCollision(id)),
            Some(_) => Ok(id),
            None => {
                self.runs.insert(id, run);
                Ok(id)
            }
        }
    }

    fn load_run(&self, id: &RunId) -> Result<RecordedRun, StoreError> {
        self.runs
            .get(id)
            .cloned()
            .ok_or(StoreError::RunNotFound(*id))
    }
}

impl PinPromotion for InMemoryStore {
    fn approve(&mut self, id: &PinId) -> Result<Approval, StoreError> {
        let pinned = self.load_pinned(id)?;
        require_a_stated_requirement(&pinned)?;
        Ok(match self.prod.insert(pinned.case_id(), *id) {
            None => Approval::Added,
            Some(previous) if previous == *id => Approval::Unchanged,
            Some(previous) => Approval::Superseded(previous),
        })
    }

    fn demote(&mut self, id: &PinId) -> Result<(), StoreError> {
        let case = self.load_pin(id)?.case_id();
        if self.prod.get(&case) == Some(id) {
            self.prod.remove(&case);
        }
        Ok(())
    }

    fn approved(&self, case: &CaseId) -> Option<PinId> {
        self.prod.get(case).copied()
    }

    fn prod(&self) -> Vec<PinId> {
        self.prod.values().copied().collect()
    }
}

impl ScorecardStore for InMemoryStore {
    fn save_scorecard(&mut self, name: &str, scorecard: &Scorecard) -> Result<(), StoreError> {
        for case in scorecard.cases() {
            if !self.pins.contains_key(&case.pin_id()) {
                return Err(StoreError::PinNotFound(case.pin_id()));
            }
        }
        if !self.runs.contains_key(&scorecard.run_id()) {
            return Err(StoreError::RunNotFound(scorecard.run_id()));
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
