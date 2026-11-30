use crate::{
    encoding::{parse_duration, put_duration, put_string, put_strings, put_u64},
    promotion::require_a_stated_requirement,
    store::sorted,
    Approval, Case, CaseId, CaseStore, CheckOutcome, Pin, PinId, PinPromotion, PinStore,
    PinnedCase, RecordedRun, RunId, RunStore, Scorecard, ScorecardStore, SnapshotId, StoreError,
    SuiteId,
};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
    time::Duration,
};

const MAGIC: &[u8] = b"HERTZ-FILE-4\n";
const MAGIC_V3: &[u8] = b"HERTZ-FILE-3\n";
const MAGIC_V2: &[u8] = b"HERTZ-FILE-2\n";
const MAGIC_V1: &[u8] = b"HERTZ-FILE-1\n";
const CASE: u8 = 1;
const APPROVE: u8 = 2;
const DEMOTE: u8 = 3;
const SCORECARD: u8 = 4;
const PIN: u8 = 5;
const RUN: u8 = 6;

/// A durable case, pin, run, promotion, and scorecard store backed by one
/// append-only file.
///
/// Every integer is big-endian and every string is a `u64` byte length followed
/// by its UTF-8 bytes. A list is a `u64` count followed by that many strings.
///
/// - `CASE` holds `id[32]`, the wording, and the required facts.
/// - `PIN` holds `id[32] case[32] tools trajectory ceiling`, where `ceiling` is
///   `0`, or `1` followed by whole seconds as a `u64` and sub-second
///   nanoseconds as a `u32`. Replay recomputes the pin's address from its
///   content and refuses a mismatch, and refuses a pin whose case has not been
///   replayed, so a stored pin can neither dangle nor lie about its id.
/// - `RUN` holds `id[32] output tools trajectory elapsed`, where `elapsed` is
///   always `1` followed by whole seconds as a `u64` and sub-second nanoseconds
///   as a `u32`, the bytes `PIN` writes for a ceiling that is present. Replay
///   rebuilds the run and refuses a stored id that differs from the address the
///   content hashes to.
/// - `APPROVE` and `DEMOTE` hold `pin[32]`. Replay resolves the pin to its
///   case, so `prod` holds one pin per case and an approval cannot name a case
///   whose requirements were never recorded.
/// - `SCORECARD` holds the name, `run[32] suite[32] snapshot`, a case count,
///   and then `pin[32]` with one [`CheckOutcome`] byte per check in
///   [`crate::CheckKind::ALL`] order: `0` not evaluated, `1` passed, `2`
///   failed. `snapshot` is `0`, or `1` followed by the identifier as a string.
///   The record carries no check category, because position in that one list
///   is the category, and no case id, because the case is the one its pin
///   names. Replay refuses a record whose run has not been replayed, whose
///   suite id is not the address of the pins in its rows, or whose snapshot
///   identifier [`SnapshotId::new`] refuses.
///
/// Every earlier version is refused rather than migrated. Version 3 scorecards
/// recorded no run, so any run given to them would be invented. Version 2
/// scorecards carried no pin, so there is no honest pin to give them. Version 1
/// scorecards could not tell a check that passed a stated requirement from one
/// that had no requirement to check.
///
/// # Concurrent access
///
/// Reads and writes both take an exclusive advisory lock on `store.bin` for the
/// duration of one whole-log read or one record append, and an append is synced
/// before the lock is released. This is a correctness requirement and not a
/// performance one.
///
/// The failure it was measured against is at creation: two writers opening a
/// fresh store both see an empty file and both write the header, and the second
/// header replays as an unknown record type, leaving a store neither can open.
/// Writing the header inside the lock is what prevents it.
///
/// Records are also not length-prefixed, so a split append would produce a log
/// no reader can replay. That one is defence rather than a reproduction: a
/// `write_all` of a record this size was not observed to split here, and the
/// concurrency test does not demonstrate it. It remains sound for larger records
/// and for filesystems that split writes.
///
/// The lock is released when the operation finishes, and the operating system
/// releases it if the process dies, so a killed writer cannot wedge the store.
/// Each handle still replays into its own in-memory view, so a handle does not
/// see another handle's later writes until it is reopened.
#[derive(Debug)]
pub struct FileStore {
    file: File,
    cases: HashMap<CaseId, Case>,
    pins: HashMap<PinId, Pin>,
    prod: BTreeMap<CaseId, PinId>,
    runs: HashMap<RunId, RecordedRun>,
    scorecards: HashMap<String, Scorecard>,
}

impl FileStore {
    /// Opens a store directory, creating it when it does not exist.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        fs::create_dir_all(path).map_err(io_error)?;
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path.join("store.bin"))
            .map_err(io_error)?;

        let bytes = locked(&mut file, read_whole_log)?;
        let mut reader = Reader::new(&bytes);
        match reader.take(MAGIC.len())? {
            header if header == MAGIC => {}
            header if header == MAGIC_V3 => {
                return Err(StoreError::UnsupportedFormat(
                    "store.bin was written by format version 3, whose scorecards \
                     recorded no run, so any run given to them would be invented"
                        .to_owned(),
                ))
            }
            header if header == MAGIC_V2 => {
                return Err(StoreError::UnsupportedFormat(
                    "store.bin was written by format version 2, whose approvals \
                     named a bare case and whose scorecards named no pin, so its \
                     tool, trajectory and latency requirements were never recorded"
                        .to_owned(),
                ))
            }
            header if header == MAGIC_V1 => {
                return Err(StoreError::UnsupportedFormat(
                    "store.bin was written by format version 1, whose scorecards \
                     cannot distinguish a passed check from an unevaluated one"
                        .to_owned(),
                ))
            }
            _ => return Err(invalid("missing file-store header")),
        }

        let mut store = Self {
            file,
            cases: HashMap::new(),
            pins: HashMap::new(),
            prod: BTreeMap::new(),
            runs: HashMap::new(),
            scorecards: HashMap::new(),
        };
        while !reader.is_empty() {
            let tag = reader.byte()?;
            // A failure here is the stored log being wrong, not the caller
            // naming something that is missing. Replay reuses `PinNotFound` for
            // a scorecard record that names an unregistered pin, and a caller
            // facing that variant is told to check the id it passed. Anything
            // raised while reading the log is reclassified, so a corrupt store
            // always reads as a corrupt store.
            store
                .replay(tag, &mut reader)
                .map_err(|error| match error {
                    StoreError::InvalidData(_) | StoreError::UnsupportedFormat(_) => error,
                    other => StoreError::InvalidData(other.to_string()),
                })?;
        }
        Ok(store)
    }

    fn replay(&mut self, tag: u8, reader: &mut Reader<'_>) -> Result<(), StoreError> {
        match tag {
            CASE => {
                let id = CaseId::from_digest(reader.digest()?);
                let wording = reader.string()?;
                let count = reader.count(8)?;
                let mut facts = Vec::with_capacity(count);
                for _ in 0..count {
                    facts.push(reader.string()?);
                }
                let case = Case::new(wording, facts);
                if case.id() != id {
                    return Err(invalid("stored case id does not match its content"));
                }
                match self.cases.get(&id) {
                    Some(existing) if existing != &case => {
                        return Err(StoreError::HashCollision(id));
                    }
                    Some(_) => {}
                    None => {
                        self.cases.insert(id, case);
                    }
                }
            }
            PIN => {
                let id = PinId::from_digest(reader.digest()?);
                let case = CaseId::from_digest(reader.digest()?);
                let tools = reader.strings()?;
                let trajectory = reader.strings()?;
                let ceiling = reader.duration("latency ceiling")?;
                if !self.cases.contains_key(&case) {
                    return Err(invalid("stored pin references an unknown case"));
                }
                let pin = Pin::new(case, tools, trajectory, ceiling);
                if pin.id() != id {
                    return Err(invalid("stored pin id does not match its content"));
                }
                match self.pins.get(&id) {
                    Some(existing) if existing != &pin => {
                        return Err(StoreError::PinHashCollision(id));
                    }
                    Some(_) => {}
                    None => {
                        self.pins.insert(id, pin);
                    }
                }
            }
            RUN => {
                let id = RunId::from_digest(reader.digest()?);
                let output = reader.string()?;
                let tools = reader.strings()?;
                let trajectory = reader.strings()?;
                let elapsed = reader
                    .duration("elapsed time")?
                    .ok_or_else(|| invalid("stored run has no elapsed time"))?;
                let run = RecordedRun::new(output, tools, trajectory, elapsed);
                if run.id() != id {
                    return Err(invalid("stored run id does not match its content"));
                }
                match self.runs.get(&id) {
                    Some(existing) if existing != &run => {
                        return Err(StoreError::RunHashCollision(id));
                    }
                    Some(_) => {}
                    None => {
                        self.runs.insert(id, run);
                    }
                }
            }
            APPROVE | DEMOTE => {
                let id = PinId::from_digest(reader.digest()?);
                let Some(pin) = self.pins.get(&id).cloned() else {
                    return Err(invalid("promotion references an unknown pin"));
                };
                let case = pin.case_id();
                if tag == APPROVE {
                    // `approve` refuses a pin that states no requirement, and
                    // replay has to refuse it too. Every other promotion rule
                    // here is enforced on the read path as well as the write
                    // path; leaving this one out made the log a second,
                    // unguarded entrance to `prod`, through which a pin that
                    // can only ever score as no evidence became part of a
                    // suite.
                    let Some(content) = self.cases.get(&case).cloned() else {
                        return Err(invalid("promotion references an unknown case"));
                    };
                    if require_a_stated_requirement(&PinnedCase::new(pin, content)).is_err() {
                        return Err(invalid(
                            "promotion approves a pin that states no requirement",
                        ));
                    }
                    self.prod.insert(case, id);
                } else if self.prod.get(&case) == Some(&id) {
                    self.prod.remove(&case);
                }
            }
            SCORECARD => {
                let name = reader.string()?;
                let run = RunId::from_digest(reader.digest()?);
                let suite = SuiteId::from_digest(reader.digest()?);
                let snapshot = match reader.byte()? {
                    0 => None,
                    1 => Some(SnapshotId::new(reader.string()?).map_err(|_| {
                        invalid("stored scorecard holds an invalid snapshot identifier")
                    })?),
                    _ => return Err(invalid("unknown snapshot tag")),
                };
                let count = reader.count(36)?;
                let mut rows = Vec::with_capacity(count);
                for _ in 0..count {
                    let pin = PinId::from_digest(reader.digest()?);
                    let mut outcomes = [CheckOutcome::NotEvaluated; 4];
                    for outcome in &mut outcomes {
                        *outcome = reader.outcome()?;
                    }
                    rows.push((self.load_pinned(&pin)?, outcomes));
                }
                if !self.runs.contains_key(&run) {
                    return Err(invalid("stored scorecard names an unknown run"));
                }
                if suite != SuiteId::of(rows.iter().map(|(pinned, _)| pinned.pin_id())) {
                    return Err(invalid("stored scorecard suite id does not match its pins"));
                }
                let scorecard = Scorecard::restore(run, suite, snapshot, rows)
                    .map_err(|error| invalid(error.to_string()))?;
                self.scorecards.insert(name, scorecard);
            }
            _ => return Err(invalid("unknown record type")),
        }
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        locked(&mut self.file, |file| {
            file.write_all(bytes).map_err(io_error)?;
            file.sync_data().map_err(io_error)
        })
    }
}

/// Runs one operation holding the exclusive lock, and releases it either way.
///
/// Releasing on the error path matters: a failed append must not leave the
/// store locked against the next operation in this process.
fn locked<T>(
    file: &mut File,
    operation: impl FnOnce(&mut File) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    file.lock().map_err(io_error)?;
    let result = operation(file);
    let unlocked = file.unlock().map_err(io_error);
    result.and_then(|value| unlocked.map(|()| value))
}

/// Reads the whole log, writing the header first when the file is new.
///
/// Creating the header here rather than before opening the file keeps it inside
/// the lock, so two processes opening a fresh store cannot both write it.
fn read_whole_log(file: &mut File) -> Result<Vec<u8>, StoreError> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io_error)?;
    if bytes.is_empty() {
        file.write_all(MAGIC).map_err(io_error)?;
        file.sync_data().map_err(io_error)?;
        bytes.extend_from_slice(MAGIC);
    }
    Ok(bytes)
}

impl CaseStore for FileStore {
    fn register(&mut self, case: Case) -> Result<CaseId, StoreError> {
        let id = case.id();
        match self.cases.get(&id) {
            Some(existing) if existing != &case => return Err(StoreError::HashCollision(id)),
            Some(_) => return Ok(id),
            None => {}
        }

        let mut record = vec![CASE];
        record.extend_from_slice(&id.digest());
        put_string(&mut record, case.wording());
        encode_u64(&mut record, case.required_facts().len())?;
        for fact in case.required_facts() {
            put_string(&mut record, fact);
        }
        self.append(&record)?;
        self.cases.insert(id, case);
        Ok(id)
    }

    fn load(&self, id: &CaseId) -> Result<Case, StoreError> {
        self.cases.get(id).cloned().ok_or(StoreError::NotFound(*id))
    }

    fn registered(&self) -> Vec<CaseId> {
        sorted(self.cases.keys())
    }
}

impl PinStore for FileStore {
    fn register_pin(&mut self, pin: Pin) -> Result<PinId, StoreError> {
        if !self.cases.contains_key(&pin.case_id()) {
            return Err(StoreError::NotFound(pin.case_id()));
        }
        let id = pin.id();
        match self.pins.get(&id) {
            Some(existing) if existing != &pin => return Err(StoreError::PinHashCollision(id)),
            Some(_) => return Ok(id),
            None => {}
        }

        let mut record = vec![PIN];
        record.extend_from_slice(&id.digest());
        record.extend_from_slice(&pin.case_id().digest());
        put_strings(&mut record, pin.required_tools());
        put_strings(&mut record, pin.required_trajectory());
        put_duration(&mut record, pin.latency_ceiling());
        self.append(&record)?;
        self.pins.insert(id, pin);
        Ok(id)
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

impl RunStore for FileStore {
    fn record_run(&mut self, run: RecordedRun) -> Result<RunId, StoreError> {
        let id = run.id();
        match self.runs.get(&id) {
            Some(existing) if existing != &run => return Err(StoreError::RunHashCollision(id)),
            Some(_) => return Ok(id),
            None => {}
        }

        let mut record = vec![RUN];
        record.extend_from_slice(&id.digest());
        put_string(&mut record, run.output());
        put_strings(&mut record, run.tools());
        put_strings(&mut record, run.trajectory());
        put_duration(&mut record, Some(run.elapsed()));
        self.append(&record)?;
        self.runs.insert(id, run);
        Ok(id)
    }

    fn load_run(&self, id: &RunId) -> Result<RecordedRun, StoreError> {
        self.runs
            .get(id)
            .cloned()
            .ok_or(StoreError::RunNotFound(*id))
    }
}

impl PinPromotion for FileStore {
    fn approve(&mut self, id: &PinId) -> Result<Approval, StoreError> {
        let pinned = self.load_pinned(id)?;
        require_a_stated_requirement(&pinned)?;
        let case = pinned.case_id();
        if self.prod.get(&case) == Some(id) {
            return Ok(Approval::Unchanged);
        }
        let mut record = vec![APPROVE];
        record.extend_from_slice(&id.digest());
        self.append(&record)?;
        Ok(match self.prod.insert(case, *id) {
            None => Approval::Added,
            Some(previous) => Approval::Superseded(previous),
        })
    }

    fn demote(&mut self, id: &PinId) -> Result<(), StoreError> {
        let case = self.load_pin(id)?.case_id();
        if self.prod.get(&case) != Some(id) {
            return Ok(());
        }
        let mut record = vec![DEMOTE];
        record.extend_from_slice(&id.digest());
        self.append(&record)?;
        self.prod.remove(&case);
        Ok(())
    }

    fn approved(&self, case: &CaseId) -> Option<PinId> {
        self.prod.get(case).copied()
    }

    fn prod(&self) -> Vec<PinId> {
        self.prod.values().copied().collect()
    }
}

impl ScorecardStore for FileStore {
    fn save_scorecard(&mut self, name: &str, scorecard: &Scorecard) -> Result<(), StoreError> {
        // Saving a scorecard that is already stored under this name appends
        // nothing, the same way `register` and `approve` already return early
        // on a repeat. Without this the log grows on every re-score, and a gate
        // re-scores on every run, with no reclaim. A *different* scorecard
        // under the same name still appends, because replay takes the last
        // record, which is how an overwrite works.
        //
        // `InMemoryStore` needs no such guard: inserting an equal value into
        // its map is already a no-op, so the two backends stay in step.
        for case in scorecard.cases() {
            if !self.pins.contains_key(&case.pin_id()) {
                return Err(StoreError::PinNotFound(case.pin_id()));
            }
        }
        if !self.runs.contains_key(&scorecard.run_id()) {
            return Err(StoreError::RunNotFound(scorecard.run_id()));
        }
        if self.scorecards.get(name) == Some(scorecard) {
            return Ok(());
        }

        let mut record = vec![SCORECARD];
        put_string(&mut record, name);
        record.extend_from_slice(&scorecard.run_id().digest());
        record.extend_from_slice(&scorecard.suite_id().digest());
        match scorecard.snapshot() {
            None => record.push(0),
            Some(snapshot) => {
                record.push(1);
                put_string(&mut record, snapshot.as_str());
            }
        }
        encode_u64(&mut record, scorecard.cases().len())?;
        for case in scorecard.cases() {
            record.extend_from_slice(&case.pin_id().digest());
            for check in case.checks() {
                record.push(outcome_byte(check.outcome()));
            }
        }
        self.append(&record)?;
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

fn encode_u64(encoded: &mut Vec<u8>, value: usize) -> Result<(), StoreError> {
    let value = u64::try_from(value).map_err(|_| invalid("value is too large to store"))?;
    put_u64(encoded, value);
    Ok(())
}

fn outcome_byte(outcome: CheckOutcome) -> u8 {
    match outcome {
        CheckOutcome::NotEvaluated => 0,
        CheckOutcome::Passed => 1,
        CheckOutcome::Failed => 2,
    }
}

fn io_error(error: std::io::Error) -> StoreError {
    StoreError::Io(error.to_string())
}

fn invalid(message: impl Into<String>) -> StoreError {
    StoreError::InvalidData(message.into())
}

struct Reader<'a> {
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], StoreError> {
        if count > self.remaining.len() {
            return Err(invalid("truncated record"));
        }
        let (taken, remaining) = self.remaining.split_at(count);
        self.remaining = remaining;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, StoreError> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| invalid("invalid integer"))?,
        ))
    }

    fn count(&mut self, minimum_bytes: usize) -> Result<usize, StoreError> {
        let count =
            usize::try_from(self.u64()?).map_err(|_| invalid("record count is too large"))?;
        if count > self.remaining.len() / minimum_bytes {
            return Err(invalid("record count exceeds remaining data"));
        }
        Ok(count)
    }

    fn string(&mut self) -> Result<String, StoreError> {
        let length =
            usize::try_from(self.u64()?).map_err(|_| invalid("string length is too large"))?;
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| invalid("stored string is not UTF-8"))
    }

    fn digest(&mut self) -> Result<[u8; 32], StoreError> {
        self.take(32)?
            .try_into()
            .map_err(|_| invalid("invalid digest"))
    }

    fn strings(&mut self) -> Result<Vec<String>, StoreError> {
        let count = self.count(8)?;
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(self.string()?);
        }
        Ok(values)
    }

    fn duration(&mut self, field: &'static str) -> Result<Option<Duration>, StoreError> {
        match self.byte()? {
            0 => Ok(None),
            1 => {
                let seconds = self.u64()?;
                let nanoseconds = u32::from_be_bytes(
                    self.take(4)?
                        .try_into()
                        .map_err(|_| invalid(format!("invalid {field}")))?,
                );
                parse_duration(seconds, nanoseconds)
                    .map(Some)
                    .ok_or_else(|| invalid(format!("{field} nanoseconds out of range")))
            }
            _ => Err(invalid(format!("unknown {field} tag"))),
        }
    }

    fn outcome(&mut self) -> Result<CheckOutcome, StoreError> {
        match self.byte()? {
            0 => Ok(CheckOutcome::NotEvaluated),
            1 => Ok(CheckOutcome::Passed),
            2 => Ok(CheckOutcome::Failed),
            _ => Err(invalid("unknown check outcome")),
        }
    }
}
