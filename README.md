# HertzEvaluator

独立评测器，管理可审核用例、晋升与实验对比，作为快照采纳前的回归门。

An independent evaluator that manages reviewable cases, promotion, and experiment comparison, as the regression gate before a snapshot is adopted.

HertzEvaluator does not:

- train models;
- certify knowledge; or
- automatically push changes into production.

It also never runs an agent or calls a model, and there is no flag that starts
one. A run is recorded elsewhere and handed in as bytes, so every verdict is
reproducible from those bytes.

## Status

Version `0.1.0`, `publish = false`. One dependency, `sha2`. Ships a library and
a `hertz` binary for CI harnesses.

```bash
cargo test                                # 153 tests: library, binary, integration
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

In CI, `tools/frozen_vectors.py` re-derives every address the tests pin from
the documented bytes, and a new pinned address needs a row there.

## What gets approved

A **case** is what a human reads: wording plus an ordered list of required
facts. A **pin** is what a run is actually held to: a case plus the tools it
must use, the trajectory it must follow, and a latency ceiling.

Approval is per pin, so approving something covers all four checks. Earlier only
the required facts were part of what an approval addressed, which meant two runs
could be scored against one approved case under different tool requirements.

`prod` holds one approved pin per case. Approving a second pin for a case
replaces the first and says so, returning `Approval::Superseded(old)` rather
than changing the suite quietly.

## Using it from a harness

```bash
# Define what the suite requires, once per suite change. Prints a pin address.
hertz pin --store .hertz \
  --wording 'Explain why the snapshot is safe.' \
  --fact 'The regression suite passed.' \
  --tool search --tool report \
  --step plan --step search --step report \
  --latency-ms 100

hertz approve --store .hertz --pin pin-v1-sha256:9f1c0b…
hertz list    --store .hertz --prod

# Then, per candidate snapshot.
hertz score   --store .hertz --run artifacts/snapshot.run --save candidate
hertz compare --store .hertz --candidate candidate --baseline baseline

# Which evaluator is this?
hertz version          # also --version, -V
```

`--store` defaults to `.hertz`. Every command writes one newline-terminated
`hertz-report-v1` JSON object to stdout; human text goes to stderr only.

Every report carries a `tool_version` field. The format version says what the
object looks like; `tool_version` says what judged. A verdict is only
reproducible from the bytes handed in if you can also tell which evaluator
produced it, so a stored scorecard can be traced back to one.

### Exit codes

`0` opens the gate. `1` through `5` close it and say which verdict closed it.
`64` and above mean the tool itself failed and reached no verdict about a run.

| Code | Meaning |
| --- | --- |
| `0` | gate open: a run that improved and one that did not change both land here |
| `1` | regressed: failed a requirement and worse than the baseline |
| `2` | incomparable: the two scorecards did not judge the same things |
| `3` | no baseline yet, which `--allow-first-run` relaxes to `0` |
| `4` | a stated requirement failed, without being worse than the baseline |
| `5` | no evidence: nothing was judged |
| `64` `65` `66` `74` | usage, undecodable input, missing input, I/O or store failure |

The code is a deliberate coarsening, not an isomorphism. `0` covers two states
because a harness written as `if status != 0` must not fail a run that improved.
Every state the library distinguishes travels in the JSON `status` field.

When more than one applies, `compare` reports the first of `1`, then `4`, then
`5`, then the outcome. A failing candidate reports its own failure even when the
suite changed, so re-baselining cannot quietly enshrine it.

### The recorded run file

```
hertz-run-v1
output=The regression suite passed.
tool=search
tool=report
step=plan
step=search
elapsed_ms=80
```

Repeated `tool=` and `step=` accumulate in order, and repeated `output=` lines
join with a newline so a multi-line transcript needs no escaping. **An unknown
key is refused.** A typo must not decide a verdict: a dropped `tols=` would
leave the pin's tool requirement compared against a run that recorded no tools,
which fails, and a false failure is indistinguishable from a real one.

### Re-baselining

A recorded run has an address, and the `score` report prints it as `run`. A
saved scorecard names its run and suite, and a snapshot when the caller gave
one. The store keeps that run. The command line still reads a recorded run from
a file, so a harness that re-scores from the command line still keeps those
bytes. After any requirement edit the two scorecards were judged against
different pins and `compare` reports `2`. Repair it by re-scoring the
baseline's recorded run under the new pins:

```bash
hertz score --store .hertz --run baseline.run --save baseline
```

## Replaying a memory judge

The offline memory evaluation example compares a rules-only baseline with a
Jev-style judge on the same extracted candidates and human labels. It uses
Python 3.10+ and runs independently of the Rust CLI.

```bash
python3 examples/memory_eval.py examples/fixtures/memory_cases.json \
  examples/fixtures/memory_judgments.json --threshold 0.8
```

For your own replay, keep the case and candidate IDs fixed. The case file
contains source messages, extracted candidates with evidence message IDs, and
the labeled set of memories that should remain after the conversation. Supply
canonical string keys and values. The example compares these pairs exactly.

To create a recording with a judge, provide the candidate, its cited source
messages, and the ordered conversation. Keep the human labels out of that
request. Ask whether the cited evidence supports the candidate
(`supported`, `contradicted`, `insufficient`) and whether the memory still
applies at the end of the conversation (`current`, `superseded`, `temporary`,
`unclear`). Record both probability distributions and the exact model version
using the fixture's format. The bundled recording uses hand-written
probabilities to demonstrate replay.

The baseline accepts candidates with a source reference. With the judge, a
candidate needs a source reference, confident support, and confident current
status for automatic acceptance. Confident contradiction, supersession, or
temporary scope leads to rejection. Other candidates, including those with
missing judgments, go to review. The default threshold is illustrative.

The report includes per-candidate decisions and these rates:

- False acceptance uses distinct unwanted key/value pairs proposed by the
  extractor as its denominator.
- Automatic misses use all expected key/value pairs as the denominator,
  including expected pairs that were sent to review.
- Extraction misses count expected pairs absent from the proposals.
- Review rate uses candidate records as its denominator.

An undefined rate is reported as `null`. Review is measured separately so a
threshold cannot appear to improve quality simply by withholding more decisions.

## Using it as a library

```rust
use hertz_evaluator::{
    compare_scorecards, score_run, Approval, Case, CaseStore, ComparisonOutcome, FileStore,
    Pin, PinPromotion, PinStore, RecordedRun, ScorecardStore,
};
use std::time::Duration;

let mut store = FileStore::open(".hertz")?;

let case = store.register(Case::new(
    "Explain why the snapshot is safe.",
    ["The regression suite passed."],
))?;
let pin = store.register_pin(Pin::new(
    case,
    ["search", "report"],             // required tools
    ["plan", "search", "report"],     // required trajectory, as an ordered subsequence
    Some(Duration::from_millis(100)), // inclusive latency ceiling
))?;
if let Approval::Superseded(old) = store.approve(&pin)? {
    eprintln!("{pin} replaced {old}");
}

// The run is already finished. Scoring only reads it.
let run = RecordedRun::new(
    "The regression suite passed.",
    ["search", "report"],
    ["plan", "search", "report", "finish"],
    Duration::from_millis(80),
);

let candidate = score_run(&run, &store.prod_suite()?, None);
let baseline = store.load_scorecard("baseline").ok();
let report = compare_scorecards(&candidate, baseline.as_ref());

// A clean delta is not the same question as whether the candidate passed.
if !candidate.passed() { /* a stated requirement failed */ }
match report.outcome() {
    ComparisonOutcome::Regressed => { /* worse than the baseline */ }
    ComparisonOutcome::Incomparable(_) => { /* no delta to read; re-baseline */ }
    _ => {}
}
```

## Content addressing

`CaseId` is `case-v1-sha256:<hex>` over the wording and the required facts.
`PinId` is `pin-v1-sha256:<hex>` over the case's digest and the three remaining
requirements, so a pin address transitively covers the reviewed text without
reopening the frozen `case-v1` encoding. `RunId` is `run-v1-sha256:<hex>` over
a recorded run's output, tool names, trajectory steps and elapsed time. A
`RecordedRun` computes its own address when it is constructed, and `id()`
returns it. `SuiteId` is `suite-v1-sha256:<hex>` over the set of pins a
scorecard judged against, with each pin counted once and the digests sorted, so
a suite has one address however it was assembled.

A scorecard carries its `RunId`, its `SuiteId`, and a `SnapshotId` when the
caller named one. A `SnapshotId` is not derived from anything. The caller
supplies it and the evaluator records it without interpreting it, because the
evaluator never runs an agent and cannot see what produced a run. Its
correctness is the caller's responsibility. `SnapshotId::new` refuses an empty
text, a text longer than 256 bytes, and a text holding a control character.

- The same content registers to the same id, and registering it again writes
  nothing.
- Editing anything yields a new id, so an edit can never silently replace a
  version that was already reviewed.
- Strings are encoded exactly as supplied: no trimming, no normalization, no
  sorting. A reordered tool list is therefore a different pin even though the
  requirement is all-of and means the same thing. That is a false incomparable
  in the safe direction, and it keeps the accessors returning what was
  registered.
- All four encodings are frozen. Any change takes a new version.

## The four deterministic checks

| Check | Satisfied when |
| --- | --- |
| `RequiredFacts` | every required fact is a substring of the run output |
| `RequiredTools` | every required tool name appears among the tools used |
| `Trajectory` | the required steps appear in the actual trajectory in order, as a subsequence |
| `Latency` | elapsed time is at or under the ceiling |

Scoring is pure and touches no storage.

## An absent requirement is not a pass

Each check reports `Passed`, `Failed`, or `NotEvaluated`. A check is evaluated
when, and only when, its pin states a requirement for it. One definition,
`PinnedCase::evaluates`, is obeyed by scoring and enforced again when a stored
scorecard is read back: a stored outcome that disagrees with its pin about what
was evaluated is refused rather than believed.

So `CheckResult::passed()` is true only for `Passed`; a case needs at least one
evaluated check and no failure to count as evidence; and an empty scorecard does
not pass, because a gate must not open on no evidence.

## Comparison reports a delta only when it means something

A delta is reported only when both scorecards judged the same things, which
means the same cases scored against the same pins. Otherwise the outcome is
`Incomparable`, with `CaseSetDiffers` or `StatedRequirementsDiffer`.

Pin identity replaced an earlier test that compared only which kinds of check
carried a verdict. That test missed a requirement changing while staying
stated. With a baseline requiring tools `["search"]` and a candidate requiring
`["search", "report"]`, both evaluate `RequiredTools`, so the old test called
the pair comparable and reported a passed-check delta across a suite that had
got strictly stricter. The regression test for it is
`tightening_a_requirement_is_not_a_regression`.

The cost is real and deliberate: every requirement edit now makes earlier
scorecards incomparable, which is what forces the re-baseline above.

## Storage

Two backends behind `CaseStore`, `PinStore`, `RunStore`, `PinPromotion` and
`ScorecardStore`: `InMemoryStore`, and `FileStore` over one append-only
`store.bin` replayed on open. Both are tested for identical visible results,
including across a reopen in a separate process.

`RunStore` keeps a recorded run under its address. `FileStore` writes a `RUN`
record for it, and `hertz score --save` records the run before it saves the
scorecard.

A saved scorecard names its run, its suite and an optional snapshot. A store
refuses to save one whose run or pin it does not hold.

Replay recomputes every stored case, pin and run address and refuses content
that does not hash to the id it is filed under. A stored scorecard is refused
when its run is missing, when its suite address does not match the pins in its
rows, or when its snapshot would not pass `SnapshotId::new`. Re-registering,
re-approving, re-demoting, re-recording a run and re-saving an equal scorecard
each append nothing, so a gate re-scoring on every run does not grow the log.

Reads and appends take an exclusive advisory lock, released when the operation
finishes and by the operating system if the process dies. The format is version
4 (`HERTZ-FILE-4`). Versions 3, 2 and 1 are rejected with an explanation rather
than reinterpreted: a version 3 scorecard recorded no run, a version 2
scorecard no pin, and a version 1 scorecard could not tell a passed check from
an unevaluated one. A `hertz` built before version 4 refuses a version 4 store
with `missing file-store header`.

## Examples

Each example doubles as an executable probe: it asserts its own expected
outcomes and fails the process if reality disagrees. Most take a `--bench-*`
flag that times the same work over 1,000 or 10,000 items.

```bash
cargo run --example score_run             # the four checks over five fixtures
cargo run --example compare_scorecards    # Improved / Unchanged / Regressed / FirstRun
cargo run --example promote_case          # approve, supersede, demote
cargo run --example file_store_roundtrip  # write and read back in two processes
cargo run --example register_case         # content addressing, then a forged id
```

## CI

`.kiln/workflows/ci.yml` runs on [Kiln](https://kiln.hertzlab.ai) for pushes and pull requests into `dev`:
`python3 tools/frozen_vectors.py --check`, `cargo test --locked`, `cargo fmt --check`,
and `cargo clippy --all-targets --locked -- -D warnings`.

## License

Apache-2.0. See [LICENSE](LICENSE).
