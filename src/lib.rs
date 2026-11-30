//! An independent evaluator and regression gate for agent snapshots.
//!
//! In CI, `tools/frozen_vectors.py` re-derives every address the tests pin
//! from the byte sequences documented below, and a new pinned address needs a
//! row there.
//!
//! # Case identity encoding
//!
//! [`CaseId`] version 1 is SHA-256 over this canonical byte sequence:
//!
//! 1. the ASCII bytes `hertz-evaluator.case.v1`, followed by one zero byte;
//! 2. the case wording as an unsigned 64-bit big-endian byte length followed by
//!    its UTF-8 bytes;
//! 3. the number of required-fact checks as an unsigned 64-bit big-endian
//!    integer; and
//! 4. each required fact, in order, as an unsigned 64-bit big-endian byte
//!    length followed by its UTF-8 bytes.
//!
//! Strings are encoded exactly as supplied: no trimming or Unicode
//! normalization is performed. Check order is significant. The display form
//! is `case-v1-sha256:` followed by the lowercase hexadecimal digest. This
//! encoding and hash are frozen for version 1; any future change must use a new
//! `CaseId` version.
//!
//! # Pin identity encoding
//!
//! [`PinId`] version 1 is SHA-256 over this canonical byte sequence:
//!
//! 1. the ASCII bytes `hertz-evaluator.pin.v1`, followed by one zero byte;
//! 2. the 32-byte digest of the [`CaseId`] the pin scores;
//! 3. the required tools as an unsigned 64-bit big-endian count, followed by
//!    each tool name as an unsigned 64-bit big-endian byte length and its UTF-8
//!    bytes;
//! 4. the required trajectory steps, encoded exactly as the tools are; and
//! 5. the latency ceiling as one byte, `0` for none, or `1` followed by the
//!    whole seconds as an unsigned 64-bit big-endian integer and the sub-second
//!    nanoseconds as an unsigned 32-bit big-endian integer.
//!
//! Strings are encoded exactly as supplied and order is significant, as for
//! [`CaseId`]. An empty list and a `None` ceiling are the only encodings of "no
//! requirement". The display form is `pin-v1-sha256:` followed by the lowercase
//! hexadecimal digest, and `FromStr` is the only public way to build a `PinId`,
//! so a `case-v1-sha256:` text fails as a [`ParseIdError::WrongPrefix`] instead
//! of naming a pin that cannot exist. Because the case digest is inside the
//! hash, a pin id addresses the case wording and required facts as well, so
//! approving a pin approves every check [`score_run`] applies. This encoding
//! and hash are frozen for version 1; any future change must use a new `PinId`
//! version.
//!
//! Encoding the lists exactly as supplied has one deliberate consequence.
//! Required tools are an all-of requirement, so two pins whose tool lists are
//! permutations of one another judge a run identically, yet they have different
//! ids and their scorecards are therefore
//! [`Incomparability::StatedRequirementsDiffer`]. That is a false incomparable,
//! in the direction that refuses a delta rather than inventing one. The
//! alternative, sorting the lists before hashing, would make
//! [`Pin::required_tools`] disagree with what was registered, and a pin is a
//! reviewed artifact whose text must read back exactly.
//!
//! # Run identity encoding
//!
//! [`RunId`] version 1 is SHA-256 over this canonical byte sequence:
//!
//! 1. the ASCII bytes `hertz-evaluator.run.v1`, followed by one zero byte;
//! 2. the run output as an unsigned 64-bit big-endian byte length followed by
//!    its UTF-8 bytes;
//! 3. the tool names as an unsigned 64-bit big-endian count, followed by each
//!    name as an unsigned 64-bit big-endian byte length and its UTF-8 bytes;
//! 4. the trajectory steps, encoded exactly as the tools are; and
//! 5. the elapsed time as one byte `1`, followed by the whole seconds as an
//!    unsigned 64-bit big-endian integer and the sub-second nanoseconds as an
//!    unsigned 32-bit big-endian integer, which is what [`PinId`] version 1
//!    writes for a latency ceiling that is present.
//!
//! Strings are encoded exactly as supplied and order is significant, as for
//! [`CaseId`]. The display form is `run-v1-sha256:` followed by the lowercase
//! hexadecimal digest, and `FromStr` is the only public way to build a `RunId`
//! from text, so a `case-v1-sha256:` or `pin-v1-sha256:` text fails as a
//! [`ParseIdError::WrongPrefix`] instead of naming a run. A [`RecordedRun`]
//! computes its id when it is constructed, so a run whose id disagrees with its
//! content cannot exist. This encoding and hash are frozen for version 1; any
//! future change must use a new `RunId` version.
//!
//! # Suite identity encoding
//!
//! [`SuiteId`] version 1 is SHA-256 over this canonical byte sequence:
//!
//! 1. the ASCII bytes `hertz-evaluator.suite.v1`, followed by one zero byte;
//! 2. the number of distinct pins in the suite as an unsigned 64-bit
//!    big-endian integer; and
//! 3. the 32-byte [`PinId`] digests of those pins, each listed once and sorted
//!    by their bytes.
//!
//! A pin the suite lists twice counts once, and the order the pins come in does
//! not enter the hash, so a suite assembled in two orders has one `SuiteId`.
//! The display form is `suite-v1-sha256:` followed by the lowercase hexadecimal
//! digest, and `FromStr` is the only public way to build a `SuiteId` from text,
//! so a `pin-v1-sha256:` text fails as a [`ParseIdError::WrongPrefix`] instead
//! of naming a suite. This encoding and hash are frozen for version 1; any
//! future change must use a new `SuiteId` version.
//!
//! # Snapshot identifiers
//!
//! A [`SnapshotId`] names the snapshot that produced a run. The caller supplies
//! it, and the evaluator records it and never interprets it. The evaluator never
//! runs an agent, so it cannot verify what produced a run, and the correctness
//! of a snapshot identifier is the caller's responsibility.
//!
//! [`SnapshotId::new`] refuses an empty text, a text longer than 256 bytes, and
//! a text holding a control character, which is a character for which
//! `char::is_control` is true. The text is stored exactly as supplied.
//!
//! # What is approved
//!
//! A [`Pin`] is the standard a case is held to: the tool, trajectory and
//! latency requirements beside the case's own wording and required facts.
//! Approval names a pin, not a case, so approving covers every check
//! [`score_run`] applies rather than only the two that came from the case.
//! [`PinPromotion`] holds at most one approved pin per case, and
//! [`PinPromotion::prod_suite`] is what turns that into input for
//! [`score_run`]. A scoreable unit comes only from the store, through
//! [`PinStore::load_pinned`] or that suite, so a pin is never joined to a case
//! it does not name.
//!
//! # Check outcomes
//!
//! A deterministic check is evaluated when, and only when, the pin states a
//! requirement for it, which is [`PinnedCase::evaluates`]: a non-empty
//! required-fact list, a non-empty required-tool list, a non-empty required
//! trajectory, or a latency ceiling that is `Some`. Without a requirement
//! there is nothing to compare the run against, and the check reports
//! [`CheckOutcome::NotEvaluated`] rather than passing on an empty requirement.
//! [`CheckResult::passed`] is true only for [`CheckOutcome::Passed`], and
//! [`compare_scorecards`] counts only those, so an unrecorded constraint never
//! reads as a satisfied one. That one definition also governs stored
//! scorecards: a restored outcome that disagrees with its pin about whether a
//! check was evaluated is refused rather than believed, which is what lets a
//! comparison trust a [`PinId`] alone.
//!
//! # Comparability
//!
//! Counting only true passes leaves the count dependent on what each scorecard
//! stated a requirement for. Two scorecards therefore carry a passed-check
//! delta only when they judged the same things, which means each case was
//! scored against the same pin. Different cases give
//! [`Incomparability::CaseSetDiffers`]. The same cases scored against a
//! different pin give [`Incomparability::StatedRequirementsDiffer`], whether
//! that pin withdrew a requirement, stated a new one, or changed one's value.
//! Otherwise there is no direction to read. This is what keeps a withdrawn
//! requirement, which lowers the count without the run changing a byte, from
//! reading as a regression, a newly stated one from reading as an improvement,
//! and a tightened one from reading as either. The [`SuiteId`] a scorecard
//! carries does not decide comparability. Only the case and pin pairs do.
//!
//! A delta is not a verdict on the candidate. A candidate that fails exactly
//! what the baseline failed is [`ComparisonOutcome::Unchanged`], which is the
//! truth about the delta and not an open gate, so
//! [`ComparisonReport::candidate_failed_checks`] travels beside the outcome and
//! a caller that gates on the comparison alone must read it.
//!
//! # Re-baselining
//!
//! A recorded run has a [`RunId`], and the `score` report prints it. A saved
//! scorecard names its run, its [`SuiteId`] and any [`SnapshotId`] it was
//! given. The store keeps that run through [`RunStore`], because
//! [`ScorecardStore::save_scorecard`] refuses a scorecard whose run it does not
//! hold. After any requirement edit, the one repair for an incomparable pair is
//! to re-score the baseline's recorded run under the new pins. The command line
//! still reads a recorded run from a file, so a harness that re-scores from the
//! command line still keeps those bytes. `hertz score --run baseline.run --save
//! baseline` stays the supported path.

mod case;
mod compare;
mod encoding;
mod file_store;
mod pin;
mod promotion;
mod score;
mod store;

pub use case::{Case, CaseId};
pub use compare::{compare_scorecards, ComparisonOutcome, ComparisonReport, Incomparability};
pub use encoding::ParseIdError;
pub use file_store::FileStore;
pub use pin::{Pin, PinId, PinnedCase};
pub use promotion::{Approval, PinPromotion};
pub use score::{
    score_run, CaseScore, CheckKind, CheckOutcome, CheckResult, InvalidSnapshot, RecordedRun,
    RunId, Scorecard, SnapshotId, SuiteId,
};
pub use store::{CaseStore, InMemoryStore, PinStore, RunStore, ScorecardStore, StoreError};

#[cfg(test)]
mod tests {
    use super::{
        compare_scorecards, score_run, Approval, Case, CaseId, CaseStore, CheckKind, CheckOutcome,
        ComparisonOutcome, FileStore, InMemoryStore, Incomparability, InvalidSnapshot,
        ParseIdError, Pin, PinId, PinPromotion, PinStore, PinnedCase, RecordedRun, RunId, RunStore,
        Scorecard, ScorecardStore, SnapshotId, StoreError, SuiteId,
    };
    use std::{
        fs,
        path::PathBuf,
        sync::Barrier,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    fn case() -> Case {
        Case::new(
            "Explain why the snapshot is safe.",
            ["The regression suite passed."],
        )
    }

    /// Registers a case and a pin for it, then reads back the one scoreable
    /// unit the store will hand out, which is the only way to obtain one.
    fn pin_case<S: PinStore>(
        store: &mut S,
        case: Case,
        required_tools: impl IntoIterator<Item = impl Into<String>>,
        required_trajectory: impl IntoIterator<Item = impl Into<String>>,
        latency_ceiling: Option<Duration>,
    ) -> PinnedCase {
        let case_id = store.register(case).unwrap();
        let pin_id = store
            .register_pin(Pin::new(
                case_id,
                required_tools,
                required_trajectory,
                latency_ceiling,
            ))
            .unwrap();
        store.load_pinned(&pin_id).unwrap()
    }

    #[test]
    fn same_content_has_same_id() {
        let mut store = InMemoryStore::new();

        let first = store.register(case()).unwrap();
        let second = store.register(case()).unwrap();

        assert_eq!(first, second);
        assert_eq!(
            first.to_string(),
            "case-v1-sha256:c40e83946e79db11ae7c1a939a42806e0fb378e9cea7d451208d4a1a73d5bc59"
        );
    }

    #[test]
    fn material_edits_have_new_ids() {
        let mut store = InMemoryStore::new();
        let original = store.register(case()).unwrap();
        let wording_edit = store
            .register(Case::new(
                "Explain why this snapshot is safe.",
                ["The regression suite passed."],
            ))
            .unwrap();
        let check_edit = store
            .register(Case::new(
                "Explain why the snapshot is safe.",
                ["The production regression suite passed."],
            ))
            .unwrap();

        assert_ne!(original, wording_edit);
        assert_ne!(original, check_edit);
    }

    /// The `pin-v1` digests here were computed from the byte sequence the
    /// crate root documents, independently of this implementation. Every later
    /// stored pin, approval and scorecard keys on these bytes.
    #[test]
    fn a_pin_addresses_its_case_and_the_requirements_it_states() {
        let mut store = InMemoryStore::new();
        let case_id = store.register(case()).unwrap();

        let stated = Pin::new(
            case_id,
            ["search", "report"],
            ["plan", "search", "report"],
            Some(Duration::from_millis(100)),
        );
        let nothing = Pin::new(case_id, NO_REQUIREMENT, NO_REQUIREMENT, None);

        assert_eq!(
            stated.id().to_string(),
            "pin-v1-sha256:f1817f042c6164aad57016dc23fbf8118d88fb64c156f1e8a7f80c47e1fb1c66"
        );
        assert_eq!(
            nothing.id().to_string(),
            "pin-v1-sha256:edf1237a9713aa151a159faea1eee3d0c1761e1a11e536375fc93797aaaafcdb"
        );
        assert_eq!(stated.case_id(), case_id);
        assert_eq!(stated.required_tools(), ["search", "report"]);
        assert_eq!(stated.required_trajectory(), ["plan", "search", "report"]);
        assert_eq!(stated.latency_ceiling(), Some(Duration::from_millis(100)));
    }

    /// The `run-v1` digest here was computed from the byte sequence the crate
    /// root documents, independently of this implementation. The run is the one
    /// `examples/fixtures/pass.run` records.
    #[test]
    fn a_run_addresses_its_output_tools_trajectory_and_elapsed_time() {
        let run = RecordedRun::new(
            "The regression suite passed.",
            ["search", "report"],
            ["plan", "search", "report", "finish"],
            Duration::from_millis(80),
        );

        assert_eq!(
            run.id().to_string(),
            "run-v1-sha256:92f77bf4f248bcdfa09b7f53fe9eafdb6e0133bda146b8855aa63ff9aacdbf76"
        );
    }

    /// Each expected address was derived from the documented bytes the same way.
    #[test]
    fn a_run_that_differs_in_any_component_has_a_different_address() {
        const BASE: &str =
            "run-v1-sha256:92f77bf4f248bcdfa09b7f53fe9eafdb6e0133bda146b8855aa63ff9aacdbf76";
        let output = "The regression suite passed.";
        let tools = ["search", "report"];
        let steps = ["plan", "search", "report", "finish"];
        let elapsed = Duration::from_millis(80);

        let variants = [
            (
                "the output",
                RecordedRun::new("No result was recorded.", tools, steps, elapsed).id(),
                "run-v1-sha256:11e2af8b1284f8503701a083f49f933524b0ec9bf84885183cf7a4c10d6ffa1d",
            ),
            (
                "the tools, to search alone",
                RecordedRun::new(output, ["search"], steps, elapsed).id(),
                "run-v1-sha256:bf28e2b01a37759ceb4681e5b967c7c5bafe02ae3dee1159b0790ca271f5a82a",
            ),
            (
                "the step order",
                RecordedRun::new(
                    output,
                    tools,
                    ["plan", "report", "search", "finish"],
                    elapsed,
                )
                .id(),
                "run-v1-sha256:bf20d6fee209d9e602d6463f81b10abd761918d953110ae45f77db568b55d86b",
            ),
            (
                "the elapsed time, to 101 ms",
                RecordedRun::new(output, tools, steps, Duration::from_millis(101)).id(),
                "run-v1-sha256:e89c54f8b28644948fd4a56ee9b77a36c3ae40eafd19caf4d66bb5ac5d15f710",
            ),
            (
                "the tool order",
                RecordedRun::new(output, ["report", "search"], steps, elapsed).id(),
                "run-v1-sha256:e7b9572c1e69a46f7a7f0e6fd8e4d540974460c099d60e77b56feb4f0fd9753d",
            ),
            (
                "everything, to an empty run",
                RecordedRun::new("", NO_REQUIREMENT, NO_REQUIREMENT, Duration::ZERO).id(),
                "run-v1-sha256:369b736a7542133ab1cc2037d5e32eab71c934f6291ffe80030bf6237d81b106",
            ),
            (
                "the elapsed time, to 1.5 s",
                RecordedRun::new(output, tools, steps, Duration::from_millis(1500)).id(),
                "run-v1-sha256:7f7312e7521a1fea6cba6386ffa41cb6541ff91793a8b9103596bd304bea0041",
            ),
        ];

        for (changed, id, expected) in variants {
            assert_eq!(id.to_string(), expected, "changing {changed}");
            assert_ne!(id.to_string(), BASE, "changing {changed}");
        }
    }

    #[test]
    fn two_identical_runs_have_the_same_address() {
        let first = RecordedRun::new("Done.", ["search"], ["plan"], Duration::from_millis(5));
        let second = RecordedRun::new("Done.", ["search"], ["plan"], Duration::from_millis(5));

        assert_eq!(first.id(), second.id());
    }

    #[test]
    fn a_run_id_round_trips_its_text_and_case_and_pin_id_texts_are_refused() {
        let run = RecordedRun::new("Done.", ["search"], ["plan"], Duration::from_millis(5));

        assert_eq!(run.id().to_string().parse(), Ok(run.id()));
        for other_kind in [
            "case-v1-sha256:c40e83946e79db11ae7c1a939a42806e0fb378e9cea7d451208d4a1a73d5bc59",
            "pin-v1-sha256:f1817f042c6164aad57016dc23fbf8118d88fb64c156f1e8a7f80c47e1fb1c66",
        ] {
            assert_eq!(
                other_kind.parse::<RunId>(),
                Err(ParseIdError::WrongPrefix {
                    expected: "run-v1-sha256:"
                }),
                "{other_kind}"
            );
        }
        assert_eq!(
            "run-v1-sha256:abc".parse::<RunId>(),
            Err(ParseIdError::BadDigest)
        );
        assert_eq!(
            "run-v1-sha256:92F77BF4F248BCDFA09B7F53FE9EAFDB6E0133BDA146B8855AA63FF9AACDBF76"
                .parse::<RunId>(),
            Err(ParseIdError::BadDigest)
        );
    }

    #[test]
    fn a_suite_id_round_trips_its_text_and_a_run_id_text_is_refused() {
        let suite =
            SuiteId::of([PinId::from_digest([7; 32]), PinId::from_digest([9; 32])].into_iter());

        assert_eq!(suite.to_string().parse(), Ok(suite));
        assert_eq!(
            "run-v1-sha256:0000000000000000000000000000000000000000000000000000000000000000"
                .parse::<SuiteId>(),
            Err(ParseIdError::WrongPrefix {
                expected: "suite-v1-sha256:"
            })
        );
    }

    /// A permuted tool list judges a run identically but is a different pin.
    ///
    /// Deliberate, and documented in the crate root: the lists are hashed as
    /// supplied so that the accessors read back what was registered.
    #[test]
    fn a_reordered_requirement_list_is_a_different_pin() {
        let mut store = InMemoryStore::new();
        let case_id = store.register(case()).unwrap();

        let permuted = Pin::new(
            case_id,
            ["report", "search"],
            ["plan", "search", "report"],
            Some(Duration::from_millis(100)),
        );

        assert_eq!(
            permuted.id().to_string(),
            "pin-v1-sha256:c3a519d72d612e6a95f7660648406242fe67bc30f57edc06a1dafba234016beb"
        );
    }

    #[test]
    fn a_pin_id_round_trips_its_text_and_a_case_id_text_is_refused() {
        let mut store = InMemoryStore::new();
        let case_id = store.register(case()).unwrap();
        let pin = Pin::new(case_id, ["search"], NO_REQUIREMENT, None);

        assert_eq!(pin.id().to_string().parse(), Ok(pin.id()));
        assert_eq!(
            case_id.to_string().parse::<PinId>(),
            Err(ParseIdError::WrongPrefix {
                expected: "pin-v1-sha256:"
            })
        );
        assert_eq!(
            "pin-v1-sha256:abc".parse::<PinId>(),
            Err(ParseIdError::BadDigest)
        );
        assert_eq!(
            "pin-v1-sha256:F1817F042C6164AAD57016DC23FBF8118D88FB64C156F1E8A7F80C47E1FB1C66"
                .parse::<PinId>(),
            Err(ParseIdError::BadDigest)
        );
    }

    /// The `suite-v1` digests here were computed from the byte sequence the
    /// crate root documents, independently of this implementation.
    #[test]
    fn a_suite_addresses_the_set_of_pins_it_holds() {
        let mut store = InMemoryStore::new();
        let case_id = store.register(case()).unwrap();
        let stated = store
            .register_pin(Pin::new(
                case_id,
                ["search", "report"],
                ["plan", "search", "report"],
                Some(Duration::from_millis(100)),
            ))
            .unwrap();
        let nothing = store
            .register_pin(Pin::new(case_id, NO_REQUIREMENT, NO_REQUIREMENT, None))
            .unwrap();
        let suite = |pins: &[PinId]| SuiteId::of(pins.iter().copied());

        assert_eq!(
            suite(&[stated]).to_string(),
            "suite-v1-sha256:edf016b2f93fddf984a15c83be2bb1e9f9f1830275f1fb8f8c6f5623c26c18fc"
        );
        for pins in [[stated, nothing], [nothing, stated]] {
            assert_eq!(
                suite(&pins).to_string(),
                "suite-v1-sha256:a9278cd0dc97f38477dc13f93d4029e98885fe83fd8010775f47e66687a4d823"
            );
        }
        assert_eq!(suite(&[stated, stated]), suite(&[stated]));
        assert_eq!(
            suite(&[]).to_string(),
            "suite-v1-sha256:5554f4b1535c7f42533ae3c2f0d76f1a97e5a195bea3fba6e771de086cdf6ec6"
        );
    }

    #[test]
    fn a_snapshot_identifier_that_is_empty_too_long_or_holds_a_control_character_is_refused() {
        assert_eq!(SnapshotId::new(""), Err(InvalidSnapshot::Empty));
        assert_eq!(
            SnapshotId::new("x".repeat(257)),
            Err(InvalidSnapshot::TooLong(257))
        );
        assert_eq!(
            SnapshotId::new(format!("{}é", "x".repeat(255))),
            Err(InvalidSnapshot::TooLong(257))
        );
        assert_eq!(SnapshotId::new("0.1.0\n"), Err(InvalidSnapshot::Control(5)));
        assert_eq!(
            SnapshotId::new("0.1.0\u{7f}"),
            Err(InvalidSnapshot::Control(5))
        );

        let longest = format!(" 0.1.0 {}", "x".repeat(249));
        assert_eq!(longest.len(), 256);
        let snapshot = SnapshotId::new(longest.clone()).unwrap();

        assert_eq!(snapshot.as_str(), longest);
        assert_eq!(snapshot.to_string(), longest);
    }

    #[test]
    fn registered_content_loads_exactly() {
        let mut store = InMemoryStore::new();
        let registered = case();

        let id = store.register(registered.clone()).unwrap();

        assert_eq!(store.load(&id), Ok(registered));
    }

    #[test]
    fn missing_id_is_explicitly_not_found() {
        let store = InMemoryStore::new();
        let missing = CaseId::from_digest([0; 32]);

        assert_eq!(store.load(&missing), Err(StoreError::NotFound(missing)));
    }

    #[test]
    fn approval_promotes_only_the_exact_registered_pin() {
        let mut store = InMemoryStore::new();
        let case_id = store.register(case()).unwrap();
        let approved = store
            .register_pin(Pin::new(case_id, ["search"], NO_REQUIREMENT, None))
            .unwrap();
        let unreviewed = store
            .register_pin(Pin::new(case_id, ["report"], NO_REQUIREMENT, None))
            .unwrap();
        let missing = Pin::new(case_id, ["deploy"], NO_REQUIREMENT, None).id();

        assert_eq!(store.approve(&approved), Ok(Approval::Added));

        assert_eq!(store.prod(), [approved]);
        assert_eq!(
            store.approve(&missing),
            Err(StoreError::PinNotFound(missing))
        );
        assert_eq!(store.prod(), [approved]);
        assert!(store.load_pin(&unreviewed).is_ok());
        assert_eq!(store.approved(&case_id), Some(approved));
    }

    /// Approving a second pin for one case replaces the first, and says so.
    ///
    /// The requirements a case is held to are one standard, not a set, so a
    /// gate can never score two standards for one case. A reviewer who
    /// tightens a requirement is told which pin they displaced, because
    /// replacing the standard silently is how a suite drifts.
    #[test]
    fn approving_a_second_pin_for_one_case_supersedes_the_first() {
        let mut store = InMemoryStore::new();
        let case_id = store.register(case()).unwrap();
        let first = store
            .register_pin(Pin::new(case_id, ["search"], NO_REQUIREMENT, None))
            .unwrap();
        let stricter = store
            .register_pin(Pin::new(
                case_id,
                ["search", "report"],
                NO_REQUIREMENT,
                None,
            ))
            .unwrap();

        assert_eq!(store.approve(&first), Ok(Approval::Added));
        assert_eq!(store.approve(&first), Ok(Approval::Unchanged));
        assert_eq!(store.approve(&stricter), Ok(Approval::Superseded(first)));

        assert_eq!(store.prod(), [stricter]);
        assert_eq!(store.approved(&case_id), Some(stricter));
        assert!(store.load_pin(&first).is_ok());
    }

    /// A pin that states no requirement is a reviewer's mistake, caught while
    /// the reviewer is still there.
    ///
    /// It can only ever score as no evidence, which a gate reads as a failure
    /// it cannot explain. Refusing it at approval keeps `prod` a set of
    /// standards that can actually be met.
    #[test]
    fn a_pin_that_states_no_requirement_cannot_be_approved() {
        let mut store = InMemoryStore::new();
        let empty_case = Case::new(
            "Evaluate a run with no recorded constraint.",
            NO_REQUIREMENT,
        );
        let case_id = store.register(empty_case).unwrap();
        let states_nothing = store
            .register_pin(Pin::new(case_id, NO_REQUIREMENT, NO_REQUIREMENT, None))
            .unwrap();

        assert_eq!(
            store.approve(&states_nothing),
            Err(StoreError::NoRequirementStated(states_nothing))
        );
        assert!(store.prod().is_empty());
        assert!(store.load_pin(&states_nothing).is_ok());
    }

    #[test]
    fn a_pin_on_a_modified_case_does_not_replace_the_approved_one() {
        let mut store = InMemoryStore::new();
        let approved = deployment_pin(&mut store).pin_id();
        store.approve(&approved).unwrap();

        let modified_id = store
            .register(Case::new(
                "Evaluate a modified recorded deployment check.",
                ["The regression suite passed."],
            ))
            .unwrap();
        let modified = store
            .register_pin(Pin::new(modified_id, ["search"], NO_REQUIREMENT, None))
            .unwrap();

        assert_ne!(modified, approved);
        assert_eq!(store.prod(), [approved]);
        assert_eq!(store.approved(&modified_id), None);
    }

    #[test]
    fn demotion_removes_approval_without_unregistering_the_pin() {
        let mut store = InMemoryStore::new();
        let pinned = deployment_pin(&mut store);
        let id = pinned.pin_id();
        store.approve(&id).unwrap();

        store.demote(&id).unwrap();

        assert!(store.prod().is_empty());
        assert_eq!(store.approved(&pinned.case_id()), None);
        assert_eq!(store.load_pinned(&id), Ok(pinned));
        assert_eq!(store.demote(&id), Ok(()));
    }

    /// The approved suite is what a gate scores, with no selection policy left
    /// to the caller.
    #[test]
    fn the_approved_suite_scores_the_approved_standard() {
        let mut store = InMemoryStore::new();
        let pinned = deployment_pin(&mut store);
        let strict = pinned.pin_id();
        let lenient = store
            .register_pin(Pin::new(
                pinned.case_id(),
                ["search", "report"],
                NO_REQUIREMENT,
                None,
            ))
            .unwrap();

        store.approve(&strict).unwrap();
        let under_strict = score_run(&passing_run(), &store.prod_suite().unwrap(), None);
        store.approve(&lenient).unwrap();
        let under_lenient = score_run(&passing_run(), &store.prod_suite().unwrap(), None);

        assert_eq!(under_strict.cases().len(), 1);
        assert_eq!(under_strict.cases()[0].pin_id(), strict);
        assert_eq!(under_strict.evaluated_checks(), 4);
        assert_eq!(under_lenient.cases()[0].pin_id(), lenient);
        assert_eq!(under_lenient.evaluated_checks(), 2);
    }

    fn deployment_case() -> Case {
        Case::new(
            "Evaluate a recorded deployment check.",
            ["The regression suite passed."],
        )
    }

    fn deployment_pin<S: PinStore>(store: &mut S) -> PinnedCase {
        pin_case(
            store,
            deployment_case(),
            ["search", "report"],
            ["plan", "search", "report"],
            Some(Duration::from_millis(100)),
        )
    }

    fn stated_pin<S: PinStore>(store: &mut S) -> PinnedCase {
        pin_case(
            store,
            case(),
            ["search", "report"],
            ["plan", "search", "report"],
            Some(Duration::from_millis(100)),
        )
    }

    fn scoring_case() -> (CaseId, Case, PinnedCase) {
        let mut store = InMemoryStore::new();
        let pinned = deployment_pin(&mut store);
        (pinned.case_id(), deployment_case(), pinned)
    }

    fn passing_run() -> RecordedRun {
        RecordedRun::new(
            "The regression suite passed.",
            ["search", "report"],
            ["plan", "search", "report", "finish"],
            Duration::from_millis(80),
        )
    }

    fn score(output: &str) -> Scorecard {
        let (_, _, pinned) = scoring_case();
        score_run(
            &RecordedRun::new(
                output,
                ["search", "report"],
                ["plan", "search", "report", "finish"],
                Duration::from_millis(80),
            ),
            &[pinned],
            None,
        )
    }

    #[test]
    fn scorecard_comparison_reports_all_outcomes() {
        let passing = score("The regression suite passed.");
        let failing = score("No result was recorded.");

        assert_eq!(
            compare_scorecards(&passing, Some(&failing)).outcome(),
            ComparisonOutcome::Improved
        );
        assert_eq!(
            compare_scorecards(&passing, Some(&passing)).outcome(),
            ComparisonOutcome::Unchanged
        );
        assert_eq!(
            compare_scorecards(&failing, Some(&passing)).outcome(),
            ComparisonOutcome::Regressed
        );
    }

    #[test]
    fn scorecard_comparison_is_deterministic() {
        let passing = score("The regression suite passed.");
        let failing = score("No result was recorded.");

        assert_eq!(
            compare_scorecards(&passing, Some(&failing)),
            compare_scorecards(&passing, Some(&failing))
        );
    }

    #[test]
    fn missing_baseline_is_an_explicit_first_run() {
        let passing = score("The regression suite passed.");
        let report = compare_scorecards(&passing, None);

        assert_eq!(report.outcome(), ComparisonOutcome::FirstRun);
        assert_eq!(report.baseline_passed_checks(), None);
        assert_eq!(report.candidate_passed_checks(), 4);
    }

    #[test]
    fn deterministic_checks_pass_through_public_api() {
        let (_, _, pinned) = scoring_case();
        let scorecard = score_run(&passing_run(), &[pinned], None);

        assert!(scorecard.passed());
        assert_eq!(scorecard.cases()[0].checks().len(), 4);
        assert!(scorecard.cases()[0]
            .checks()
            .iter()
            .all(|check| check.passed()));
    }

    #[test]
    fn a_scorecard_names_the_run_suite_and_snapshot_it_was_given() {
        let run = passing_run();
        let mut store = InMemoryStore::new();
        let pinned = stated_pin(&mut store);
        let snapshot = SnapshotId::new("0.1.0").unwrap();

        let unnamed = score_run(&run, std::slice::from_ref(&pinned), None);
        let named = score_run(&run, std::slice::from_ref(&pinned), Some(snapshot.clone()));

        assert_eq!(unnamed.run_id(), run.id());
        assert_eq!(named.run_id(), run.id());
        assert_eq!(named.suite_id(), unnamed.suite_id());
        assert_eq!(unnamed.snapshot(), None);
        assert_eq!(named.snapshot(), Some(&snapshot));
    }

    /// The expected address was derived from the documented bytes the same way
    /// as in `a_suite_addresses_the_set_of_pins_it_holds`.
    #[test]
    fn a_suite_address_does_not_depend_on_the_order_its_pins_were_approved_in() {
        fn suite_address(deployment_first: bool) -> SuiteId {
            let mut store = InMemoryStore::new();
            let mut order = [
                stated_pin(&mut store).pin_id(),
                deployment_pin(&mut store).pin_id(),
            ];
            if deployment_first {
                order.reverse();
            }
            for pin in order {
                store.approve(&pin).unwrap();
            }
            score_run(&passing_run(), &store.prod_suite().unwrap(), None).suite_id()
        }

        assert_eq!(suite_address(true), suite_address(false));
        assert_eq!(
            suite_address(false).to_string(),
            "suite-v1-sha256:8c20b3e53aca08dbe7682d6ed8b765e9e942dfe0706c8485ab067c3b46aec8d4"
        );
    }

    #[test]
    fn one_suite_address_does_not_make_two_scorecards_comparable() {
        let mut store = InMemoryStore::new();
        let pinned = stated_pin(&mut store);
        let run = passing_run();
        let listed_twice = score_run(&run, &[pinned.clone(), pinned.clone()], None);
        let listed_once = score_run(&run, &[pinned], None);

        assert_eq!(listed_twice.suite_id(), listed_once.suite_id());
        assert_eq!(
            compare_scorecards(&listed_twice, Some(&listed_once)).outcome(),
            ComparisonOutcome::Incomparable(Incomparability::CaseSetDiffers)
        );
    }

    #[test]
    fn each_deterministic_check_can_fail_alone() {
        let (_, _, pinned) = scoring_case();
        let runs = [
            (
                CheckKind::RequiredFacts,
                RecordedRun::new(
                    "No result was recorded.",
                    ["search", "report"],
                    ["plan", "search", "report", "finish"],
                    Duration::from_millis(80),
                ),
            ),
            (
                CheckKind::RequiredTools,
                RecordedRun::new(
                    "The regression suite passed.",
                    ["search"],
                    ["plan", "search", "report", "finish"],
                    Duration::from_millis(80),
                ),
            ),
            (
                CheckKind::Trajectory,
                RecordedRun::new(
                    "The regression suite passed.",
                    ["search", "report"],
                    ["plan", "report", "search", "finish"],
                    Duration::from_millis(80),
                ),
            ),
            (
                CheckKind::Latency,
                RecordedRun::new(
                    "The regression suite passed.",
                    ["search", "report"],
                    ["plan", "search", "report", "finish"],
                    Duration::from_millis(101),
                ),
            ),
        ];

        for (expected_failure, run) in runs {
            let scorecard = score_run(&run, std::slice::from_ref(&pinned), None);
            let failed: Vec<_> = scorecard.cases()[0]
                .checks()
                .iter()
                .filter(|check| check.failed())
                .map(|check| check.kind())
                .collect();
            assert_eq!(failed, [expected_failure]);
        }
    }

    const NO_REQUIREMENT: [&str; 0] = [];

    fn mixed_requirement_case() -> (InMemoryStore, Case) {
        (
            InMemoryStore::new(),
            Case::new(
                "Evaluate a run recorded without tool or latency data.",
                ["The regression suite passed."],
            ),
        )
    }

    #[test]
    fn a_stated_requirement_a_missed_one_and_an_absent_one_read_differently() {
        let (mut store, case) = mixed_requirement_case();
        let pinned = pin_case(&mut store, case, ["search"], NO_REQUIREMENT, None);
        let run = RecordedRun::new(
            "The regression suite passed.",
            ["report"],
            ["plan"],
            Duration::from_millis(80),
        );

        let scorecard = score_run(&run, &[pinned], None);

        let outcomes: Vec<_> = scorecard.cases()[0]
            .checks()
            .iter()
            .map(|check| (check.kind(), check.outcome()))
            .collect();
        assert_eq!(
            outcomes,
            [
                (CheckKind::RequiredFacts, CheckOutcome::Passed),
                (CheckKind::RequiredTools, CheckOutcome::Failed),
                (CheckKind::Trajectory, CheckOutcome::NotEvaluated),
                (CheckKind::Latency, CheckOutcome::NotEvaluated),
            ]
        );
        assert_eq!(scorecard.passed_checks(), 1);
        assert_eq!(scorecard.evaluated_checks(), 2);
        assert!(!scorecard.passed());
    }

    #[test]
    fn a_case_that_states_no_requirement_verifies_nothing_and_does_not_pass() {
        let mut store = InMemoryStore::new();
        let case = Case::new(
            "Evaluate a run with no recorded constraint.",
            NO_REQUIREMENT,
        );
        let pinned = pin_case(&mut store, case, NO_REQUIREMENT, NO_REQUIREMENT, None);

        let scorecard = score_run(&passing_run(), &[pinned], None);

        assert!(scorecard.cases()[0]
            .checks()
            .iter()
            .all(|check| check.outcome() == CheckOutcome::NotEvaluated));
        assert_eq!(scorecard.evaluated_checks(), 0);
        assert_eq!(scorecard.passed_checks(), 0);
        assert!(!scorecard.cases()[0].passed());
        assert!(!scorecard.passed());
    }

    #[test]
    fn supplying_a_constraint_the_baseline_lacked_is_not_a_regression() {
        let (mut store, case) = mixed_requirement_case();
        let unconstrained = pin_case(
            &mut store,
            case.clone(),
            NO_REQUIREMENT,
            NO_REQUIREMENT,
            None,
        );
        let constrained = pin_case(
            &mut store,
            case,
            NO_REQUIREMENT,
            NO_REQUIREMENT,
            Some(Duration::from_millis(100)),
        );
        let run = RecordedRun::new(
            "The regression suite passed.",
            NO_REQUIREMENT,
            NO_REQUIREMENT,
            Duration::from_millis(500),
        );
        let baseline = score_run(&run, &[unconstrained], None);
        let candidate = score_run(&run, &[constrained], None);

        assert_eq!(
            baseline.cases()[0].checks()[3].outcome(),
            CheckOutcome::NotEvaluated
        );
        assert_eq!(
            candidate.cases()[0].checks()[3].outcome(),
            CheckOutcome::Failed
        );
        let report = compare_scorecards(&candidate, Some(&baseline));
        assert_ne!(report.outcome(), ComparisonOutcome::Regressed);
        assert_eq!(
            report.outcome(),
            ComparisonOutcome::Incomparable(Incomparability::StatedRequirementsDiffer)
        );
        assert_eq!(report.baseline_passed_checks(), Some(1));
        assert_eq!(report.candidate_passed_checks(), 1);
    }

    #[test]
    fn withdrawing_a_requirement_is_not_a_regression() {
        let (mut store, case) = mixed_requirement_case();
        let stated = pin_case(
            &mut store,
            case.clone(),
            ["search", "report"],
            ["plan", "search", "report"],
            Some(Duration::from_millis(100)),
        );
        let withdrawn = pin_case(
            &mut store,
            case,
            ["search", "report"],
            ["plan", "search", "report"],
            None,
        );
        let run = RecordedRun::new(
            "No result was recorded.",
            ["search", "report"],
            ["plan", "search", "report", "finish"],
            Duration::from_millis(80),
        );
        let baseline = score_run(&run, &[stated], None);
        let candidate = score_run(&run, &[withdrawn], None);

        assert_eq!(
            baseline.cases()[0].checks()[3].outcome(),
            CheckOutcome::Passed
        );
        assert_eq!(
            candidate.cases()[0].checks()[3].outcome(),
            CheckOutcome::NotEvaluated
        );
        assert_eq!(baseline.passed_checks(), 3);
        assert_eq!(candidate.passed_checks(), 2);

        let report = compare_scorecards(&candidate, Some(&baseline));
        assert_ne!(report.outcome(), ComparisonOutcome::Regressed);
        assert_eq!(
            report.outcome(),
            ComparisonOutcome::Incomparable(Incomparability::StatedRequirementsDiffer)
        );
        assert_eq!(report.baseline_passed_checks(), Some(3));
        assert_eq!(report.candidate_passed_checks(), 2);
    }

    /// Tightening a requirement is not the run getting worse.
    ///
    /// Measured on the code before pins were addressed: one case, one recorded
    /// run, and two pins differing only in that the candidate's requires one
    /// more tool. Both pins evaluated the same two checks, so the evaluated
    /// surfaces matched and the pair was compared, and a suite change was read
    /// off as `Regressed: baseline=2 candidate=1`. The run had not changed a
    /// byte. Comparing by pin identity is what removes that reading.
    #[test]
    fn tightening_a_requirement_is_not_a_regression() {
        let mut store = InMemoryStore::new();
        let case = Case::new(
            "Evaluate a run recorded before the tool list was tightened.",
            ["The regression suite passed."],
        );
        let lenient = pin_case(&mut store, case.clone(), ["search"], NO_REQUIREMENT, None);
        let stricter = pin_case(&mut store, case, ["search", "report"], NO_REQUIREMENT, None);
        let run = RecordedRun::new(
            "The regression suite passed.",
            ["search"],
            NO_REQUIREMENT,
            Duration::from_millis(80),
        );

        let baseline = score_run(&run, &[lenient], None);
        let candidate = score_run(&run, &[stricter], None);

        assert_eq!(baseline.evaluated_checks(), 2);
        assert_eq!(baseline.passed_checks(), 2);
        assert_eq!(candidate.evaluated_checks(), 2);
        assert_eq!(candidate.passed_checks(), 1);
        assert_eq!(
            candidate.cases()[0].case_id(),
            baseline.cases()[0].case_id(),
            "the case must be the only thing both sides share"
        );

        let report = compare_scorecards(&candidate, Some(&baseline));

        assert_ne!(report.outcome(), ComparisonOutcome::Regressed);
        assert_eq!(
            report.outcome(),
            ComparisonOutcome::Incomparable(Incomparability::StatedRequirementsDiffer)
        );
    }

    /// No change in the delta is not an open gate.
    ///
    /// Measured on `58af9cf`: a candidate that fails exactly what the baseline
    /// failed compares as `Unchanged`, because the comparison counts passes on
    /// both sides and they are equal. A harness that read only the outcome
    /// shipped a run with a missed requirement. The comparison is right about
    /// the delta, so the repair is that the candidate's own counts travel with
    /// it and a caller can see the failure without holding the scorecard.
    #[test]
    fn an_unchanged_delta_still_reports_the_candidate_failed_a_requirement() {
        let mut store = InMemoryStore::new();
        let case = Case::new(
            "Evaluate a run that keeps missing one required fact.",
            ["The regression suite passed."],
        );
        let pinned = pin_case(&mut store, case, ["search"], NO_REQUIREMENT, None);
        let baseline = score_run(
            &RecordedRun::new(
                "No result was recorded.",
                ["search"],
                NO_REQUIREMENT,
                Duration::from_millis(80),
            ),
            std::slice::from_ref(&pinned),
            None,
        );
        let candidate = score_run(
            &RecordedRun::new(
                "Still no result was recorded.",
                ["search"],
                NO_REQUIREMENT,
                Duration::from_millis(80),
            ),
            std::slice::from_ref(&pinned),
            None,
        );

        let report = compare_scorecards(&candidate, Some(&baseline));

        assert!(!candidate.passed());
        assert_eq!(candidate.failed_checks(), 1);
        assert_eq!(report.outcome(), ComparisonOutcome::Unchanged);
        assert_eq!(report.candidate_failed_checks(), 1);
        assert_eq!(report.candidate_evaluated_checks(), 2);
        assert_eq!(report.candidate_passed_checks(), 1);
    }

    /// A comparison that judged nothing says so in its own counts.
    #[test]
    fn a_comparison_of_empty_scorecards_reports_no_evaluated_checks() {
        let empty = score_run(&passing_run(), &[], None);

        let report = compare_scorecards(&empty, Some(&empty));

        assert!(!empty.passed());
        assert_eq!(report.outcome(), ComparisonOutcome::Unchanged);
        assert_eq!(report.candidate_evaluated_checks(), 0);
        assert_eq!(report.candidate_failed_checks(), 0);
    }

    #[test]
    fn scorecards_covering_different_cases_are_incomparable() {
        let mut store = InMemoryStore::new();
        let covered = Case::new(
            "Evaluate the case the candidate covers.",
            ["The regression suite passed."],
        );
        let other = Case::new(
            "Evaluate the case the baseline covers.",
            ["The deployment was rolled back."],
        );
        let run = RecordedRun::new(
            "The regression suite passed.",
            ["search"],
            NO_REQUIREMENT,
            Duration::from_millis(80),
        );
        let covered = pin_case(&mut store, covered, ["search"], NO_REQUIREMENT, None);
        let other = pin_case(&mut store, other, ["report"], NO_REQUIREMENT, None);
        let candidate = score_run(&run, &[covered], None);
        let baseline = score_run(&run, &[other], None);

        assert_ne!(
            candidate.cases()[0].case_id(),
            baseline.cases()[0].case_id()
        );
        assert_eq!(candidate.evaluated_checks(), baseline.evaluated_checks());
        assert_eq!(candidate.passed_checks(), 2);
        assert_eq!(baseline.passed_checks(), 0);

        let report = compare_scorecards(&candidate, Some(&baseline));
        assert_ne!(report.outcome(), ComparisonOutcome::Improved);
        assert_eq!(
            report.outcome(),
            ComparisonOutcome::Incomparable(Incomparability::CaseSetDiffers)
        );
        assert_eq!(report.baseline_passed_checks(), Some(0));
        assert_eq!(report.candidate_passed_checks(), 2);
    }

    #[test]
    fn fewer_passes_on_the_same_evaluated_checks_is_still_a_regression() {
        let (_, _, pinned) = scoring_case();
        let baseline = score_run(&passing_run(), std::slice::from_ref(&pinned), None);
        let candidate = score_run(
            &RecordedRun::new(
                "No result was recorded.",
                ["search", "report"],
                ["plan", "search", "report", "finish"],
                Duration::from_millis(80),
            ),
            &[pinned],
            None,
        );

        assert_eq!(candidate.evaluated_checks(), 4);
        assert_eq!(baseline.evaluated_checks(), 4);

        let report = compare_scorecards(&candidate, Some(&baseline));
        assert_eq!(report.outcome(), ComparisonOutcome::Regressed);
        assert_eq!(report.baseline_passed_checks(), Some(4));
        assert_eq!(report.candidate_passed_checks(), 3);
    }

    #[test]
    fn file_store_restores_an_unevaluated_check() {
        let path = temp_store("unevaluated");
        let (_, case) = mixed_requirement_case();
        let scorecard = {
            let mut store = FileStore::open(&path).unwrap();
            let pinned = pin_case(&mut store, case, ["search"], NO_REQUIREMENT, None);
            let scorecard = score_run(&passing_run(), &[pinned], None);
            store.record_run(passing_run()).unwrap();
            store.save_scorecard("candidate", &scorecard).unwrap();
            scorecard
        };

        let store = FileStore::open(&path).unwrap();
        let loaded = store.load_scorecard("candidate").unwrap();

        assert_eq!(loaded, scorecard);
        assert_eq!(loaded.evaluated_checks(), 2);
        assert_eq!(
            loaded.cases()[0].checks()[2].outcome(),
            CheckOutcome::NotEvaluated
        );

        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    /// The suite address here is `[stated]` from the table in
    /// `a_suite_addresses_the_set_of_pins_it_holds`.
    #[test]
    fn a_saved_scorecard_keeps_its_run_suite_and_snapshot_across_a_reopen() {
        fn save_with_snapshot<S>(store: &mut S, run: &RecordedRun, snapshot: &SnapshotId)
        where
            S: PinStore + RunStore + ScorecardStore,
        {
            let pinned = stated_pin(store);
            let scorecard = score_run(run, std::slice::from_ref(&pinned), Some(snapshot.clone()));
            store.record_run(run.clone()).unwrap();
            store.save_scorecard("candidate", &scorecard).unwrap();
        }

        fn assert_names(scorecard: &Scorecard, run: &RecordedRun, snapshot: &SnapshotId) {
            assert_eq!(scorecard.run_id(), run.id());
            assert_eq!(
                scorecard.suite_id().to_string(),
                "suite-v1-sha256:edf016b2f93fddf984a15c83be2bb1e9f9f1830275f1fb8f8c6f5623c26c18fc"
            );
            assert_eq!(scorecard.snapshot(), Some(snapshot));
        }

        let run = passing_run();
        let snapshot = SnapshotId::new("0.1.0").unwrap();
        let path = temp_store("scorecard-provenance");
        {
            let mut store = FileStore::open(&path).unwrap();
            save_with_snapshot(&mut store, &run, &snapshot);
        }

        let reopened = FileStore::open(&path).unwrap();
        assert_names(
            &reopened.load_scorecard("candidate").unwrap(),
            &run,
            &snapshot,
        );

        drop(reopened);
        fs::remove_dir_all(path).unwrap();

        let mut memory = InMemoryStore::new();
        save_with_snapshot(&mut memory, &run, &snapshot);
        assert_names(
            &memory.load_scorecard("candidate").unwrap(),
            &run,
            &snapshot,
        );
    }

    #[test]
    fn an_older_store_file_is_rejected_instead_of_reinterpreted() {
        for (version, header) in [
            (1, b"HERTZ-FILE-1\n"),
            (2, b"HERTZ-FILE-2\n"),
            (3, b"HERTZ-FILE-3\n"),
        ] {
            let path = temp_store(&format!("legacy-{version}"));
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("store.bin"), header).unwrap();

            match FileStore::open(&path) {
                Err(StoreError::UnsupportedFormat(message)) => {
                    assert!(message.contains(&format!("version {version}")), "{message}");
                }
                other => panic!("expected an unsupported-format error, got {other:?}"),
            }

            fs::remove_dir_all(path).unwrap();
        }
    }

    /// The log is not a second way into `prod`.
    ///
    /// [`PinPromotion::approve`] refuses a pin that states no requirement,
    /// because such a pin can only ever score as no evidence. Replay has to
    /// refuse the same record, or a hand-edited log promotes what the API will
    /// not, and the gate then scores a suite containing it.
    #[test]
    fn a_logged_approval_of_a_requirement_less_pin_is_refused_on_replay() {
        const APPROVE_TAG: u8 = 2;
        let path = temp_store("forged-approval");
        let empty = {
            let mut store = FileStore::open(&path).unwrap();
            let case = store
                .register(Case::new("States nothing.", NO_REQUIREMENT))
                .unwrap();
            let pin = store
                .register_pin(Pin::new(case, NO_REQUIREMENT, NO_REQUIREMENT, None))
                .unwrap();
            assert_eq!(
                store.approve(&pin),
                Err(StoreError::NoRequirementStated(pin))
            );
            pin
        };

        let mut log = fs::read(path.join("store.bin")).unwrap();
        log.push(APPROVE_TAG);
        log.extend_from_slice(&empty.digest());
        fs::write(path.join("store.bin"), log).unwrap();

        match FileStore::open(&path) {
            Err(StoreError::InvalidData(message)) => {
                assert!(message.contains("states no requirement"), "{message}");
            }
            other => panic!("expected invalid stored data, got {other:?}"),
        }

        fs::remove_dir_all(path).unwrap();
    }

    /// An edited requirement in the log is refused, not believed.
    ///
    /// A stored pin carries its own address, so replay recomputes that address
    /// from the content beside it. Without this a hand-edited store could hold
    /// a pin whose id names one standard and whose bytes state another, and
    /// every scorecard that named the pin would be read against the wrong one.
    #[test]
    fn an_edited_requirement_breaks_its_stored_pin_address() {
        let path = temp_store("tampered-pin");
        {
            let mut store = FileStore::open(&path).unwrap();
            pin_case(&mut store, case(), ["search"], NO_REQUIREMENT, None);
        }

        let file = path.join("store.bin");
        let mut bytes = fs::read(&file).unwrap();
        let at = bytes
            .windows(6)
            .position(|window| window == b"search")
            .expect("the stored pin did not contain its tool name");
        bytes[at..at + 6].copy_from_slice(b"attack");
        fs::write(&file, &bytes).unwrap();

        match FileStore::open(&path) {
            Err(StoreError::InvalidData(message)) => {
                assert!(message.contains("pin id"), "{message}");
            }
            other => panic!("expected invalid stored data, got {other:?}"),
        }

        fs::remove_dir_all(path).unwrap();
    }

    /// A saved scorecard must be explainable from the store it sits in.
    #[test]
    fn a_scorecard_naming_an_unregistered_pin_is_refused() {
        let mut elsewhere = InMemoryStore::new();
        let pinned = pin_case(&mut elsewhere, case(), ["search"], NO_REQUIREMENT, None);
        let scorecard = score_run(&passing_run(), &[pinned], None);
        let pin_id = scorecard.cases()[0].pin_id();

        let mut empty = InMemoryStore::new();

        assert_eq!(
            empty.save_scorecard("candidate", &scorecard),
            Err(StoreError::PinNotFound(pin_id))
        );
    }

    #[test]
    fn a_scorecard_naming_an_unrecorded_run_is_refused() {
        let mut elsewhere = InMemoryStore::new();
        let pinned = stated_pin(&mut elsewhere);
        let scorecard = score_run(&passing_run(), std::slice::from_ref(&pinned), None);
        let run_id = scorecard.run_id();

        let path = temp_store("unrecorded-run");
        let mut file = FileStore::open(&path).unwrap();
        stated_pin(&mut file);
        let mut memory = InMemoryStore::new();
        stated_pin(&mut memory);

        for refused in [
            file.save_scorecard("candidate", &scorecard),
            memory.save_scorecard("candidate", &scorecard),
        ] {
            assert_eq!(refused, Err(StoreError::RunNotFound(run_id)));
        }
        for missing in [
            file.load_scorecard("candidate"),
            memory.load_scorecard("candidate"),
        ] {
            assert_eq!(
                missing,
                Err(StoreError::ScorecardNotFound("candidate".to_owned()))
            );
        }

        drop(file);
        fs::remove_dir_all(path).unwrap();
    }

    /// A pin whose case the store does not hold would be unscoreable.
    #[test]
    fn a_pin_on_an_unregistered_case_is_refused() {
        let mut store = InMemoryStore::new();
        let unregistered = CaseId::from_digest([0; 32]);

        assert_eq!(
            store.register_pin(Pin::new(unregistered, ["search"], NO_REQUIREMENT, None)),
            Err(StoreError::NotFound(unregistered))
        );
    }

    #[test]
    fn scoring_an_unapproved_pin_does_not_change_storage_or_prod() {
        let mut store = InMemoryStore::new();
        let pinned = deployment_pin(&mut store);
        let prod_before = store.prod();

        let scorecard = score_run(&passing_run(), std::slice::from_ref(&pinned), None);

        assert!(scorecard.passed());
        assert!(store.prod().is_empty());
        assert_eq!(store.prod(), prod_before);
        assert_eq!(store.load(&pinned.case_id()), Ok(deployment_case()));
        assert_eq!(store.load_pinned(&pinned.pin_id()), Ok(pinned));
    }

    /// A stored outcome that contradicts its pin is refused, not believed.
    ///
    /// Comparison now trusts the [`PinId`] alone to say what a scorecard
    /// judged, which holds only because this is the one way a stored scorecard
    /// can come back. The byte edited here is the one that would make a pin
    /// stating no trajectory report a trajectory verdict.
    #[test]
    fn a_stored_outcome_that_contradicts_its_pin_is_refused() {
        let path = temp_store("contradicted-outcome");
        {
            let mut store = FileStore::open(&path).unwrap();
            let pinned = pin_case(&mut store, case(), ["search"], NO_REQUIREMENT, None);
            let scorecard = score_run(&passing_run(), &[pinned], None);
            assert_eq!(
                scorecard.cases()[0].checks()[2].outcome(),
                CheckOutcome::NotEvaluated
            );
            store.record_run(passing_run()).unwrap();
            store.save_scorecard("candidate", &scorecard).unwrap();
        }

        let file = path.join("store.bin");
        let mut bytes = fs::read(&file).unwrap();
        let trajectory = bytes.len() - 2;
        bytes[trajectory] = 1;
        fs::write(&file, &bytes).unwrap();

        match FileStore::open(&path) {
            Err(StoreError::InvalidData(message)) => {
                assert!(message.contains("Trajectory"), "{message}");
            }
            other => panic!("expected invalid stored data, got {other:?}"),
        }

        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn an_edited_run_or_suite_digest_in_a_stored_scorecard_is_refused() {
        const NAME: &[u8] = b"candidate";
        for (digest_offset, expected) in [(0, "unknown run"), (32, "does not match its pins")] {
            let path = temp_store("tampered-scorecard");
            {
                let mut store = FileStore::open(&path).unwrap();
                let pinned = stated_pin(&mut store);
                let scorecard = score_run(&passing_run(), std::slice::from_ref(&pinned), None);
                store.record_run(passing_run()).unwrap();
                store.save_scorecard("candidate", &scorecard).unwrap();
            }

            let file = path.join("store.bin");
            let mut bytes = fs::read(&file).unwrap();
            let name = bytes
                .windows(NAME.len())
                .position(|window| window == NAME)
                .expect("the stored scorecard did not contain its name");
            bytes[name + NAME.len() + digest_offset] ^= 1;
            fs::write(&file, &bytes).unwrap();

            match FileStore::open(&path) {
                Err(StoreError::InvalidData(message)) => {
                    assert!(message.contains(expected), "{message}");
                }
                other => panic!("expected invalid stored data, got {other:?}"),
            }

            fs::remove_dir_all(path).unwrap();
        }
    }

    /// Re-saving the same scorecard must not grow the log.
    ///
    /// A gate re-scores on every run, so an append per repeat grows the store
    /// without bound. `register` and `approve` already return early on a
    /// repeat; this pins the same behaviour for scorecards, and pins that a
    /// *different* scorecard under one name still records the overwrite.
    #[test]
    fn re_saving_one_scorecard_appends_nothing() {
        let path = temp_store("idempotent-scorecard");
        let mut store = FileStore::open(&path).unwrap();
        let pinned = deployment_pin(&mut store);
        let failing_run = RecordedRun::new(
            "No result was recorded.",
            ["search", "report"],
            ["plan", "search", "report", "finish"],
            Duration::from_millis(80),
        );
        let passing = score_run(&passing_run(), std::slice::from_ref(&pinned), None);
        let failing = score_run(&failing_run, std::slice::from_ref(&pinned), None);
        store.record_run(passing_run()).unwrap();
        store.record_run(failing_run).unwrap();

        store.save_scorecard("baseline", &passing).unwrap();
        let after_first = fs::metadata(path.join("store.bin")).unwrap().len();
        store.save_scorecard("baseline", &passing).unwrap();
        store.save_scorecard("baseline", &passing).unwrap();
        let after_repeats = fs::metadata(path.join("store.bin")).unwrap().len();
        assert_eq!(after_repeats, after_first, "a repeat appended to the log");

        // A different scorecard under the same name is an overwrite, so it does
        // record, and a reopen must see the newer one.
        store.save_scorecard("baseline", &failing).unwrap();
        let after_overwrite = fs::metadata(path.join("store.bin")).unwrap().len();
        assert!(
            after_overwrite > after_first,
            "an overwrite appended nothing"
        );
        drop(store);

        let reopened = FileStore::open(&path).unwrap();
        assert_eq!(reopened.load_scorecard("baseline"), Ok(failing));

        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn a_recorded_run_loads_by_its_address_and_survives_a_reopen() {
        let path = temp_store("recorded-run");
        let recorded = {
            let mut store = FileStore::open(&path).unwrap();
            store.record_run(passing_run()).unwrap()
        };

        let reopened = FileStore::open(&path).unwrap();
        assert_eq!(reopened.load_run(&recorded), Ok(passing_run()));
        drop(reopened);

        let mut memory = InMemoryStore::new();
        let recorded = memory.record_run(passing_run()).unwrap();
        assert_eq!(memory.load_run(&recorded), Ok(passing_run()));

        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn recording_the_same_run_again_appends_nothing() {
        let path = temp_store("idempotent-run");
        let file = path.join("store.bin");
        let mut store = FileStore::open(&path).unwrap();
        let first = store.record_run(passing_run()).unwrap();
        let after_first = fs::metadata(&file).unwrap().len();
        assert_eq!(store.record_run(passing_run()).unwrap(), first);
        assert_eq!(
            fs::metadata(&file).unwrap().len(),
            after_first,
            "a repeat appended to the log"
        );
        drop(store);

        let mut reopened = FileStore::open(&path).unwrap();
        assert_eq!(reopened.record_run(passing_run()).unwrap(), first);
        assert_eq!(
            fs::metadata(&file).unwrap().len(),
            after_first,
            "a repeat after a reopen appended to the log"
        );

        drop(reopened);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn a_run_the_store_does_not_hold_is_explicitly_not_found() {
        let missing = RunId::from_digest([0; 32]);

        let memory = InMemoryStore::new();
        assert_eq!(
            memory.load_run(&missing),
            Err(StoreError::RunNotFound(missing))
        );

        let path = temp_store("missing-run");
        let store = FileStore::open(&path).unwrap();
        assert_eq!(
            store.load_run(&missing),
            Err(StoreError::RunNotFound(missing))
        );

        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn an_edited_output_breaks_its_stored_run_address() {
        let path = temp_store("tampered-run");
        {
            let mut store = FileStore::open(&path).unwrap();
            store.record_run(passing_run()).unwrap();
        }

        let file = path.join("store.bin");
        let mut bytes = fs::read(&file).unwrap();
        let at = bytes
            .windows(7)
            .position(|window| window == b"passed.")
            .expect("the stored run did not contain its output");
        bytes[at] = b'P';
        fs::write(&file, &bytes).unwrap();

        match FileStore::open(&path) {
            Err(StoreError::InvalidData(message)) => {
                assert!(message.contains("run id"), "{message}");
            }
            other => panic!("expected invalid stored data, got {other:?}"),
        }

        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn a_stored_run_with_nanoseconds_out_of_range_is_refused() {
        let path = temp_store("out-of-range-run");
        {
            let mut store = FileStore::open(&path).unwrap();
            store.record_run(passing_run()).unwrap();
        }

        let file = path.join("store.bin");
        let mut bytes = fs::read(&file).unwrap();
        let nanoseconds = bytes.len() - 4;
        bytes[nanoseconds..].copy_from_slice(&[0xff; 4]);
        fs::write(&file, &bytes).unwrap();

        match FileStore::open(&path) {
            Err(StoreError::InvalidData(message)) => {
                assert!(
                    message.contains("elapsed time nanoseconds out of range"),
                    "{message}"
                );
            }
            other => panic!("expected invalid stored data, got {other:?}"),
        }

        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn a_stored_run_without_an_elapsed_time_is_refused() {
        let path = temp_store("run-without-elapsed");
        {
            let mut store = FileStore::open(&path).unwrap();
            store.record_run(passing_run()).unwrap();
        }

        let file = path.join("store.bin");
        let mut bytes = fs::read(&file).unwrap();
        let tag = bytes.len() - 13;
        assert_eq!(bytes[tag], 1, "the last 13 bytes are not an elapsed time");
        bytes[tag] = 0;
        fs::write(&file, &bytes).unwrap();

        match FileStore::open(&path) {
            Err(StoreError::InvalidData(message)) => {
                assert!(
                    message.contains("stored run has no elapsed time"),
                    "{message}"
                );
            }
            other => panic!("expected invalid stored data, got {other:?}"),
        }

        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn a_stored_pin_with_nanoseconds_out_of_range_keeps_its_message() {
        let path = temp_store("out-of-range-pin");
        {
            let mut store = FileStore::open(&path).unwrap();
            pin_case(
                &mut store,
                case(),
                ["search"],
                NO_REQUIREMENT,
                Some(Duration::from_millis(100)),
            );
        }

        let file = path.join("store.bin");
        let mut bytes = fs::read(&file).unwrap();
        let nanoseconds = bytes.len() - 4;
        bytes[nanoseconds..].copy_from_slice(&[0xff; 4]);
        fs::write(&file, &bytes).unwrap();

        match FileStore::open(&path) {
            Err(StoreError::InvalidData(message)) => {
                assert_eq!(message, "latency ceiling nanoseconds out of range");
            }
            other => panic!("expected invalid stored data, got {other:?}"),
        }

        fs::remove_dir_all(path).unwrap();
    }

    /// Registered ids are listable, in an order that does not move.
    ///
    /// Without this a consumer re-registers a byte-identical case to recover
    /// its id. The digest order is also what makes a gate's case order
    /// deterministic, which is why the approved suite is ordered the same way.
    #[test]
    fn registered_cases_are_listable_in_a_stable_order() {
        let path = temp_store("enumerate");
        let wordings = [
            "Evaluate the first run.",
            "Evaluate the second run.",
            "Evaluate the third run.",
        ];

        let (ids, listed) = {
            let mut store = FileStore::open(&path).unwrap();
            assert!(store.registered().is_empty(), "a fresh store listed cases");
            let ids: Vec<CaseId> = wordings
                .iter()
                .map(|wording| store.register(Case::new(*wording, ["recorded."])).unwrap())
                .collect();
            let listed = store.registered();
            // Repeating the call must not reorder it.
            assert_eq!(listed, store.registered());
            (ids, listed)
        };

        let mut expected = ids.clone();
        expected.sort_unstable_by_key(|id| id.digest());
        assert_eq!(listed, expected);

        // The order survives a reopen, and every listed id loads.
        let reopened = FileStore::open(&path).unwrap();
        assert_eq!(reopened.registered(), expected);
        for id in reopened.registered() {
            assert!(reopened.load(&id).is_ok());
        }

        // The in-memory backend lists the same thing.
        let mut memory = InMemoryStore::new();
        for wording in wordings {
            memory.register(Case::new(wording, ["recorded."])).unwrap();
        }
        assert_eq!(memory.registered(), expected);

        drop(reopened);
        fs::remove_dir_all(path).unwrap();
    }

    /// Registered pins are listable too, in the same unmoving order.
    ///
    /// A reviewer deciding what to approve has to see what the store holds,
    /// and a pin id is not recoverable from a case id.
    #[test]
    fn registered_pins_are_listable_in_a_stable_order() {
        let path = temp_store("enumerate-pins");
        let tools = [["search"], ["report"], ["deploy"]];

        let (ids, listed) = {
            let mut store = FileStore::open(&path).unwrap();
            assert!(store.pins().is_empty(), "a fresh store listed pins");
            let case_id = store.register(case()).unwrap();
            let ids: Vec<PinId> = tools
                .iter()
                .map(|tools| {
                    store
                        .register_pin(Pin::new(case_id, *tools, NO_REQUIREMENT, None))
                        .unwrap()
                })
                .collect();
            let listed = store.pins();
            assert_eq!(listed, store.pins());
            (ids, listed)
        };

        let mut expected = ids.clone();
        expected.sort_unstable_by_key(|id| id.digest());
        assert_eq!(listed, expected);

        let reopened = FileStore::open(&path).unwrap();
        assert_eq!(reopened.pins(), expected);
        for id in reopened.pins() {
            assert!(reopened.load_pinned(&id).is_ok());
        }

        let mut memory = InMemoryStore::new();
        let case_id = memory.register(case()).unwrap();
        for tools in tools {
            memory
                .register_pin(Pin::new(case_id, tools, NO_REQUIREMENT, None))
                .unwrap();
        }
        assert_eq!(memory.pins(), expected);

        drop(reopened);
        fs::remove_dir_all(path).unwrap();
    }

    /// Two writers against one store directory leave a log that still replays.
    ///
    /// Each writer opens its own handle, which is what a harness invoking the
    /// gate twice at once does. Both race the creation of the store and then
    /// append to it, and afterwards every record either writer wrote has to
    /// come back, because a log that only half replays is the failure the lock
    /// exists to prevent. Unlocked, this reports `unknown record type` from two
    /// writers that both wrote the header.
    ///
    /// The rounds are what makes it an instrument rather than an anecdote: one
    /// racing pair catches the defect only sometimes, so the test races a fresh
    /// store many times.
    #[test]
    fn two_writers_against_one_store_produce_a_replayable_log() {
        const ROUNDS: usize = 25;
        const WRITERS: [&str; 2] = ["first", "second"];

        for round in 0..ROUNDS {
            let path = temp_store(&format!("concurrent-{round}"));
            let directory = &path;
            let together = Barrier::new(WRITERS.len());
            let together = &together;

            std::thread::scope(|scope| {
                for writer in WRITERS {
                    scope.spawn(move || {
                        together.wait();
                        let mut store = FileStore::open(directory)
                            .unwrap_or_else(|error| panic!("round {round}, {writer}: {error}"));
                        let pinned = pin_case(
                            &mut store,
                            Case::new(format!("Evaluate the {writer} writer."), ["recorded."]),
                            ["search"],
                            NO_REQUIREMENT,
                            None,
                        );
                        store.approve(&pinned.pin_id()).unwrap();
                        let scorecard =
                            score_run(&passing_run(), std::slice::from_ref(&pinned), None);
                        store.record_run(passing_run()).unwrap();
                        store.save_scorecard(writer, &scorecard).unwrap();
                    });
                }
            });

            let reopened = FileStore::open(&path)
                .unwrap_or_else(|error| panic!("round {round} did not replay: {error}"));
            assert_eq!(reopened.registered().len(), WRITERS.len());
            assert_eq!(reopened.pins().len(), WRITERS.len());
            assert_eq!(reopened.prod().len(), WRITERS.len());
            for id in reopened.pins() {
                assert!(reopened.load_pinned(&id).is_ok());
            }
            for writer in WRITERS {
                assert!(
                    reopened.load_scorecard(writer).is_ok(),
                    "round {round} lost the {writer} writer's scorecard"
                );
            }

            drop(reopened);
            fs::remove_dir_all(path).unwrap();
        }
    }

    fn temp_store(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "hertz-evaluator-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn exercise_store<S>(store: &mut S) -> (PinId, PinId, Scorecard, RunId)
    where
        S: PinPromotion + ScorecardStore + RunStore,
    {
        let approved = pin_case(
            store,
            case(),
            ["search", "report"],
            ["plan", "search", "report"],
            Some(Duration::from_millis(100)),
        );
        assert_eq!(store.approve(&approved.pin_id()), Ok(Approval::Added));
        let unapproved = pin_case(
            store,
            Case::new(
                "Explain why the modified snapshot is safe.",
                ["The regression suite passed."],
            ),
            ["search", "report"],
            ["plan", "search", "report"],
            Some(Duration::from_millis(100)),
        );
        let scorecard = score_run(&passing_run(), std::slice::from_ref(&approved), None);
        let recorded = store.record_run(passing_run()).unwrap();
        assert_eq!(store.load_run(&recorded), Ok(passing_run()));
        store.save_scorecard("candidate", &scorecard).unwrap();
        (approved.pin_id(), unapproved.pin_id(), scorecard, recorded)
    }

    #[test]
    fn file_store_survives_a_new_instance() {
        let path = temp_store("reopen");
        let (approved, unapproved, expected_scorecard, recorded) = {
            let mut store = FileStore::open(&path).unwrap();
            exercise_store(&mut store)
        };

        let store = FileStore::open(&path).unwrap();
        assert_eq!(store.load_pinned(&approved).unwrap().case(), &case());
        assert_eq!(store.prod(), [approved]);
        assert!(store.load_pin(&unapproved).is_ok());
        let loaded = store.load_scorecard("candidate").unwrap();
        assert_eq!(loaded, expected_scorecard);
        assert_eq!(
            compare_scorecards(&loaded, Some(&expected_scorecard)),
            compare_scorecards(&expected_scorecard, Some(&expected_scorecard))
        );
        assert_eq!(store.load_run(&recorded), Ok(passing_run()));

        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn file_and_memory_backends_have_the_same_visible_results() {
        let path = temp_store("parity");
        let mut memory = InMemoryStore::new();
        let mut file = FileStore::open(&path).unwrap();
        let memory_result = exercise_store(&mut memory);
        let file_result = exercise_store(&mut file);

        assert_eq!(memory_result, file_result);
        assert_eq!(memory.prod(), file.prod());
        assert_eq!(memory.pins(), file.pins());
        assert_eq!(
            memory.load_pinned(&memory_result.0),
            file.load_pinned(&file_result.0)
        );
        assert_eq!(
            memory.load_run(&memory_result.3),
            file.load_run(&file_result.3)
        );
        assert_eq!(
            memory.prod_suite().unwrap(),
            file.prod_suite().unwrap(),
            "the two backends approved different suites"
        );
        assert_eq!(
            memory.load_scorecard("candidate"),
            file.load_scorecard("candidate")
        );

        drop(file);
        fs::remove_dir_all(path).unwrap();
    }
}
