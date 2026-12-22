//! Every state this tool can end in, and the one mapping from a state to a
//! process exit code.
//!
//! Private to the binary. A harness depends on the exit code and on the JSON
//! `status` field, not on a Rust type, so putting `Status` on the library's
//! public API would publish an interface nobody calls and freeze a mapping that
//! belongs to the command line.

/// What this tool concluded, one variant per state it can distinguish.
///
/// The exit code is a documented coarsening of this, not an isomorphism with
/// it. [`Status::Passed`], [`Status::Improved`] and [`Status::Unchanged`] all
/// exit `0`, because `0` is the one convention every harness already knows and
/// a harness written as `if status != 0` must not fail a run that improved. The
/// exact state travels in the JSON `status` field, which is
/// [`Status::name`].
///
/// What the mapping must never do is put a closed gate on `0`, put a verdict at
/// `64` or above, or give two different closed verdicts the same code.
/// `two_closed_verdicts_never_share_a_code` and
/// `no_verdict_lands_in_the_tool_failure_range` hold the last two as
/// predicates over [`Status::ALL`]; the first is held only by the golden table
/// in `report.rs`, which pins each state's whole report. "Never put an open
/// gate on a nonzero code" is not in the list because it cannot fail:
/// `gate_open` is defined as `code() == 0`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Status {
    /// The command did what was asked and reached no verdict about a run:
    /// `pin`, `approve`, `demote`, `list`, `help`.
    Ok,
    /// Every scored pin passed a requirement it stated. Gate open.
    Passed,
    /// The candidate passed more stated requirements than the baseline, and
    /// missed none. Gate open.
    Improved,
    /// The candidate passed as many stated requirements as the baseline, and
    /// missed none. Gate open.
    Unchanged,
    /// The candidate passed fewer stated requirements than the baseline.
    Regressed,
    /// The two scorecards did not judge the same things, so their passed-check
    /// counts are not a delta.
    Incomparable,
    /// No baseline was saved under that name.
    FirstRun,
    /// No baseline was saved under that name and `--allow-first-run` was given.
    ///
    /// A separate variant rather than a parameter on [`Status::code`], so the
    /// whole mapping stays one `match` over one type. It reports the same
    /// `status` name as [`Status::FirstRun`], because the flag relaxes what the
    /// gate does about a first run and not what happened: a harness reading the
    /// JSON still sees that there was no baseline.
    FirstRunAllowed,
    /// Some check missed a requirement its pin stated.
    CheckFailed,
    /// Nothing failed and nothing was judged: an empty scorecard, or a scored
    /// pin that stated no requirement at all.
    NoEvidence,
    /// A run bundle is structurally valid and all expected samples are complete.
    BundleComplete,
    /// A run bundle is structurally valid, but some expected samples are missing or pending.
    BundleIncomplete,
    /// A run bundle failed structural, format, digest, or schema validation.
    BundleInvalid,
    /// The arguments were not a command this tool has, or named something it
    /// refuses to do.
    Usage,
    /// An input file was present but could not be decoded.
    DataError,
    /// An input file, a pin, a case or a named scorecard was missing.
    NoInput,
    /// The store could not be opened, read, locked, replayed or appended to.
    StoreFailed,
    /// The report could not be written to the output given.
    ///
    /// Shares `74` with [`Status::StoreFailed`]: both are an I/O failure that
    /// reached no verdict, and this one cannot be distinguished in the JSON
    /// because the JSON is what failed to arrive.
    IoFailed,
}

impl Status {
    /// Returns the process exit code for this status.
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Ok
            | Self::Passed
            | Self::Improved
            | Self::Unchanged
            | Self::FirstRunAllowed
            | Self::BundleComplete => 0,
            Self::Regressed => 1,
            Self::Incomparable => 2,
            Self::FirstRun => 3,
            Self::CheckFailed => 4,
            Self::NoEvidence => 5,
            Self::BundleIncomplete => 6,
            Self::BundleInvalid => 7,
            // sysexits.h, so that a shell's own conventions for a failed
            // command cannot collide with a verdict about a run.
            Self::Usage => 64,
            Self::DataError => 65,
            Self::NoInput => 66,
            Self::StoreFailed | Self::IoFailed => 74,
        }
    }

    /// Returns the stable name this status carries in the JSON `status` field.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Ok => "Ok",
            Self::Passed => "Passed",
            Self::Improved => "Improved",
            Self::Unchanged => "Unchanged",
            Self::Regressed => "Regressed",
            Self::Incomparable => "Incomparable",
            Self::FirstRun | Self::FirstRunAllowed => "FirstRun",
            Self::CheckFailed => "CheckFailed",
            Self::NoEvidence => "NoEvidence",
            Self::BundleComplete => "complete",
            Self::BundleIncomplete => "incomplete",
            Self::BundleInvalid => "invalid",
            Self::Usage => "Usage",
            Self::DataError => "DataError",
            Self::NoInput => "NoInput",
            Self::StoreFailed => "StoreFailed",
            Self::IoFailed => "IoFailed",
        }
    }
}

/// The three predicates the exit code table has to satisfy, and the list it is
/// checked over. Nothing on the command line's own path needs them: `code` and
/// `name` are the whole contract, and these say what the table means.
#[cfg(test)]
impl Status {
    pub(crate) const ALL: [Status; 18] = [
        Status::Ok,
        Status::Passed,
        Status::Improved,
        Status::Unchanged,
        Status::Regressed,
        Status::Incomparable,
        Status::FirstRun,
        Status::FirstRunAllowed,
        Status::CheckFailed,
        Status::NoEvidence,
        Status::BundleComplete,
        Status::BundleIncomplete,
        Status::BundleInvalid,
        Status::Usage,
        Status::DataError,
        Status::NoInput,
        Status::StoreFailed,
        Status::IoFailed,
    ];

    /// Returns whether this status lets a gate open.
    pub(crate) const fn gate_open(self) -> bool {
        self.code() == 0
    }

    /// Returns whether the tool failed without reaching a verdict.
    pub(crate) const fn tool_failed(self) -> bool {
        self.code() >= 64
    }
}

#[cfg(test)]
mod tests {
    use super::Status;

    #[test]
    fn the_exit_code_table_is_exactly_this() {
        let table = [
            (Status::Ok, 0),
            (Status::Passed, 0),
            (Status::Improved, 0),
            (Status::Unchanged, 0),
            (Status::FirstRunAllowed, 0),
            (Status::Regressed, 1),
            (Status::Incomparable, 2),
            (Status::FirstRun, 3),
            (Status::CheckFailed, 4),
            (Status::NoEvidence, 5),
            (Status::BundleComplete, 0),
            (Status::BundleIncomplete, 6),
            (Status::BundleInvalid, 7),
            (Status::Usage, 64),
            (Status::DataError, 65),
            (Status::NoInput, 66),
            (Status::StoreFailed, 74),
            (Status::IoFailed, 74),
        ];
        assert_eq!(table.len(), Status::ALL.len());
        for (status, code) in table {
            assert_eq!(status.code(), code, "{}", status.name());
        }
    }

    #[test]
    fn an_improved_run_and_an_unchanged_run_both_open_the_gate() {
        assert!(Status::Improved.gate_open());
        assert!(Status::Unchanged.gate_open());
        assert_eq!(Status::Improved.code(), Status::Unchanged.code());
    }

    #[test]
    fn allowing_a_first_run_relaxes_the_code_and_not_the_reported_state() {
        assert_eq!(Status::FirstRun.code(), 3);
        assert_eq!(Status::FirstRunAllowed.code(), 0);
        assert_eq!(Status::FirstRunAllowed.name(), Status::FirstRun.name());
        assert_eq!(Status::FirstRunAllowed.name(), "FirstRun");
    }

    #[test]
    fn two_closed_verdicts_never_share_a_code() {
        let closed: Vec<Status> = Status::ALL
            .into_iter()
            .filter(|status| !status.gate_open() && !status.tool_failed())
            .collect();
        for (index, left) in closed.iter().enumerate() {
            for right in &closed[index + 1..] {
                assert_ne!(
                    left.code(),
                    right.code(),
                    "{} and {} share a code",
                    left.name(),
                    right.name()
                );
            }
        }
    }

    #[test]
    fn no_verdict_lands_in_the_tool_failure_range() {
        for status in Status::ALL {
            let verdict = matches!(
                status,
                Status::Ok
                    | Status::Passed
                    | Status::Improved
                    | Status::Unchanged
                    | Status::FirstRunAllowed
                    | Status::Regressed
                    | Status::Incomparable
                    | Status::FirstRun
                    | Status::CheckFailed
                    | Status::NoEvidence
                    | Status::BundleComplete
                    | Status::BundleIncomplete
                    | Status::BundleInvalid
            );
            assert_eq!(verdict, !status.tool_failed(), "{}", status.name());
            assert!(
                status.code() <= 7 || status.code() >= 64,
                "{}",
                status.name()
            );
        }
    }

    #[test]
    fn every_status_has_a_name_and_a_tool_failure_never_opens_the_gate() {
        for status in Status::ALL {
            assert!(!status.name().is_empty());
            assert!(!(status.tool_failed() && status.gate_open()));
        }
    }
}
