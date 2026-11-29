//! The `hertz-run-v1` recorded-run format.
//!
//! ```text
//! hertz-run-v1
//! output=The regression suite passed.
//! tool=search
//! tool=report
//! step=plan
//! step=search
//! elapsed_ms=80
//! ```
//!
//! Repeated `tool=` and `step=` accumulate in order. Repeated `output=` lines
//! join with a newline, so a multi-line transcript needs no escaping. `output=`
//! and `elapsed_ms=` each appear at least once, and `elapsed_ms=` exactly once.
//!
//! Lines are split with [`str::lines`], which strips a trailing carriage
//! return, so a transcript whose line genuinely ends in `\r` does not survive
//! this format byte for byte. A required fact spanning that line break would
//! be compared against the stripped text. Everything else round-trips, and a
//! run recorded through this format re-scores identically.
//!
//! An unknown key is an error, never ignored. A typo'd `tols=` that was
//! silently dropped would leave the run's tool list empty, and the tool
//! requirement is stated by the pin rather than by the run, so the check would
//! be judged and reported as failed against a run that did use the tool. Either
//! way the verdict is decided by a typo, and a refusal names the typo instead.

use hertz_evaluator::RecordedRun;
use std::time::Duration;

const HEADER: &str = "hertz-run-v1";

/// Decodes one recorded run, or says which line was wrong and why.
pub(crate) fn recorded_run(text: &str) -> Result<RecordedRun, String> {
    let mut lines = text.lines();
    match lines.next() {
        Some(HEADER) => {}
        Some(other) => return Err(format!("line 1 must be `{HEADER}`, found `{other}`")),
        None => return Err(format!("the input is empty: line 1 must be `{HEADER}`")),
    }

    let mut output: Option<String> = None;
    let mut tools = Vec::new();
    let mut steps = Vec::new();
    let mut elapsed_ms: Option<u64> = None;

    for (number, line) in lines.enumerate().map(|(index, line)| (index + 2, line)) {
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {number}: `{line}` is not `key=value`"));
        };
        match key {
            "output" => match &mut output {
                Some(existing) => {
                    existing.push('\n');
                    existing.push_str(value);
                }
                None => output = Some(value.to_owned()),
            },
            "tool" => tools.push(value.to_owned()),
            "step" => steps.push(value.to_owned()),
            "elapsed_ms" => {
                if elapsed_ms.is_some() {
                    return Err(format!("line {number}: elapsed_ms appears more than once"));
                }
                elapsed_ms = Some(value.parse().map_err(|error| {
                    format!("line {number}: elapsed_ms `{value}` is not a count of milliseconds: {error}")
                })?);
            }
            unknown => {
                return Err(format!(
                    "line {number}: unknown key `{unknown}`. Accepting it silently would let a \
                     typo decide the verdict, so {HEADER} refuses one. The keys are output, \
                     tool, step and elapsed_ms"
                ))
            }
        }
    }

    let output = output.ok_or_else(|| {
        "no output= line. A run with an empty transcript is written `output=`".to_owned()
    })?;
    let elapsed_ms =
        elapsed_ms.ok_or_else(|| "no elapsed_ms= line: a run has an elapsed time".to_owned())?;

    Ok(RecordedRun::new(
        output,
        tools,
        steps,
        Duration::from_millis(elapsed_ms),
    ))
}

#[cfg(test)]
mod tests {
    use super::recorded_run;
    use hertz_evaluator::RecordedRun;
    use std::time::Duration;

    fn run(output: &str, tools: &[&str], steps: &[&str], elapsed_ms: u64) -> RecordedRun {
        RecordedRun::new(
            output,
            tools.iter().copied(),
            steps.iter().copied(),
            Duration::from_millis(elapsed_ms),
        )
    }

    #[test]
    fn the_documented_example_decodes_to_the_run_it_describes() {
        let decoded = recorded_run(
            "hertz-run-v1\n\
             output=The regression suite passed.\n\
             tool=search\n\
             tool=report\n\
             step=plan\n\
             step=search\n\
             elapsed_ms=80\n",
        )
        .unwrap();
        assert_eq!(
            decoded,
            run(
                "The regression suite passed.",
                &["search", "report"],
                &["plan", "search"],
                80
            )
        );
    }

    #[test]
    fn an_unknown_key_is_refused_and_named() {
        let error =
            recorded_run("hertz-run-v1\noutput=x\ntols=search\nelapsed_ms=1\n").unwrap_err();
        assert!(error.contains("line 3"), "{error}");
        assert!(error.contains("unknown key `tols`"), "{error}");
    }

    #[test]
    fn repeated_tool_and_step_lines_accumulate_in_order() {
        let decoded = recorded_run(
            "hertz-run-v1\noutput=x\ntool=b\ntool=a\nstep=two\nstep=one\nelapsed_ms=1\n",
        )
        .unwrap();
        assert_eq!(decoded, run("x", &["b", "a"], &["two", "one"], 1));
    }

    #[test]
    fn repeated_output_lines_join_with_a_newline() {
        let decoded =
            recorded_run("hertz-run-v1\noutput=first\noutput=second\nelapsed_ms=1\n").unwrap();
        assert_eq!(decoded, run("first\nsecond", &[], &[], 1));
    }

    #[test]
    fn a_value_may_contain_an_equals_sign() {
        let decoded = recorded_run("hertz-run-v1\noutput=a=b=c\nelapsed_ms=1\n").unwrap();
        assert_eq!(decoded, run("a=b=c", &[], &[], 1));
    }

    #[test]
    fn an_empty_output_value_is_an_empty_transcript_and_not_a_missing_one() {
        let decoded = recorded_run("hertz-run-v1\noutput=\nelapsed_ms=1\n").unwrap();
        assert_eq!(decoded, run("", &[], &[], 1));
    }

    #[test]
    fn a_run_that_used_no_tool_and_recorded_no_step_decodes() {
        let decoded = recorded_run("hertz-run-v1\noutput=x\nelapsed_ms=0\n").unwrap();
        assert_eq!(decoded, run("x", &[], &[], 0));
    }

    #[test]
    fn a_missing_header_is_refused() {
        let error = recorded_run("output=x\nelapsed_ms=1\n").unwrap_err();
        assert!(error.contains("line 1 must be `hertz-run-v1`"), "{error}");
        assert!(recorded_run("").is_err());
    }

    #[test]
    fn the_old_comma_joined_format_no_longer_decodes() {
        let error = recorded_run(
            "output=The regression suite passed.\n\
             tools=search,report\n\
             trajectory=plan,search,report,finish\n\
             elapsed_ms=80\n",
        )
        .unwrap_err();
        assert!(error.contains("line 1"), "{error}");
    }

    #[test]
    fn elapsed_ms_appears_exactly_once() {
        assert!(recorded_run("hertz-run-v1\noutput=x\n")
            .unwrap_err()
            .contains("no elapsed_ms="));
        let twice =
            recorded_run("hertz-run-v1\noutput=x\nelapsed_ms=1\nelapsed_ms=2\n").unwrap_err();
        assert!(twice.contains("more than once"), "{twice}");
    }

    #[test]
    fn a_missing_output_line_is_refused() {
        let error = recorded_run("hertz-run-v1\nelapsed_ms=1\n").unwrap_err();
        assert!(error.contains("no output= line"), "{error}");
    }

    #[test]
    fn an_elapsed_ms_that_is_not_milliseconds_is_refused() {
        let error = recorded_run("hertz-run-v1\noutput=x\nelapsed_ms=soon\n").unwrap_err();
        assert!(error.contains("line 3"), "{error}");
        assert!(error.contains("`soon`"), "{error}");
    }

    #[test]
    fn a_line_without_an_equals_sign_is_refused() {
        let error = recorded_run("hertz-run-v1\noutput=x\nelapsed_ms=1\ntrailing\n").unwrap_err();
        assert!(error.contains("line 4"), "{error}");
        assert!(error.contains("not `key=value`"), "{error}");
    }

    #[test]
    fn a_blank_line_is_refused_rather_than_skipped() {
        let error = recorded_run("hertz-run-v1\noutput=x\n\nelapsed_ms=1\n").unwrap_err();
        assert!(error.contains("line 3"), "{error}");
    }

    #[test]
    fn carriage_returns_from_a_windows_recorder_are_not_part_of_a_value() {
        let decoded =
            recorded_run("hertz-run-v1\r\noutput=x\r\ntool=search\r\nelapsed_ms=1\r\n").unwrap();
        assert_eq!(decoded, run("x", &["search"], &[], 1));
    }
}
