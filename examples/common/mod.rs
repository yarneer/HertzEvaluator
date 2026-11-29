//! Reading a `hertz-run-v1` fixture, shared by the probes that need one.
//!
//! The format the `hertz` binary decodes, read here by hand for the same
//! reason the binary's decoder is private to it: a recorded run arrives from
//! outside, so the shape of the file is the command line's contract and not the
//! library's public API. An unknown key is refused here too, so a fixture that
//! drifts from the format fails the probe instead of quietly changing what it
//! probes.

use hertz_evaluator::RecordedRun;
use std::{fs, time::Duration};

const HEADER: &str = "hertz-run-v1";

/// Reads one of the recorded runs in `examples/fixtures`.
pub fn read_fixture(name: &str) -> Result<RecordedRun, String> {
    let path = format!("{}/examples/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let content = fs::read_to_string(path).map_err(|error| format!("{name}: {error}"))?;
    decode(&content).map_err(|error| format!("{name}: {error}"))
}

fn decode(text: &str) -> Result<RecordedRun, String> {
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err(format!("line 1 must be `{HEADER}`"));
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
            "elapsed_ms" if elapsed_ms.is_some() => {
                return Err(format!("line {number}: elapsed_ms appears more than once"))
            }
            "elapsed_ms" => {
                elapsed_ms = Some(
                    value
                        .parse()
                        .map_err(|error| format!("line {number}: elapsed_ms: {error}"))?,
                );
            }
            unknown => return Err(format!("line {number}: unknown key `{unknown}`")),
        }
    }

    Ok(RecordedRun::new(
        output.ok_or("no output= line")?,
        tools,
        steps,
        Duration::from_millis(elapsed_ms.ok_or("no elapsed_ms= line")?),
    ))
}
