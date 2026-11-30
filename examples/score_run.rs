mod common;

use common::read_fixture;
use hertz_evaluator::{
    score_run, Case, CaseStore, CheckKind, CheckOutcome, InMemoryStore, Pin, PinPromotion,
    PinStore, PinnedCase, RecordedRun, Scorecard,
};
use std::{hint::black_box, process::ExitCode, time::Duration, time::Instant};

const FIXTURES: [(&str, Option<CheckKind>); 5] = [
    ("pass.run", None),
    ("fail_fact.run", Some(CheckKind::RequiredFacts)),
    ("fail_tool.run", Some(CheckKind::RequiredTools)),
    ("fail_trajectory.run", Some(CheckKind::Trajectory)),
    ("fail_latency.run", Some(CheckKind::Latency)),
];

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        Some("--bench-1000") => bench_1000(),
        Some("--bench-runs-10k") => bench_runs_10k(),
        _ => demonstrate(),
    };

    match result {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("scoring probe failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn demonstrate() -> Result<String, String> {
    let (store, pinned) = pinned_case()?;
    let prod_before = store.prod();
    let mut output = format!("prod before: {}\n", store.prod().len());

    for (name, expected_failure) in FIXTURES {
        let run = read_fixture(name)?;
        let first = score_run(&run, std::slice::from_ref(&pinned), None);
        let second = score_run(&run, std::slice::from_ref(&pinned), None);
        if first != second {
            return Err(format!("{name} produced different scorecards"));
        }

        let failed: Vec<_> = first.cases()[0]
            .checks()
            .iter()
            .filter(|check| check.failed())
            .map(|check| check.kind())
            .collect();
        let expected: Vec<_> = expected_failure.into_iter().collect();
        if failed != expected {
            return Err(format!("{name} failed {failed:?}, expected {expected:?}"));
        }
        output.push_str(&render(name, &first));
    }

    if store.prod() != prod_before {
        return Err("scoring changed prod".into());
    }
    output.push_str(&format!("prod after: {}\n", store.prod().len()));
    Ok(output)
}

fn bench_runs_10k() -> Result<String, String> {
    const RUNS: usize = 10_000;
    let started = Instant::now();
    for index in 0..RUNS {
        black_box(
            RecordedRun::new(
                format!("Recorded run number {index} completed."),
                ["search", "report"],
                ["plan", "search", "report", "finish"],
                Duration::from_millis(index as u64),
            )
            .id(),
        );
    }
    Ok(format!(
        "constructed {} recorded runs in {:.3?}\n",
        RUNS,
        started.elapsed()
    ))
}

fn bench_1000() -> Result<String, String> {
    let (_, pinned) = pinned_case()?;
    let run = read_fixture("pass.run")?;
    let started = Instant::now();
    for _ in 0..1_000 {
        if !score_run(&run, std::slice::from_ref(&pinned), None).passed() {
            return Err("passing fixture failed during benchmark".into());
        }
    }
    Ok(format!(
        "scored 1000 recorded runs in {:.3?}\n",
        started.elapsed()
    ))
}

fn pinned_case() -> Result<(InMemoryStore, PinnedCase), String> {
    let case = Case::new(
        "Evaluate a recorded deployment check.",
        ["The regression suite passed."],
    );
    let mut store = InMemoryStore::new();
    let id = store.register(case).map_err(|error| error.to_string())?;
    let pin_id = store
        .register_pin(Pin::new(
            id,
            ["search", "report"],
            ["plan", "search", "report"],
            Some(Duration::from_millis(100)),
        ))
        .map_err(|error| error.to_string())?;
    let pinned = store
        .load_pinned(&pin_id)
        .map_err(|error| error.to_string())?;
    Ok((store, pinned))
}

fn label(outcome: CheckOutcome) -> &'static str {
    match outcome {
        CheckOutcome::Passed => "pass",
        CheckOutcome::Failed => "fail",
        CheckOutcome::NotEvaluated => "not-evaluated",
    }
}

fn render(name: &str, scorecard: &Scorecard) -> String {
    let checks = scorecard.cases()[0]
        .checks()
        .iter()
        .map(|check| format!("{:?}={}", check.kind(), label(check.outcome())))
        .collect::<Vec<_>>()
        .join(",");
    format!("{name}: {checks}\n")
}
