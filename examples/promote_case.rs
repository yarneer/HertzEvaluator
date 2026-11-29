use hertz_evaluator::{
    Approval, Case, CaseStore, InMemoryStore, Pin, PinPromotion, PinStore, StoreError,
};
use std::{process::ExitCode, time::Instant};

fn main() -> ExitCode {
    let result = if std::env::args().nth(1).as_deref() == Some("--bench-1k") {
        bench_1k()
    } else {
        demonstrate_promotion()
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("promotion example failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn demonstrate_promotion() -> Result<(), StoreError> {
    let mut store = InMemoryStore::new();
    let first = Case::new("Evaluate the approved run.", ["The run passed."]);
    let unreviewed = Case::new("Evaluate the unreviewed run.", ["The run was recorded."]);
    let first_case = store.register(first)?;
    let unreviewed_case = store.register(unreviewed)?;
    let first_pin = store.register_pin(Pin::new(first_case, ["search"], ["plan"], None))?;
    let unreviewed_pin =
        store.register_pin(Pin::new(unreviewed_case, ["search"], ["plan"], None))?;

    assert_eq!(store.approve(&first_pin)?, Approval::Added);
    assert_eq!(store.prod(), [first_pin]);
    assert_eq!(store.approved(&unreviewed_case), None);
    println!("prod after approval: {first_pin}");

    let missing = Pin::new(first_case, ["unregistered"], ["plan"], None).id();
    assert_eq!(
        store.approve(&missing),
        Err(StoreError::PinNotFound(missing))
    );
    println!("unregistered promotion rejected: {missing}");

    let stricter =
        store.register_pin(Pin::new(first_case, ["search", "report"], ["plan"], None))?;
    assert_eq!(store.approve(&stricter)?, Approval::Superseded(first_pin));
    assert_eq!(store.prod(), [stricter]);
    println!("prod after a stricter pin superseded it: {stricter}");

    store.demote(&stricter)?;
    assert!(store.prod().is_empty());
    assert!(store.load_pin(&stricter).is_ok());
    assert!(store.load_pin(&unreviewed_pin).is_ok());
    println!("prod after demotion: empty");
    Ok(())
}

fn bench_1k() -> Result<(), StoreError> {
    const CASE_COUNT: usize = 1_000;
    let mut store = InMemoryStore::new();

    let register_started = Instant::now();
    let pins = (0..CASE_COUNT)
        .map(|index| {
            let case = store.register(Case::new(
                format!("Evaluate promotion candidate {index}."),
                [format!("Candidate {index} passed.")],
            ))?;
            store.register_pin(Pin::new(case, ["search"], ["plan"], None))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let register_elapsed = register_started.elapsed();

    let promotion_started = Instant::now();
    for pin in &pins {
        store.approve(pin)?;
        store.demote(pin)?;
    }
    let promotion_elapsed = promotion_started.elapsed();

    assert!(store.prod().is_empty());
    println!("registered {CASE_COUNT} cases and pins in {register_elapsed:.3?}");
    println!("approved and demoted {CASE_COUNT} pins in {promotion_elapsed:.3?}");
    Ok(())
}
