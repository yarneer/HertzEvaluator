//! `hertz-eval-bundle-v1` contract, strict JSON/JSONL parser, and offline verifier.

pub mod fs;
pub mod json;
pub mod projection;
pub mod reconcile;
pub mod schema;
pub mod state;
pub mod verify;

pub use projection::{
    decode_v1_run, encode_v1_run, extract_projectable_sample, reconstruct_recorded_run,
    ExtractRunError, NonProjectableReason, ProjectionOutcome,
};
pub use schema::{
    BundleError, BundleErrorCode, BundleManifest, BundlePolicy, BundleStatus, CapabilityDecl,
    CapabilityState, ErrorLocator, EventKind, EventRecord, ExpectedState, IncompleteFinding,
    LabelsSet, ManifestFile, OptionalV1Projection, PinsSet, PreregisteredSample, PreregisteredSet,
    RunRecord, SampleKey, SchemaError, SeqGap, VerifyReport, EVIDENCE_DISCLAIMER, FORMAT_VERSION,
};
pub use state::{AttemptVerdict, HostStatus};
pub use verify::verify_bundle;
