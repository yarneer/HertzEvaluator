//! `hertz-eval-bundle-v1` contract, strict JSON/JSONL parser, and offline verifier.

pub mod fs;
pub mod json;
pub mod schema;
pub mod verify;

pub use schema::{
    BundleError, BundleErrorCode, BundleManifest, BundleStatus, CapabilityDecl, CapabilityState,
    ErrorLocator, EventKind, EventRecord, ManifestFile, OptionalV1Projection, PreregisteredSample,
    PreregisteredSet, RunRecord, SampleKey, SchemaError, VerifyReport, EVIDENCE_DISCLAIMER,
    FORMAT_VERSION,
};
pub use verify::verify_bundle;
