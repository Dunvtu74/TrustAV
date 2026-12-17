//! TrustAV scanning engine: file typing, YARA-X signatures, static heuristics,
//! authenticode reputation, archive inspection and confidence-based scoring.

pub mod archive;
pub mod cache;
pub mod engine;
pub mod filetype;
pub mod linkcheck;
pub mod lnk;
pub mod model;
pub mod ooxml;
pub mod pe;
pub mod score;
pub mod script;
pub mod strings;

pub use cache::ScanCache;
pub use engine::{sha256_hex, Engine, EngineError, READ_LIMIT};
pub use linkcheck::LinkCheckResult;
pub use model::{Evidence, ScanResult, Verdict};
