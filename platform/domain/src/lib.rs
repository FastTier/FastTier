//! Platform domain logic that must behave identically in every backend.
//!
//! The crate has no I/O. The Rust backend links it directly; the Cloudflare
//! Worker loads the `wasm32-unknown-unknown` build and calls [`dispatch`]
//! through the JSON C ABI in `wasm_abi`.

pub mod access;
pub mod acl;
pub mod dispatch;
pub mod ipam;
pub mod jwt;
pub mod totp;
pub mod limits;
pub mod payments;
pub mod plugins;
pub mod pricing;
pub mod scheduler;
pub mod wg;

#[cfg(target_arch = "wasm32")]
mod wasm_abi;

pub use dispatch::dispatch;
