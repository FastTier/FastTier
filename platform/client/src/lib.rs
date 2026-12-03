//! FastTier control protocol v2 client.
//!
//! Enrols a device, follows the platform's network map, and compiles every
//! network into an `easytier-core` instance config. Starting and stopping the
//! instances is left to an [`Applier`], so this crate does not link the core.

pub mod client;
pub mod compile;
pub mod enroll;
pub mod runner;
pub mod ssh;
pub mod state;
pub mod types;
pub mod upgrade;

pub use client::{ControlClient, ControlError};
pub use runner::{Applier, Counters, Options, Plan, Runner, Transport};
pub use state::State;
