//! Pure matching algorithms for destination and traffic predicates.
#![forbid(unsafe_code)]

pub mod budget;
pub mod compile;
pub mod ip;
pub mod names;
mod predicate;

pub use blazecore_domain::routing::Outcome;
pub use predicate::{Dependencies, Network, Predicate, Protocol, Traffic};
