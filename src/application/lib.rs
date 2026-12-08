//! Runtime-independent application scenarios and their effect ports.
#![forbid(unsafe_code)]

pub mod admission;
pub mod compile_plan;
pub mod connection_observations;
pub mod datagram_association;
pub mod datagram_setup;
pub mod desktop_initial;
pub mod graph;
pub mod group_selection;
pub mod ingress;
pub mod outbound_selection;
pub mod packet_routing;
pub mod probe;
pub mod probe_scheduler;
pub mod route_preparation;
pub mod routing;
pub mod rule_source;
pub mod runtime;
pub mod runtime_preparation;
pub mod selection;
