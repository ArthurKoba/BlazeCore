//! Authorization and route ordering for individual IP packets.

use blazecore_domain::packet_routing::Forward;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    Block,
    Local,
    Unreachable,
    Forward(Forward),
}

pub trait Context {
    fn authenticated_source(&self) -> bool;
    fn excluded_destination(&self) -> bool;
    fn select_route(&self) -> Selection;
    fn permits_egress(&self, route: Forward) -> bool;
}

pub fn decide(context: &impl Context) -> Selection {
    if !context.authenticated_source() || context.excluded_destination() {
        return Selection::Block;
    }
    match context.select_route() {
        Selection::Forward(route) if !context.permits_egress(route) => Selection::Block,
        decision => decision,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blazecore_domain::packet_routing::{Kind, Port};

    struct Packet {
        source: bool,
        excluded: bool,
        egress: bool,
    }
    impl Context for Packet {
        fn authenticated_source(&self) -> bool {
            self.source
        }
        fn excluded_destination(&self) -> bool {
            self.excluded
        }
        fn select_route(&self) -> Selection {
            Selection::Forward(Forward::between(Port(0), Kind::Tunnel, Kind::Tunnel))
        }
        fn permits_egress(&self, _: Forward) -> bool {
            self.egress
        }
    }
    #[test]
    fn both_sides_of_the_route_remain_authorized() {
        for (source, excluded, egress, forward) in [
            (true, false, true, true),
            (false, false, true, false),
            (true, true, true, false),
            (true, false, false, false),
        ] {
            assert_eq!(
                matches!(
                    decide(&Packet {
                        source,
                        excluded,
                        egress
                    }),
                    Selection::Forward(_)
                ),
                forward
            );
        }
    }
}
