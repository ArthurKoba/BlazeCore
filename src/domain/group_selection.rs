//! Ordered alternatives and capability preflight for an outer chain group.
#[derive(Debug, Clone, Copy)]
pub struct ChainCapabilities {
    pub udp: bool,
    pub direct_only: bool,
    pub may_direct: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Tcp,
    Udp,
    DnsDirectInterface,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cursor {
    Tcp,
    Udp,
}
impl Purpose {
    pub fn cursor(self) -> Cursor {
        match self {
            Self::Tcp => Cursor::Tcp,
            Self::Udp | Self::DnsDirectInterface => Cursor::Udp,
        }
    }
    pub fn requires_udp(self) -> bool {
        self != Self::Tcp
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupError {
    Empty,
    UnsupportedUdp,
    DnsRequiresDirect,
}
#[derive(Debug)]
pub struct GroupPlan {
    count: usize,
    udp: Vec<usize>,
    direct_only: bool,
    may_direct: bool,
}
impl GroupPlan {
    pub fn new(chains: impl IntoIterator<Item = ChainCapabilities>) -> Result<Self, GroupError> {
        let mut plan = Self {
            count: 0,
            udp: Vec::new(),
            direct_only: true,
            may_direct: false,
        };
        for chain in chains {
            if chain.udp {
                plan.udp.push(plan.count);
            }
            plan.count += 1;
            plan.direct_only &= chain.direct_only;
            plan.may_direct |= chain.may_direct;
        }
        if plan.count == 0 {
            return Err(GroupError::Empty);
        }
        Ok(plan)
    }
    pub fn udp_indices(&self) -> &[usize] {
        &self.udp
    }
    pub fn direct_only(&self) -> bool {
        self.direct_only
    }
    pub fn may_direct(&self) -> bool {
        self.may_direct
    }
    pub fn preflight(&self, purpose: Purpose) -> Result<(), GroupError> {
        match purpose {
            Purpose::Udp if self.udp.is_empty() => Err(GroupError::UnsupportedUdp),
            Purpose::DnsDirectInterface if !self.direct_only => Err(GroupError::DnsRequiresDirect),
            _ => Ok(()),
        }
    }
    /// The caller performs preflight before obtaining its wrapping u32 ticket.
    pub fn index(&self, purpose: Purpose, ticket: u32) -> usize {
        match purpose {
            Purpose::Udp => self.udp[ticket as usize % self.udp.len()],
            Purpose::Tcp | Purpose::DnsDirectInterface => ticket as usize % self.count,
        }
    }
}
#[cfg(test)]
mod tests;
