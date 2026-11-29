use std::io;

use super::resolved::HopPlan;
#[cfg(test)]
use super::resolved::{ChainPlan, ChoicePlan};
use crate::option_util::{NoneOrSome, OneOrSome};

pub(super) fn map_one<T, U, E>(
    items: OneOrSome<T>,
    f: &mut impl FnMut(T) -> Result<U, E>,
) -> Result<OneOrSome<U>, E> {
    Ok(match items {
        OneOrSome::One(item) => OneOrSome::One(f(item)?),
        OneOrSome::Some(items) => {
            OneOrSome::Some(items.into_iter().map(f).collect::<Result<_, _>>()?)
        }
    })
}

pub(super) fn map_some<T, U, E>(
    items: NoneOrSome<T>,
    f: &mut impl FnMut(T) -> Result<U, E>,
) -> Result<NoneOrSome<U>, E> {
    Ok(match items {
        NoneOrSome::Unspecified => NoneOrSome::Unspecified,
        NoneOrSome::None => NoneOrSome::None,
        NoneOrSome::One(item) => NoneOrSome::One(f(item)?),
        NoneOrSome::Some(items) => {
            NoneOrSome::Some(items.into_iter().map(f).collect::<Result<_, _>>()?)
        }
    })
}

pub(super) fn clients<C: Sync>(hop: &HopPlan<C>) -> Box<dyn Iterator<Item = &C> + '_> {
    match hop {
        HopPlan::Single(client) => Box::new(std::iter::once(client)),
        HopPlan::Choice(choice) => Box::new(
            choice
                .members
                .iter()
                .flat_map(|chain| chain.hops.iter().flat_map(clients)),
        ),
    }
}

pub(super) fn visit_leaves<C: Send>(
    hop: &mut HopPlan<C>,
    f: &mut impl FnMut(&mut C) -> io::Result<()>,
) -> io::Result<()> {
    match hop {
        HopPlan::Single(client) => f(client),
        HopPlan::Choice(choice) => {
            for chain in &mut choice.members {
                for hop in chain.hops.iter_mut() {
                    visit_leaves(hop, f)?;
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
pub(super) fn pool_choice<C>(members: Vec<ChainPlan<C>>) -> HopPlan<C> {
    HopPlan::Choice(Box::new(ChoicePlan {
        name: String::new(),
        group_type: super::GroupType::RoundRobin,
        labels: (0..members.len()).map(|index| index.to_string()).collect(),
        members,
    }))
}
