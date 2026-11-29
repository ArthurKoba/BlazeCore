//! Select one complete path using the outer group policy and scoped effects.
use blazecore_domain::group_selection::{Cursor, GroupError, GroupPlan, Purpose};

pub trait CursorEffects {
    fn next(&mut self, cursor: Cursor) -> u32;
}
pub trait PathEffects {
    type Path;
    type Error;
    fn select(&mut self, index: usize, require_udp: bool) -> Result<Self::Path, Self::Error>;
    fn touch_automatic(&mut self, path: &Self::Path);
}
#[derive(Debug, PartialEq, Eq)]
pub enum SelectionError<E> {
    Group(GroupError),
    Path(E),
}
pub fn select<P: PathEffects>(
    plan: &GroupPlan,
    purpose: Purpose,
    cursors: &mut impl CursorEffects,
    paths: &mut P,
) -> Result<P::Path, SelectionError<P::Error>> {
    plan.preflight(purpose).map_err(SelectionError::Group)?;
    let ticket = cursors.next(purpose.cursor());
    let path = paths
        .select(plan.index(purpose, ticket), purpose.requires_udp())
        .map_err(SelectionError::Path)?;
    if purpose == Purpose::DnsDirectInterface {
        paths.touch_automatic(&path);
    }
    Ok(path)
}
#[cfg(test)]
mod tests;
