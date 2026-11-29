use super::*;

#[test]
fn managed_topology_requires_restart_only_when_presence_or_value_changes() {
    assert_eq!(check_managed_topology::<u8>(None, None), Ok(()));
    assert_eq!(check_managed_topology(Some(&1), Some(&1)), Ok(()));
    assert_eq!(
        check_managed_topology(None, Some(&1)),
        Err(ManagedTopologyChange::Enable),
    );
    assert_eq!(
        check_managed_topology(Some(&1), None),
        Err(ManagedTopologyChange::Change),
    );
    assert_eq!(
        check_managed_topology(Some(&1), Some(&2)),
        Err(ManagedTopologyChange::Change),
    );
}
