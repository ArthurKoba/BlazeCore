use super::*;

fn catalog() -> Catalog {
    let config = serde_json::json!([
        {"client_group":"route", "type":"selector", "default":"east", "client_chains":[
            {"chain":[{"name":"east", "address":"127.0.0.1:1111", "protocol":{"type":"socks"}}]},
            {"chain":[{"name":"west", "address":"127.0.0.1:2222", "protocol":{"type":"socks"}}]}
        ]},
        {"client_group":"pool", "type":"round-robin", "client_chains":["direct"]},
        {"address":"127.0.0.1:0", "protocol":{"type":"socks"}, "rules":[
            {"mask":"0.0.0.0/0", "action":"allow", "client_chain":"route"}
        ]}
    ]);
    crate::config::create_server_configs(serde_json::from_value(config).unwrap())
        .unwrap()
        .catalog
        .unwrap()
}

#[test]
fn publication_busy_and_close_never_queue_a_late_selection() {
    let session = SessionSelection::new();
    assert_eq!(session.select("route", "west"), SelectorStatus::Starting);
    let catalog = catalog();
    let view = catalog.selection.clone();
    session.publish(Some(catalog)).unwrap();
    assert_eq!(view.snapshot()["route"], "east");
    assert_eq!(
        session.select("missing", "west"),
        SelectorStatus::UnknownGroup
    );
    assert_eq!(session.select("pool", "west"), SelectorStatus::NotSelector);
    assert_eq!(session.select("east", "west"), SelectorStatus::NotSelector);
    assert_eq!(
        session.select("route", "missing"),
        SelectorStatus::UnknownMember
    );
    {
        let _held = session.0.lock();
        assert_eq!(session.select("route", "west"), SelectorStatus::Busy);
    }
    assert_eq!(view.snapshot()["route"], "east");
    assert_eq!(session.select("route", "west"), SelectorStatus::Applied);
    assert_eq!(view.snapshot()["route"], "west");
    session.close();
    assert_eq!(session.select("route", "east"), SelectorStatus::NotRunning);
    assert!(session.publish(None).is_err());
    assert_eq!(view.snapshot()["route"], "west");
}

#[test]
fn close_serializes_with_concurrent_selectors() {
    let session = SessionSelection::new();
    let catalog = catalog();
    let view = catalog.selection.clone();
    session.publish(Some(catalog)).unwrap();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let session = &session;
            scope.spawn(move || {
                for _ in 0..100 {
                    let status = session.select("route", "west");
                    assert!(matches!(
                        status,
                        SelectorStatus::Applied | SelectorStatus::Busy | SelectorStatus::NotRunning
                    ));
                }
            });
        }
        session.close();
    });
    let snapshot = view.snapshot();
    assert_eq!(session.select("route", "east"), SelectorStatus::NotRunning);
    assert!(Arc::ptr_eq(&snapshot, &view.snapshot()));
}

#[test]
fn c_names_are_bounded_utf8_and_do_not_echo_values() {
    for name in ["", "\nsecret", "secret\0suffix"] {
        let value = std::ffi::CString::new(name);
        if let Ok(value) = value {
            assert_eq!(
                unsafe { blazecore_select_outbound(0, value.as_ptr(), c"west".as_ptr()) },
                -1
            );
        }
    }
    for bytes in [vec![b'x'; 129], vec![255, 0]] {
        assert_eq!(
            unsafe { blazecore_select_outbound(0, bytes.as_ptr().cast(), c"west".as_ptr()) },
            -1
        );
    }
    assert_eq!(
        unsafe { blazecore_select_outbound(0, std::ptr::null(), c"west".as_ptr()) },
        -1
    );
    assert_eq!(
        select_outbound(0, &"я".repeat(64), "west"),
        SelectorStatus::InvalidArgument
    );
    assert_eq!(
        blazecore_get_capabilities(),
        BLAZECORE_CAP_SELECTOR_CONTROL | BLAZECORE_CAP_NETWORK_CHANGE
    );
    assert_eq!(
        select_outbound(0, "route", "west"),
        SelectorStatus::NotRunning
    );
    assert_eq!(
        super::super::common::with_callback(|| select_outbound(0, "route", "west")),
        SelectorStatus::Busy
    );
}

mod traffic;
