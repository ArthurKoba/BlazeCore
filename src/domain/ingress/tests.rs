use super::*;
#[test]
fn committed_reply_never_permits_a_second_failure_reply() {
    let mut reply = ReplyCheckpoint::Pending;
    assert!(reply.may_fail());
    reply.commit();
    assert!(!reply.may_fail());
    reply.commit();
    assert_eq!(reply, ReplyCheckpoint::Committed);
}
