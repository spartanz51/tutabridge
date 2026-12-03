//! Fork-only (kuro) IMAP tests: login lockout. Kept apart from the session
//! tests so upstream appending tests there never conflicts with them.

use crate::imap::session::tests::MockBackend;
use crate::imap::session::ImapSession;
use crate::sync::MailStore;
use std::sync::Arc;

#[tokio::test]
async fn repeated_wrong_passwords_lock_the_client_out() {
    use crate::auth_guard::{AuthGuard, PeerGuard};

    let store = MailStore::new();
    let backend = Arc::new(MockBackend::new());
    let peer = PeerGuard::new(
        Arc::new(AuthGuard::in_memory()),
        std::net::IpAddr::from([203, 0, 113, 1]),
        "IMAP",
    );
    let mut session = ImapSession::new(store, backend, Some("right".to_string()), None)
        .with_peer_guard(peer);

    for i in 1..=4 {
        let resp = session
            .handle_command(&format!(r#"a{i} LOGIN "user" "wrong""#))
            .await;
        assert!(resp[0].contains("AUTHENTICATIONFAILED"), "attempt {i}");
    }

    // Locked out now: even the right password is refused unexamined.
    let resp = session.handle_command(r#"a5 LOGIN "user" "right""#).await;
    assert!(resp[0].contains("NO [UNAVAILABLE]"), "{}", resp[0]);
}

#[tokio::test]
async fn a_right_password_clears_earlier_failures() {
    use crate::auth_guard::{AuthGuard, PeerGuard};

    let store = MailStore::new();
    let backend = Arc::new(MockBackend::new());
    let peer = PeerGuard::new(
        Arc::new(AuthGuard::in_memory()),
        std::net::IpAddr::from([203, 0, 113, 2]),
        "IMAP",
    );
    let mut session = ImapSession::new(store, backend, Some("right".to_string()), None)
        .with_peer_guard(peer);

    for i in 1..=3 {
        session
            .handle_command(&format!(r#"a{i} LOGIN "user" "wrong""#))
            .await;
    }
    let resp = session.handle_command(r#"a4 LOGIN "user" "right""#).await;
    assert!(resp[0].contains("OK LOGIN completed"), "{}", resp[0]);
}
