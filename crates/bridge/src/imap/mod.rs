mod search;
mod session;
mod utf7;

use log::{debug, error, info};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::store::LocalStore;
use crate::sync::MailStore;
use crate::tuta::MailBackend;
use session::ImapSession;

/// Numbers IMAP connections in acceptance order so log lines from concurrent
/// or overlapping sessions (auth, commands, the eventual disconnect) can be
/// told apart. Purely a log-correlation id — never persisted, never sent to
/// a client.
static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

pub async fn serve(
    address: SocketAddr,
    store: Arc<MailStore>,
    backend: Arc<dyn MailBackend>,
    local_store: Arc<LocalStore>,
    tls: TlsAcceptor,
    password_hash: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = crate::net::bind("IMAP", address).await?;
    // No live view outside the GUI: the events go nowhere.
    let activity = crate::activity::Activity::new(tokio::sync::broadcast::channel(1).0);
    serve_listener(
        listener,
        store,
        backend,
        local_store,
        tls,
        password_hash,
        activity,
    )
    .await
}

/// Serve IMAP on a listener the caller has already bound, so a caller that
/// needs to know the port is taken can find out before starting anything else.
pub async fn serve_listener(
    listener: TcpListener,
    store: Arc<MailStore>,
    backend: Arc<dyn MailBackend>,
    local_store: Arc<LocalStore>,
    tls: TlsAcceptor,
    password_hash: Option<String>,
    activity: crate::activity::Activity,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    info!("IMAP server listening on {} (TLS)", listener.local_addr()?);

    crate::net::accept_loop(
        listener,
        "IMAP",
        crate::net::MAX_CONNECTIONS,
        move |stream, addr| {
            let store = store.clone();
            let backend = backend.clone();
            let local_store = local_store.clone();
            let tls = tls.clone();
            let pw_hash = password_hash.clone();
            let activity = activity.clone();
            async move {
                let session_id = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
                match tokio::time::timeout(crate::net::HANDSHAKE_TIMEOUT, tls.accept(stream)).await
                {
                    Ok(Ok(tls_stream)) => {
                        log::log!(
                            connection_level(),
                            "IMAP session {session_id}: opened ({addr})"
                        );
                        if let Err(e) = handle_connection(
                            tls_stream,
                            session_id,
                            store,
                            backend,
                            local_store,
                            pw_hash,
                            (activity, addr),
                        )
                        .await
                        {
                            if e.downcast_ref::<std::io::Error>()
                                .is_some_and(crate::net::is_benign_disconnect)
                            {
                                debug!("IMAP session {session_id}: peer disconnected");
                            } else {
                                error!("IMAP session {session_id}: connection error: {e}");
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        log::log!(
                            crate::net::tls_failure_level(&e),
                            "IMAP session {session_id}: TLS failure ({addr}): {e}"
                        );
                    }
                    Err(_) => debug!("IMAP session {session_id}: TLS handshake timed out ({addr})"),
                }
            }
        },
    )
    .await;

    Ok(())
}

/// The client line as it may be logged: a `LOGIN` keeps its tag and verb but
/// loses its arguments, `AUTHENTICATE` loses any initial response, and the
/// continuation line that answers an `AUTHENTICATE` challenge is replaced
/// whole, since it is nothing but the base64 credentials. Every other line is
/// returned as is. The GUI logs at debug by default and the CLI can be asked
/// to, so a mail client logging in must not put the bridge password in the
/// log stream.
fn redact_credentials(line: &str, awaiting_auth: bool) -> std::borrow::Cow<'_, str> {
    if awaiting_auth {
        return "<credentials>".into();
    }
    let mut words = line.split_whitespace();
    let (Some(tag), Some(verb)) = (words.next(), words.next()) else {
        return line.into();
    };
    if verb.eq_ignore_ascii_case("LOGIN") {
        return format!("{tag} {verb} <credentials>").into();
    }
    if verb.eq_ignore_ascii_case("AUTHENTICATE") {
        if let (Some(mechanism), Some(_initial_response)) = (words.next(), words.next()) {
            return format!("{tag} {verb} {mechanism} <credentials>").into();
        }
    }
    line.into()
}

/// Whether a client command line carries credentials (`LOGIN`, or
/// `AUTHENTICATE` with an initial response).
fn is_login_command(line: &str) -> bool {
    let mut words = line.split_whitespace().skip(1);
    words.next().is_some_and(|verb| {
        verb.eq_ignore_ascii_case("LOGIN") || verb.eq_ignore_ascii_case("AUTHENTICATE")
    })
}

/// What the debug log may show of a server response. Untagged data responses
/// carry mail content (FETCH envelopes, headers and bodies), so only their
/// first words and size are kept; tagged and continuation responses keep their
/// first line, which never holds mail content.
fn log_summary(response: impl AsRef<[u8]>) -> String {
    let response = response.as_ref().trim_ascii_end();
    let first = response
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .unwrap_or_default();
    let first = String::from_utf8_lossy(first);
    if let Some(rest) = first.strip_prefix("* ") {
        let head: Vec<&str> = rest.split_whitespace().take(2).collect();
        let shown = format!("* {}", head.join(" "));
        if shown.len() >= response.len() {
            return shown;
        }
        return format!("{shown} … ({} bytes)", response.len());
    }
    if first.len() < response.len() {
        format!("{first} … ({} bytes)", response.len())
    } else {
        first.into_owned()
    }
}

async fn handle_connection(
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    session_id: u64,
    store: Arc<MailStore>,
    backend: Arc<dyn MailBackend>,
    local_store: Arc<LocalStore>,
    password_hash: Option<String>,
    (activity, peer): (crate::activity::Activity, std::net::SocketAddr),
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut store_watch: watch::Receiver<u64> = store.subscribe();
    let mut session = ImapSession::new(store, backend, password_hash, Some(local_store))
        .with_session_id(session_id)
        .with_activity(activity, peer);

    writer
        .write_all(b"* OK TutaBridge IMAP4rev1 ready\r\n")
        .await?;
    writer.flush().await?;

    run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch).await
}

/// The command loop shared by every IMAP connection, kept generic over the
/// stream so it can run against a `tokio::io::duplex` in tests without a real
/// TLS handshake — `handle_connection` supplies the concrete `TlsStream`.
async fn run_connection_loop<R, W>(
    reader: &mut R,
    writer: &mut W,
    session: &mut ImapSession,
    store_watch: &mut watch::Receiver<u64>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let session_id = session.session_id();
    // The line buffer carries LOGIN and AUTHENTICATE credentials: wiped right
    // after such a line and when the session ends.
    let mut line = zeroize::Zeroizing::new(String::new());
    loop {
        if session.is_idle() {
            line.clear();
            tokio::select! {
                result = reader.read_line(&mut line) => {
                    let n = match result {
                        Ok(n) => n,
                        Err(e) if crate::net::is_benign_disconnect(&e) => {
                            debug!("IMAP session {session_id}: ended, client went away without a clean shutdown while idle: {e}");
                            break;
                        }
                        Err(e) => return Err(e.into()),
                    };
                    if n == 0 {
                        info!("IMAP session {session_id}: ended, client disconnected cleanly while idle");
                        break;
                    }
                    let trimmed = line.trim_end();
                    debug!(
                        "IMAP C (idle): {}",
                        redact_credentials(trimmed, session.is_awaiting_auth())
                    );
                    if trimmed.eq_ignore_ascii_case("DONE") {
                        let responses = session.end_idle();
                        for resp in &responses {
                            debug!("IMAP S: {}", log_summary(resp));
                            writer.write_all(resp.as_bytes()).await?;
                        }
                        writer.flush().await?;
                    }
                }
                _ = store_watch.changed() => {
                    let updates = session.check_new_mail().await;
                    for resp in &updates {
                        debug!("IMAP S (store update): {}", log_summary(resp));
                        writer.write_all(resp.as_bytes()).await?;
                    }
                    writer.flush().await?;
                }
            }
            continue;
        }

        line.clear();
        let n = match reader.read_line(&mut line).await {
            Ok(n) => n,
            Err(e) if crate::net::is_benign_disconnect(&e) => {
                debug!("IMAP session {session_id}: ended, client went away without a clean shutdown: {e}");
                break;
            }
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            info!("IMAP session {session_id}: ended, client disconnected cleanly");
            break;
        }

        let trimmed = line.trim_end();
        debug!(
            "IMAP C: {}",
            redact_credentials(trimmed, session.is_awaiting_auth())
        );

        // APPEND carries a message literal the line-based session layer cannot
        // read, so it is handled here at the socket level.
        if !session.is_awaiting_auth() {
            if let Some(req) = session::parse_append(trimmed) {
                handle_append(reader, writer, session, req).await?;
                continue;
            }
        }

        let carries_secret = session.is_awaiting_auth() || is_login_command(trimmed);
        let responses = if session.is_awaiting_auth() {
            session
                .handle_auth_response(trimmed)
                .into_iter()
                .map(String::into_bytes)
                .collect()
        } else {
            session.handle_command_bytes(trimmed).await
        };
        if carries_secret {
            zeroize::Zeroize::zeroize(&mut *line);
            // A client that signs in while the bridge starts would see no
            // folders, and Thunderbird then drops its local copies. A BYE,
            // since a NO here reads as a wrong password.
            if session.is_authenticated()
                && tokio::time::timeout(MAILBOX_WAIT, session.mailbox_loaded())
                    .await
                    .is_err()
            {
                log::warn!("IMAP session {session_id}: ended, the mailbox is still loading");
                writer
                    .write_all(b"* BYE [UNAVAILABLE] Mailbox still loading, try again later\r\n")
                    .await?;
                writer.shutdown().await?;
                break;
            }
        }
        for resp in &responses {
            debug!("IMAP S: {}", log_summary(resp));
            writer.write_all(resp).await?;
        }
        writer.flush().await?;

        if session.is_logout() {
            // Dropping the stream without TLS close_notify looks like a truncated reply to mbsync.
            writer.shutdown().await?;
            log::log!(
                connection_level(),
                "IMAP session {session_id}: ended, client sent LOGOUT"
            );
            break;
        }
    }

    Ok(())
}

/// How long a client that signs in waits for the mailbox to be loaded.
/// Usually about a second, right after the bridge starts.
const MAILBOX_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Largest APPEND message literal we will read into memory.
const MAX_APPEND_BYTES: usize = 26_214_400;

/// How long an APPEND to Sent waits for Tuta's own copy of a mail just sent
/// through the bridge, to report its UID.
const SENT_COPY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long an APPEND to Drafts waits for the new draft, to report its UID.
/// Short: a client's autosave should not hang on it.
const DRAFT_UID_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Handle an `APPEND`. Tuta saves mail sent through the bridge in Sent by
/// itself, so an APPEND to Sent stores nothing: duplicating that copy would
/// show the mail twice. The reply carries the copy's UID (`APPENDUID`, as
/// UIDPLUS promises) so the client can find it, or a plain OK while the copy
/// is still on its way. A message that was not sent through the bridge would
/// be kept nowhere, so it is refused rather than acknowledged and lost. An
/// APPEND to Drafts is saved as a draft. Other folders, and a session that is
/// not logged in, are rejected before the literal is sent, so the client
/// aborts the synchronizing literal and the stream stays in sync.
async fn handle_append<R, W>(
    reader: &mut R,
    writer: &mut W,
    session: &mut ImapSession,
    req: session::AppendRequest,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWriteExt + Unpin,
{
    if !session.is_authenticated() {
        let resp = format!("{} NO Not authenticated\r\n", req.tag);
        writer.write_all(resp.as_bytes()).await?;
        writer.flush().await?;
        return Ok(());
    }
    let target = session.append_target(&req.mailbox).await;
    if matches!(target, session::AppendTarget::Unsupported) {
        let resp = format!(
            "{} NO [CANNOT] APPEND is only supported for the Sent and Drafts folders\r\n",
            req.tag
        );
        writer.write_all(resp.as_bytes()).await?;
        writer.flush().await?;
        return Ok(());
    }
    if req.literal_size > MAX_APPEND_BYTES {
        let resp = format!("{} NO message too large\r\n", req.tag);
        writer.write_all(resp.as_bytes()).await?;
        writer.flush().await?;
        return Ok(());
    }

    // Synchronizing literal: tell the client to send the message, then read it
    // plus the trailing CRLF.
    writer.write_all(b"+ OK\r\n").await?;
    writer.flush().await?;
    let mut buf = vec![0u8; req.literal_size];
    reader.read_exact(&mut buf).await?;
    let mut tail = String::new();
    reader.read_line(&mut tail).await?;

    let literal = String::from_utf8_lossy(&buf);
    let resp = if matches!(target, session::AppendTarget::Drafts) {
        let msg = crate::mail::parser::parse_rfc2822(&literal);
        let saved = session
            .create_draft(&msg, &req.mailbox, DRAFT_UID_WAIT)
            .await;
        if let Err(e) = &saved {
            log::warn!(
                "IMAP APPEND to {}: saving the draft failed: {e}",
                req.mailbox
            );
        }
        // Report the new draft at once if Drafts is selected (RFC 3501
        // 6.3.11), or a STORE on the UID just given would match nothing.
        let untagged = if saved.is_ok() {
            session.check_new_mail().await.concat()
        } else {
            String::new()
        };
        untagged + &append_draft_reply(&req.tag, session.uid_validity(), &saved)
    } else {
        let message_id = crate::mail::parser::parse_message_id(&literal);
        let copy = session
            .sent_copy(&req.mailbox, message_id.as_deref(), SENT_COPY_WAIT)
            .await;
        let (untagged, copy) = match (target, copy) {
            (session::AppendTarget::Sent { selected: true }, session::SentCopy::Found(uid)) => {
                session.report_sent_copy(uid).await
            }
            (_, copy) => (String::new(), copy),
        };
        untagged + &append_sent_reply(&req.tag, session.uid_validity(), &copy)
    };
    writer.write_all(resp.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// The tagged reply to an APPEND to Sent, given where Tuta's copy stands.
fn append_sent_reply(tag: &str, uid_validity: u32, copy: &session::SentCopy) -> String {
    match copy {
        session::SentCopy::Found(uid) => {
            format!("{tag} OK [APPENDUID {uid_validity} {uid}] APPEND completed\r\n")
        }
        session::SentCopy::Pending => format!("{tag} OK APPEND completed\r\n"),
        session::SentCopy::Unknown => format!(
            "{tag} NO [CANNOT] Only mail sent through the bridge can be saved to Sent; Tuta keeps it automatically\r\n"
        ),
    }
}

/// The tagged reply to an APPEND to Drafts. The UID is offered only when the
/// new draft has shown up: no APPENDUID beats a wrong one.
fn append_draft_reply(tag: &str, uid_validity: u32, saved: &Result<Option<u32>, String>) -> String {
    match saved {
        Ok(Some(uid)) => {
            format!("{tag} OK [APPENDUID {uid_validity} {uid}] APPEND completed\r\n")
        }
        Ok(None) => format!("{tag} OK APPEND completed\r\n"),
        Err(_) => format!("{tag} NO [SERVERBUG] The draft could not be saved\r\n"),
    }
}

// Container health probes open unauthenticated sessions every thirty seconds.
fn connection_level() -> log::Level {
    if std::env::var_os("TUTABRIDGE_CONTAINER").is_some_and(|v| v == "1") {
        log::Level::Debug
    } else {
        log::Level::Info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::mail::parser::ParsedMessage;
    use crate::tuta::FolderInfo;
    use tokio::io::AsyncReadExt;
    use tutabridge_tuta::folder_system::MailSetKind;
    use tutasdk::entities::generated::tutanota::{Mail, MailDetails, MailSetEntry, TutanotaFile};
    use tutasdk::IdTupleGenerated;

    #[test]
    fn login_arguments_are_redacted() {
        assert_eq!(
            redact_credentials(r#"a1 LOGIN "me@tuta.com" "s3cret-pw""#, false),
            "a1 LOGIN <credentials>"
        );
        assert_eq!(
            redact_credentials("a1 login me@tuta.com s3cret-pw", false),
            "a1 login <credentials>"
        );
    }

    #[test]
    fn authenticate_challenge_response_is_redacted_whole() {
        // The bare `AUTHENTICATE PLAIN` carries nothing; the next line is the
        // base64 of \0user\0password and must not reach the log.
        assert_eq!(
            redact_credentials("a1 AUTHENTICATE PLAIN", false),
            "a1 AUTHENTICATE PLAIN"
        );
        assert_eq!(
            redact_credentials("AG1lQHR1dGEuY29tAHMzY3JldC1wdw==", true),
            "<credentials>"
        );
    }

    #[test]
    fn authenticate_initial_response_is_redacted() {
        // SASL-IR (RFC 4959): a client may send the credentials inline.
        assert_eq!(
            redact_credentials(
                "a1 AUTHENTICATE PLAIN AG1lQHR1dGEuY29tAHMzY3JldC1wdw==",
                false
            ),
            "a1 AUTHENTICATE PLAIN <credentials>"
        );
    }

    #[test]
    fn other_commands_are_logged_verbatim() {
        for line in ["a2 SELECT INBOX", "a3 FETCH 1:* (FLAGS)", "DONE", ""] {
            assert_eq!(redact_credentials(line, false), line);
        }
    }

    /// Answers only what IMAP-level tests need: optionally one recent send.
    #[derive(Default)]
    struct NoopBackend {
        sent: Option<(String, String)>,
        drafts: std::sync::Mutex<Vec<ParsedMessage>>,
    }
    #[async_trait::async_trait]
    impl MailBackend for NoopBackend {
        async fn load_mail_ids_for_folder(
            &self,
            _f: &FolderInfo,
            _l: usize,
        ) -> Result<Vec<Mail>, String> {
            unimplemented!()
        }
        async fn load_mail(&self, _l: &str, _e: &str) -> Result<Option<Mail>, String> {
            unimplemented!()
        }
        async fn decrypt_inline_mail(&self, _j: &str) -> Result<Option<Mail>, String> {
            unimplemented!()
        }
        async fn decrypt_inline_mail_set_entry(
            &self,
            _j: &str,
        ) -> Result<Option<MailSetEntry>, String> {
            unimplemented!()
        }
        async fn decrypt_inline_mail_details_blob(
            &self,
            _j: &str,
        ) -> Result<Option<MailDetails>, String> {
            unimplemented!()
        }
        async fn load_mail_details(&self, _m: &Mail) -> Result<Option<MailDetails>, String> {
            unimplemented!()
        }
        async fn load_attachments(
            &self,
            _m: &Mail,
        ) -> Result<Vec<(TutanotaFile, Vec<u8>)>, tutabridge_tuta::mail::AttachmentError> {
            unimplemented!()
        }
        async fn list_folders(&self) -> Result<Vec<FolderInfo>, String> {
            unimplemented!()
        }
        async fn set_unread_status(
            &self,
            _ids: Vec<IdTupleGenerated>,
            _u: bool,
        ) -> Result<(), String> {
            unimplemented!()
        }
        async fn trash_mails(&self, _ids: Vec<IdTupleGenerated>) -> Result<(), String> {
            Ok(())
        }
        async fn delete_mails(
            &self,
            _ids: Vec<IdTupleGenerated>,
            _folder: &FolderInfo,
        ) -> Result<(), String> {
            unimplemented!()
        }
        async fn move_mails(
            &self,
            _ids: Vec<IdTupleGenerated>,
            _t: &FolderInfo,
        ) -> Result<(), String> {
            unimplemented!()
        }
        async fn send_mail(&self, _m: &ParsedMessage) -> Result<(), String> {
            unimplemented!()
        }
        async fn sent_mail_element_id(&self, submitted: &str) -> Option<String> {
            self.sent
                .as_ref()
                .filter(|(id, _)| id == submitted)
                .map(|(_, element)| element.clone())
        }

        async fn create_draft(&self, msg: &ParsedMessage) -> Result<IdTupleGenerated, String> {
            self.drafts.lock().unwrap().push(msg.clone());
            Ok(IdTupleGenerated::new(
                tutasdk::GeneratedId("drafts".into()),
                tutasdk::GeneratedId("draft-1".into()),
            ))
        }
    }

    #[test]
    fn session_counter_yields_unique_increasing_ids() {
        let a = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let b = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        assert_ne!(
            a, b,
            "concurrent connections must not share a log-correlation id"
        );
        assert!(
            b > a,
            "ids must keep increasing so the newest connection is easy to spot in logs"
        );
    }

    /// The store of a bridge that has finished starting.
    fn loaded_store() -> Arc<MailStore> {
        let store = MailStore::new();
        store.set_loaded();
        store
    }

    async fn session_with_sent() -> ImapSession {
        let store = loaded_store();
        let sent = FolderInfo {
            id: "sent".into(),
            list_id: "folders".into(),
            entries_list_id: "se".into(),
            kind: MailSetKind::Sent,
            imap_path: "Sent".into(),
            special_use: Some("\\Sent".into()),
        };
        store.set_folder_list(vec![sent]).await;
        let mut session = ImapSession::new(store, Arc::new(NoopBackend::default()), None, None);
        session.handle_command("t0 LOGIN user pass").await;
        session
    }

    /// Replays a fixed script of reads: each entry is either a chunk of bytes
    /// or an error to return, one per `poll_read` call. Lets a test drive the
    /// connection loop through a scenario a real socket can produce (like a
    /// close_notify-less disconnect) without a TLS handshake.
    struct ScriptedReader {
        script: std::collections::VecDeque<std::io::Result<Vec<u8>>>,
    }

    impl tokio::io::AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.script.pop_front() {
                Some(Ok(chunk)) => {
                    buf.put_slice(&chunk);
                    std::task::Poll::Ready(Ok(()))
                }
                Some(Err(e)) => std::task::Poll::Ready(Err(e)),
                None => std::task::Poll::Ready(Ok(())), // EOF: no more scripted reads
            }
        }
    }

    #[tokio::test]
    async fn logout_shuts_down_the_writer_after_the_tagged_reply() {
        let mut reader = BufReader::new(&b"a1 LOGOUT\r\n"[..]);
        let (mut writer, mut client) = tokio::io::duplex(1024);
        let mut session = session_with_sent().await;
        let (_tx, mut store_watch) = watch::channel(0u64);

        run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch)
            .await
            .unwrap();

        // Keep the writer alive so only an explicit shutdown can produce EOF.
        let mut replies = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.read_to_string(&mut replies),
        )
        .await
        .expect("LOGOUT should shut down the writer")
        .unwrap();
        assert!(replies.ends_with("a1 OK LOGOUT completed\r\n"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_signs_in_during_the_start_waits_for_its_folders() {
        for sign_in in ["LOGIN user pass", "AUTHENTICATE PLAIN\r\nAHVzZXIAcGFzcw=="] {
            let script = format!("a1 {sign_in}\r\na2 LIST \"\" \"*\"\r\na3 LOGOUT\r\n");
            let mut reader = BufReader::new(script.as_bytes());
            let (mut writer, mut client) = tokio::io::duplex(1024);
            let store = MailStore::new();
            let backend = Arc::new(NoopBackend::default());
            let mut session = ImapSession::new(store.clone(), backend, None, None);
            let (_tx, mut store_watch) = watch::channel(0u64);
            let mut replies = String::new();

            let (served, (), read) = tokio::join!(
                run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch),
                async {
                    tokio::time::sleep(MAILBOX_WAIT / 2).await;
                    store
                        .set_folder_list(vec![FolderInfo {
                            id: "inbox".into(),
                            list_id: "folders".into(),
                            entries_list_id: "ie".into(),
                            kind: MailSetKind::Inbox,
                            imap_path: "INBOX".into(),
                            special_use: None,
                        }])
                        .await;
                    store.set_loaded();
                },
                client.read_to_string(&mut replies),
            );
            served.unwrap();
            read.unwrap();
            assert!(replies.contains("a1 OK"), "got {replies:?}");
            assert!(replies.contains("\"INBOX\""), "got {replies:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_is_sent_away_when_its_folders_do_not_come() {
        let mut reader = BufReader::new(&b"a1 LOGIN user pass\r\na2 LIST \"\" \"*\"\r\n"[..]);
        let (mut writer, mut client) = tokio::io::duplex(1024);
        let backend = Arc::new(NoopBackend::default());
        let mut session = ImapSession::new(MailStore::new(), backend, None, None);
        let (_tx, mut store_watch) = watch::channel(0u64);

        run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch)
            .await
            .unwrap();

        // No tagged NO: a client takes it for a wrong password.
        let mut replies = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.read_to_string(&mut replies),
        )
        .await
        .expect("the connection should be closed")
        .unwrap();
        assert_eq!(
            replies,
            "* BYE [UNAVAILABLE] Mailbox still loading, try again later\r\n"
        );
    }

    #[tokio::test]
    async fn connection_loop_ends_quietly_when_client_vanishes_after_login() {
        // Mirrors the scenario that used to log a false-alarm ERROR: a client
        // logs in and then just disappears (no LOGOUT, no TLS close_notify) —
        // e.g. a one-shot CLI tool that runs a single command and exits.
        let mut script = std::collections::VecDeque::new();
        script.push_back(Ok(b"a1 LOGIN \"user\" \"pass\"\r\n".to_vec()));
        script.push_back(Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed connection without sending TLS close_notify",
        )));
        let reader = ScriptedReader { script };
        let mut reader = BufReader::new(reader);
        let mut writer = tokio::io::sink();
        let store = loaded_store();
        let (_watch_tx, mut store_watch) = watch::channel(0u64);
        let mut session = ImapSession::new(store, Arc::new(NoopBackend::default()), None, None);

        let result =
            run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch).await;

        assert!(
            result.is_ok(),
            "a close_notify-less disconnect must end the session quietly, not as an error: {result:?}"
        );
    }

    #[tokio::test]
    async fn connection_loop_ends_quietly_when_client_resets_after_login() {
        // The other way a one-shot client goes away: it exits with the
        // server's reply still unread, so the kernel answers with a reset
        // rather than a FIN. Same outcome expected: no error.
        let mut script = std::collections::VecDeque::new();
        script.push_back(Ok(b"a1 LOGIN \"user\" \"pass\"\r\n".to_vec()));
        script.push_back(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "Connection reset by peer (os error 54)",
        )));
        let mut reader = BufReader::new(ScriptedReader { script });
        let mut writer = tokio::io::sink();
        let (_watch_tx, mut store_watch) = watch::channel(0u64);
        let mut session =
            ImapSession::new(loaded_store(), Arc::new(NoopBackend::default()), None, None);

        let result =
            run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch).await;

        assert!(
            result.is_ok(),
            "a reset must end the session quietly: {result:?}"
        );
    }

    #[tokio::test]
    async fn a_real_read_error_still_ends_the_connection_as_an_error() {
        // Only a peer going away is benign. Anything else the stream reports
        // must keep surfacing, or a broken TLS record would be logged as a
        // quiet disconnect.
        let mut script = std::collections::VecDeque::new();
        script.push_back(Ok(b"a1 LOGIN \"user\" \"pass\"\r\n".to_vec()));
        script.push_back(Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "received corrupt message",
        )));
        let mut reader = BufReader::new(ScriptedReader { script });
        let mut writer = tokio::io::sink();
        let (_watch_tx, mut store_watch) = watch::channel(0u64);
        let mut session =
            ImapSession::new(loaded_store(), Arc::new(NoopBackend::default()), None, None);

        let result =
            run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch).await;

        assert!(
            result.is_err(),
            "a corrupt stream must not pass for a disconnect"
        );
    }

    #[tokio::test]
    async fn while_idle_a_disconnect_ends_quietly_and_a_real_error_does_not() {
        // The IDLE branch has its own read site with the same two outcomes.
        for (kind, expect_ok) in [
            (std::io::ErrorKind::UnexpectedEof, true),
            (std::io::ErrorKind::ConnectionReset, true),
            (std::io::ErrorKind::InvalidData, false),
        ] {
            let mut script = std::collections::VecDeque::new();
            script.push_back(Ok(b"a1 LOGIN \"user\" \"pass\"\r\n".to_vec()));
            script.push_back(Ok(b"a2 SELECT Sent\r\n".to_vec()));
            script.push_back(Ok(b"a3 IDLE\r\n".to_vec()));
            script.push_back(Err(std::io::Error::new(kind, "while idling")));
            let mut reader = BufReader::new(ScriptedReader { script });
            let mut writer = tokio::io::sink();
            let (_watch_tx, mut store_watch) = watch::channel(0u64);
            let mut session = session_with_sent().await;

            let result =
                run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch).await;

            assert!(
                session.is_idle(),
                "the script must have reached IDLE for this to test the idle read site"
            );
            assert_eq!(result.is_ok(), expect_ok, "{kind:?} while idle: {result:?}");
        }
    }

    #[tokio::test]
    async fn an_append_literal_cut_short_is_still_an_error() {
        // The one place a mid-stream EOF means a truncated message: the client
        // announced a 10-byte literal and vanished. This must not be filed
        // under "went away quietly".
        let mut script = std::collections::VecDeque::new();
        script.push_back(Ok(b"a1 LOGIN \"user\" \"pass\"\r\n".to_vec()));
        script.push_back(Ok(b"a2 APPEND Sent {10}\r\n".to_vec()));
        let mut reader = BufReader::new(ScriptedReader { script });
        let mut writer = tokio::io::sink();
        let (_watch_tx, mut store_watch) = watch::channel(0u64);
        let mut session = session_with_sent().await;

        let result =
            run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch).await;

        assert!(
            result.is_err(),
            "a truncated APPEND literal must surface: {result:?}"
        );
    }

    #[tokio::test]
    async fn the_command_log_never_carries_a_login_password() {
        // Drives the real connection loop and reads the real logger output:
        // this is what proves the redaction sits at the emission site and
        // not only in a helper. The capture is scoped to this test's thread;
        // the marker is the one string that must never show up in it.
        crate::net::log_capture::install();
        let marker = "PW-a1b2c3-main-loop";
        let mut script = std::collections::VecDeque::new();
        script.push_back(Ok(
            format!("m1 LOGIN \"user\" \"{marker}\"\r\n").into_bytes()
        ));
        script.push_back(Ok(b"m2 LOGOUT\r\n".to_vec()));
        let mut reader = BufReader::new(ScriptedReader { script });
        let mut writer = tokio::io::sink();
        let (_watch_tx, mut store_watch) = watch::channel(0u64);
        let mut session =
            ImapSession::new(loaded_store(), Arc::new(NoopBackend::default()), None, None);

        run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch)
            .await
            .unwrap();

        assert!(
            crate::net::log_capture::lines_containing(marker).is_empty(),
            "the password reached the log"
        );
        assert!(
            !crate::net::log_capture::lines_containing("IMAP C: m1 LOGIN <credentials>").is_empty(),
            "the LOGIN line should be logged, redacted"
        );
        // The script was consumed as written, down to the LOGOUT.
        assert!(!crate::net::log_capture::lines_containing("IMAP C: m2 LOGOUT").is_empty());
    }

    #[tokio::test]
    async fn the_idle_command_log_never_carries_a_login_password() {
        // A client is not supposed to send anything but DONE while idling; one
        // that sends a LOGIN anyway must not have it echoed in clear.
        crate::net::log_capture::install();
        let marker = "PW-d4e5f6-idle-loop";
        let mut script = std::collections::VecDeque::new();
        script.push_back(Ok(b"i1 LOGIN \"user\" \"pass\"\r\n".to_vec()));
        script.push_back(Ok(b"i2 SELECT Sent\r\n".to_vec()));
        script.push_back(Ok(b"i3 IDLE\r\n".to_vec()));
        script.push_back(Ok(
            format!("i4 LOGIN \"user\" \"{marker}\"\r\n").into_bytes()
        ));
        script.push_back(Ok(b"DONE\r\n".to_vec()));
        script.push_back(Ok(b"i5 LOGOUT\r\n".to_vec()));
        let mut reader = BufReader::new(ScriptedReader { script });
        let mut writer = tokio::io::sink();
        let (_watch_tx, mut store_watch) = watch::channel(0u64);
        let mut session = session_with_sent().await;

        run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch)
            .await
            .unwrap();

        assert!(
            crate::net::log_capture::lines_containing(marker).is_empty(),
            "the password reached the log through the idle echo"
        );
        assert!(
            !crate::net::log_capture::lines_containing("IMAP C (idle): i4 LOGIN <credentials>")
                .is_empty(),
            "the idle LOGIN line should be logged, redacted"
        );
        // The script was consumed as written: IDLE was entered (the LOGIN
        // above went through the idle echo), DONE left it, and LOGOUT ran.
        assert!(!crate::net::log_capture::lines_containing("IMAP C: i5 LOGOUT").is_empty());
    }

    #[tokio::test]
    async fn append_of_a_mail_not_sent_here_is_read_then_refused() {
        let mut session = session_with_sent().await;
        let (mut client, server) = tokio::io::duplex(4096);
        let (sr, mut sw) = tokio::io::split(server);
        let mut reader = BufReader::new(sr);
        let req = session::AppendRequest {
            tag: "a1".into(),
            mailbox: "Sent".into(),
            literal_size: 5,
        };

        let server_fut = handle_append(&mut reader, &mut sw, &mut session, req);
        let client_fut = async {
            let mut buf = [0u8; 32];
            let n = client.read(&mut buf).await.unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..n]).starts_with('+'),
                "expected a continuation request"
            );
            client.write_all(b"hello\r\n").await.unwrap();
            let mut resp = vec![0u8; 128];
            let n = client.read(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp[..n]).into_owned()
        };
        let (res, resp) = tokio::join!(server_fut, client_fut);
        res.unwrap();
        // The literal was consumed (the stream stays in sync), then refused:
        // acknowledging it would lose the message, since nothing keeps it.
        assert!(resp.contains("a1 NO [CANNOT]"), "got {resp:?}");
    }

    #[test]
    fn append_sent_reply_matches_where_the_copy_stands() {
        use session::SentCopy;
        assert_eq!(
            append_sent_reply("a1", 7, &SentCopy::Found(42)),
            "a1 OK [APPENDUID 7 42] APPEND completed\r\n"
        );
        assert_eq!(
            append_sent_reply("a2", 7, &SentCopy::Pending),
            "a2 OK APPEND completed\r\n"
        );
        assert!(append_sent_reply("a3", 7, &SentCopy::Unknown).starts_with("a3 NO [CANNOT] "));
    }

    #[tokio::test]
    async fn append_of_a_mail_sent_here_reports_the_uid_of_tuta_copy() {
        let store = MailStore::new();
        store
            .set_folder_list(vec![FolderInfo {
                id: "sent".into(),
                list_id: "folders".into(),
                entries_list_id: "se".into(),
                kind: MailSetKind::Sent,
                imap_path: "Sent".into(),
                special_use: Some("\\Sent".into()),
            }])
            .await;
        store
            .upsert_mail_in_folder(
                "sent",
                crate::sync::StoredMail {
                    mail: session::tests::make_mail("sent-1", "Hello", false),
                    body_loaded: false,
                    uid: 9,
                    attachments_pending: false,
                },
            )
            .await;
        store.set_uid_validity(77);
        let backend = NoopBackend {
            sent: Some(("abc@client".into(), "sent-1".into())),
            ..Default::default()
        };
        let mut session = ImapSession::new(store, Arc::new(backend), None, None);
        session.handle_command("t0 LOGIN user pass").await;
        let message = b"Message-ID: <abc@client>\r\nSubject: Hello\r\n\r\nBody\r\n";
        let (mut client, server) = tokio::io::duplex(4096);
        let (sr, mut sw) = tokio::io::split(server);
        let mut reader = BufReader::new(sr);
        let req = session::AppendRequest {
            tag: "a1".into(),
            mailbox: "Sent".into(),
            literal_size: message.len(),
        };

        let server_fut = handle_append(&mut reader, &mut sw, &mut session, req);
        let client_fut = async {
            let mut buf = [0u8; 32];
            let n = client.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with('+'));
            client.write_all(message).await.unwrap();
            client.write_all(b"\r\n").await.unwrap();
            let mut resp = vec![0u8; 128];
            let n = client.read(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp[..n]).into_owned()
        };
        let (res, resp) = tokio::join!(server_fut, client_fut);
        res.unwrap();
        assert!(
            resp.contains("a1 OK [APPENDUID 77 9] APPEND completed"),
            "got {resp:?}"
        );
    }

    #[tokio::test]
    async fn append_to_an_unsupported_folder_is_rejected_without_continuation() {
        let mut session = session_with_sent().await;
        let (mut client, server) = tokio::io::duplex(4096);
        let (sr, mut sw) = tokio::io::split(server);
        let mut reader = BufReader::new(sr);
        let req = session::AppendRequest {
            tag: "b2".into(),
            mailbox: "INBOX".into(),
            literal_size: 5,
        };

        let server_fut = handle_append(&mut reader, &mut sw, &mut session, req);
        let client_fut = async {
            let mut resp = vec![0u8; 128];
            let n = client.read(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp[..n]).into_owned()
        };
        let (res, resp) = tokio::join!(server_fut, client_fut);
        res.unwrap();
        assert!(resp.contains("b2 NO"), "got {resp:?}");
        assert!(
            !resp.contains('+'),
            "a rejected folder must not get a continuation"
        );
    }

    /// A session with a Drafts folder, logged in or not, its backend and store.
    async fn session_with_drafts(login: bool) -> (ImapSession, Arc<NoopBackend>, Arc<MailStore>) {
        let store = MailStore::new();
        store
            .set_folder_list(vec![FolderInfo {
                id: "drafts".into(),
                list_id: "folders".into(),
                entries_list_id: "de".into(),
                kind: MailSetKind::Draft,
                imap_path: "Drafts".into(),
                special_use: Some("\\Drafts".into()),
            }])
            .await;
        let backend = Arc::new(NoopBackend::default());
        let mut session = ImapSession::new(store.clone(), backend.clone(), None, None);
        if login {
            session.handle_command("t0 LOGIN user pass").await;
        }
        (session, backend, store)
    }

    #[tokio::test]
    async fn append_to_drafts_saves_the_message_as_a_draft() {
        let (mut session, backend, _) = session_with_drafts(true).await;
        let message = b"To: You <you@example.com>\r\nSubject: A draft\r\n\r\nBody\r\n";
        let (mut client, server) = tokio::io::duplex(4096);
        let (sr, mut sw) = tokio::io::split(server);
        let mut reader = BufReader::new(sr);
        let req = session::AppendRequest {
            tag: "d1".into(),
            mailbox: "Drafts".into(),
            literal_size: message.len(),
        };

        let server_fut = handle_append(&mut reader, &mut sw, &mut session, req);
        let client_fut = async {
            let mut buf = [0u8; 32];
            let n = client.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with('+'));
            client.write_all(message).await.unwrap();
            client.write_all(b"\r\n").await.unwrap();
            let mut resp = vec![0u8; 128];
            let n = client.read(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp[..n]).into_owned()
        };
        let (res, resp) = tokio::join!(server_fut, client_fut);
        res.unwrap();

        // The store never sees the draft here, so no APPENDUID.
        assert!(resp.contains("d1 OK APPEND completed"), "got {resp:?}");
        let drafts = backend.drafts.lock().unwrap();
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].subject, "A draft");
    }

    /// With Drafts selected, the appended draft joins the session at once, so
    /// the client can flag it by the UID it was given, and the previous draft
    /// keeps its \Deleted mark.
    #[tokio::test]
    async fn append_to_the_selected_drafts_reports_the_new_draft() {
        let (mut session, _, store) = session_with_drafts(true).await;
        store.set_uid_validity(77);
        store
            .upsert_mail_in_folder(
                "drafts",
                crate::sync::StoredMail {
                    mail: session::tests::make_mail("draft-0", "Old draft", false),
                    body_loaded: false,
                    uid: 3,
                    attachments_pending: false,
                },
            )
            .await;
        session.handle_command("s1 SELECT Drafts").await;
        session
            .handle_command("s0 UID STORE 3 +FLAGS (\\Deleted)")
            .await;
        // The event bus delivers the draft (the backend names it draft-1).
        store
            .upsert_mail_in_folder(
                "drafts",
                crate::sync::StoredMail {
                    mail: session::tests::make_mail("draft-1", "A draft", false),
                    body_loaded: false,
                    uid: 7,
                    attachments_pending: false,
                },
            )
            .await;
        let message = b"Subject: A draft\r\n\r\nBody\r\n";
        let (mut client, server) = tokio::io::duplex(4096);
        let (sr, mut sw) = tokio::io::split(server);
        let mut reader = BufReader::new(sr);
        let req = session::AppendRequest {
            tag: "d1".into(),
            mailbox: "Drafts".into(),
            literal_size: message.len(),
        };

        let server_fut = handle_append(&mut reader, &mut sw, &mut session, req);
        let client_fut = async {
            let mut buf = [0u8; 32];
            let n = client.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with('+'));
            client.write_all(message).await.unwrap();
            client.write_all(b"\r\n").await.unwrap();
            let mut resp = vec![0u8; 128];
            let n = client.read(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp[..n]).into_owned()
        };
        let (res, resp) = tokio::join!(server_fut, client_fut);
        res.unwrap();
        assert_eq!(
            resp,
            "* 2 EXISTS\r\nd1 OK [APPENDUID 77 7] APPEND completed\r\n"
        );

        session
            .handle_command("s2 UID STORE 7 +FLAGS (\\Deleted)")
            .await;
        let resp = session.handle_command("s3 UID FETCH 3,7 (FLAGS)").await;
        assert!(
            resp[0].contains("UID 3") && resp[0].contains("\\Deleted"),
            "{resp:?}"
        );
        assert!(
            resp[1].contains("UID 7") && resp[1].contains("\\Deleted"),
            "{resp:?}"
        );
    }

    #[tokio::test]
    async fn append_before_login_is_rejected_without_continuation() {
        let (mut session, backend, _) = session_with_drafts(false).await;
        let (mut client, server) = tokio::io::duplex(4096);
        let (sr, mut sw) = tokio::io::split(server);
        let mut reader = BufReader::new(sr);
        let req = session::AppendRequest {
            tag: "n1".into(),
            mailbox: "Drafts".into(),
            literal_size: 5,
        };

        let server_fut = handle_append(&mut reader, &mut sw, &mut session, req);
        let client_fut = async {
            let mut resp = vec![0u8; 128];
            let n = client.read(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp[..n]).into_owned()
        };
        // Bounded: a server that asked for the literal would wait for it forever.
        let (res, resp) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(server_fut, client_fut)
        })
        .await
        .expect("the server must answer without waiting for a literal");
        res.unwrap();
        assert_eq!(resp, "n1 NO Not authenticated\r\n");
        assert!(backend.drafts.lock().unwrap().is_empty());
    }

    #[test]
    fn append_draft_reply_offers_the_uid_only_when_known() {
        assert_eq!(
            append_draft_reply("d1", 7, &Ok(Some(17))),
            "d1 OK [APPENDUID 7 17] APPEND completed\r\n"
        );
        assert_eq!(
            append_draft_reply("d2", 7, &Ok(None)),
            "d2 OK APPEND completed\r\n"
        );
        assert!(append_draft_reply("d3", 7, &Err("offline".into())).starts_with("d3 NO "));
    }

    #[test]
    fn log_summary_keeps_no_mail_content() {
        let binary = b"* 1 FETCH (BODY[TEXT]<2> {1}\r\n\xa9)\r\n";
        assert_eq!(
            log_summary(binary),
            format!("* 1 FETCH … ({} bytes)", binary.len() - 2)
        );
        let fetch = log_summary("* 1 FETCH (ENVELOPE (\"date\" \"Secret subject\"))\r\n");
        assert!(fetch.starts_with("* 1 FETCH … ("), "{fetch}");
        assert!(!fetch.contains("Secret"), "{fetch}");
        assert_eq!(log_summary("* 3 EXISTS\r\n"), "* 3 EXISTS");
        assert_eq!(
            log_summary("a1 OK FETCH completed\r\n"),
            "a1 OK FETCH completed"
        );
        assert!(!log_summary("a2 OK done\r\nbody line\r\n").contains("body line"));
    }

    #[tokio::test]
    async fn fetched_mail_content_never_reaches_the_debug_log() {
        crate::net::log_capture::install();
        let store = loaded_store();
        store
            .set_folder_list(vec![FolderInfo {
                id: "inbox".into(),
                list_id: "folders".into(),
                entries_list_id: "ie".into(),
                kind: MailSetKind::Inbox,
                imap_path: "INBOX".into(),
                special_use: None,
            }])
            .await;
        let marker = "LOG-PRIVACY-SUBJECT-7c1e";
        store
            .set_folder(
                "inbox",
                vec![crate::sync::StoredMail {
                    mail: session::tests::make_mail("e1", marker, false),
                    body_loaded: false,
                    uid: 1,
                    attachments_pending: false,
                }],
            )
            .await;
        let mut script = std::collections::VecDeque::new();
        script.push_back(Ok(b"p1 LOGIN \"user\" \"pass\"\r\n".to_vec()));
        script.push_back(Ok(b"p2 SELECT INBOX\r\n".to_vec()));
        script.push_back(Ok(b"p3 FETCH 1 (ENVELOPE BODY.PEEK[HEADER])\r\n".to_vec()));
        script.push_back(Ok(b"p4 LOGOUT\r\n".to_vec()));
        let mut reader = BufReader::new(ScriptedReader { script });
        let mut writer = tokio::io::sink();
        let (_tx, mut store_watch) = watch::channel(0u64);
        let mut session = ImapSession::new(store, Arc::new(NoopBackend::default()), None, None);
        run_connection_loop(&mut reader, &mut writer, &mut session, &mut store_watch)
            .await
            .unwrap();
        assert!(
            !crate::net::log_capture::lines_containing("* 1 FETCH").is_empty(),
            "the FETCH response itself is still logged"
        );
        assert!(crate::net::log_capture::lines_containing(marker).is_empty());
    }
}
