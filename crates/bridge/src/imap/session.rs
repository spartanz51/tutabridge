use log::{debug, info};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;
use tutasdk::entities::generated::tutanota::{Mail, MailAddress, TutanotaFile};
use tutasdk::IdTupleGenerated;

use crate::activity::{Activity, ActivityEvent, ClientGuard, ClientIdentity};
use crate::event_handler::assign_uid_and_upsert;
use crate::imap::search::{self, MsgView};
use crate::mail::mail_to_rfc2822;
use crate::mail::parser::{parse_address_headers, AddressHeaders, ParsedMessage};
use crate::mail::rfc2822::{
    extract_headers, format_address, format_internal_date, format_name_and_address,
    format_rfc2822_date, reply_to_addresses,
};
use crate::store::LocalStore;
use crate::sync::{ImapDeletions, MailStore, StoredMail};
use crate::tuta::{FolderInfo, LabelInfo, MailBackend};
use crate::util::lock_recover;
use tutabridge_tuta::folder_system::MailSetKind;

#[derive(Debug, Clone, PartialEq)]
enum State {
    NotAuthenticated,
    Authenticated,
    Selected,
    Logout,
}

struct CachedMail {
    mail: Mail,
    /// True once the real body is available locally (bounded body cache or
    /// encrypted disk cache); `false` while a body FETCH still needs to pull
    /// it on demand. The body content itself is never held in the session:
    /// snapshots used to clone every loaded body per connection, multiplying
    /// the mailbox in memory by the number of clients.
    body_loaded: bool,
    uid: u32,
}

pub struct ImapSession {
    store: Arc<MailStore>,
    backend: Arc<dyn MailBackend>,
    /// Full-text body search and persistent deletion marks. Optional in tests.
    local_store: Option<Arc<LocalStore>>,
    state: State,
    selected_folder: Option<FolderInfo>,
    deletions: Arc<ImapDeletions>,
    /// Selected with EXAMINE: CLOSE then removes nothing (RFC 3501 6.4.2).
    examined: bool,
    mails: Vec<CachedMail>,
    label_membership_generation: Option<u64>,
    /// UIDs already reported as expunged by MOVE or EXPUNGE while the
    /// shared store waits for Tuta's removal event. Scoped to this SELECT.
    locally_expunged: std::collections::HashSet<u32>,
    idle_tag: Option<String>,
    auth_tag: Option<String>,
    password_hash: Option<String>,
    /// Log-correlation id for the connection this session belongs to (see
    /// `imap::SESSION_COUNTER`). `0` in unit tests, which construct a session
    /// with no connection behind it.
    session_id: u64,
    /// Where the GUI's live view hears about this connection. `None` in unit
    /// tests and outside the bridge.
    activity: Option<Activity>,
    peer: Option<std::net::SocketAddr>,
    /// What the client said about itself with `ID`, which may come before or
    /// after it signs in.
    identity: ClientIdentity,
    /// Keeps this client listed in the live view while it is signed in.
    listed: Option<ClientGuard>,
}

impl ImapSession {
    pub fn new(
        store: Arc<MailStore>,
        backend: Arc<dyn MailBackend>,
        password_hash: Option<String>,
        local_store: Option<Arc<LocalStore>>,
    ) -> Self {
        Self {
            store,
            backend,
            local_store,
            state: State::NotAuthenticated,
            selected_folder: None,
            deletions: Arc::default(),
            examined: false,
            mails: Vec::new(),
            label_membership_generation: None,
            locally_expunged: Default::default(),
            idle_tag: None,
            auth_tag: None,
            password_hash,
            session_id: 0,
            activity: None,
            peer: None,
            identity: ClientIdentity::default(),
            listed: None,
        }
    }

    /// Report this connection's activity to the live view.
    pub fn with_activity(mut self, activity: Activity, peer: std::net::SocketAddr) -> Self {
        self.activity = Some(activity);
        self.peer = Some(peer);
        self
    }

    fn report(&self, event: ActivityEvent) {
        if let Some(activity) = &self.activity {
            activity.emit(event);
        }
    }

    /// List this client in the live view once it has signed in.
    fn on_signed_in(&mut self) {
        if let (Some(activity), Some(peer)) = (&self.activity, self.peer) {
            self.listed = Some(activity.connect(self.session_id, peer, &self.identity));
        }
    }

    fn report_folder(&self, folder: Option<String>) {
        if let (Some(activity), Some(_)) = (&self.activity, &self.listed) {
            activity.set_folder(self.session_id, folder);
        }
    }

    /// Tags this session's log lines with a connection id so they can be
    /// paired with the open/close lines logged around it in `imap::mod`.
    pub fn with_session_id(mut self, session_id: u64) -> Self {
        self.session_id = session_id;
        self
    }

    /// The connection id this session's log lines are tagged with.
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn is_logout(&self) -> bool {
        self.state == State::Logout
    }

    pub(crate) fn is_authenticated(&self) -> bool {
        matches!(self.state, State::Authenticated | State::Selected)
    }

    pub fn is_idle(&self) -> bool {
        self.idle_tag.is_some()
    }

    pub fn is_awaiting_auth(&self) -> bool {
        self.auth_tag.is_some()
    }

    pub fn handle_auth_response(&mut self, line: &str) -> Vec<String> {
        let tag = match self.auth_tag.take() {
            Some(t) => t,
            None => return vec![],
        };

        let decoded =
            match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, line.trim()) {
                Ok(d) => zeroize::Zeroizing::new(d),
                Err(_) => {
                    return vec![format!(
                        "{} NO [AUTHENTICATIONFAILED] Invalid base64\r\n",
                        tag
                    )];
                }
            };

        // PLAIN format: \0authcid\0password (authzid is empty)
        let parts: Vec<&[u8]> = decoded.splitn(3, |&b| b == 0).collect();
        let password = zeroize::Zeroizing::new(if parts.len() == 3 {
            String::from_utf8_lossy(parts[2]).into_owned()
        } else if parts.len() == 2 {
            String::from_utf8_lossy(parts[1]).into_owned()
        } else {
            return vec![format!(
                "{} NO [AUTHENTICATIONFAILED] Invalid PLAIN data\r\n",
                tag
            )];
        });

        if let Some(ref expected) = self.password_hash {
            if !crate::util::secret_eq(&password, expected) {
                return vec![format!(
                    "{} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n",
                    tag
                )];
            }
        }

        self.state = State::Authenticated;
        self.on_signed_in();
        info!(
            "IMAP session {}: authenticated via AUTHENTICATE PLAIN",
            self.session_id
        );
        vec![format!("{} OK AUTHENTICATE completed\r\n", tag)]
    }

    /// Wait until the mailbox can be shown (see [`MailStore::loaded`]).
    pub(super) async fn mailbox_loaded(&self) {
        self.store.loaded().await;
    }

    /// The `UIDVALIDITY` this session announces, for replies built outside it.
    pub(super) fn uid_validity(&self) -> u32 {
        self.store.uid_validity()
    }

    pub fn end_idle(&mut self) -> Vec<String> {
        if let Some(tag) = self.idle_tag.take() {
            vec![format!("{} OK IDLE terminated\r\n", tag)]
        } else {
            vec![]
        }
    }

    pub async fn check_new_mail(&mut self) -> Vec<String> {
        let folder = match self.selected_folder.clone() {
            Some(f) => f,
            None => return vec![],
        };

        // A message that leaves and returns keeps its Tuta ID but gets a new
        // UID. Diff and install the same snapshot so sequence numbers agree.
        let mut new_list = self.store.get_folder(&folder.id).await;
        let present: std::collections::HashSet<u32> = new_list.iter().map(|m| m.uid).collect();
        if !self.locally_expunged.is_empty() {
            // Forget a local removal once the store has caught up.
            self.locally_expunged.retain(|uid| present.contains(uid));
            new_list.retain(|m| !self.locally_expunged.contains(&m.uid));
        }

        let mut expunges = Vec::new();
        for (idx, m) in self.mails.iter().enumerate() {
            if !present.contains(&m.uid) {
                expunges.push(idx + 1);
            }
        }
        if expunges.is_empty() && new_list.len() == self.mails.len() {
            return vec![];
        }

        // Apply the new view, then notify. RFC 3501: EXPUNGEs go in
        // descending seqno order so subsequent values are not shifted.
        self.replace_mails(new_list);

        let mut responses = Vec::with_capacity(expunges.len() + 1);
        for s in expunges.into_iter().rev() {
            responses.push(format!("* {} EXPUNGE\r\n", s));
        }
        responses.push(format!("* {} EXISTS\r\n", self.mails.len()));
        responses
    }

    pub async fn handle_command_bytes(&mut self, line: &str) -> Vec<Vec<u8>> {
        let (tag, cmd, args) = parse_command(line);

        let responses = match cmd.to_uppercase().as_str() {
            "CAPABILITY" => self.cmd_capability(&tag),
            "NOOP" => vec![format!("{} OK NOOP completed\r\n", tag)],
            "LOGOUT" => self.cmd_logout(&tag),
            "LOGIN" => self.cmd_login(&tag, args),
            "ID" => self.cmd_id(&tag, args),
            "AUTHENTICATE" => {
                if args.trim().eq_ignore_ascii_case("PLAIN") {
                    self.auth_tag = Some(tag.clone());
                    vec!["+ \r\n".to_string()]
                } else {
                    vec![format!("{} NO Unsupported mechanism\r\n", tag)]
                }
            }
            "LIST" => self.cmd_list(&tag, args, "LIST").await,
            "LSUB" => self.cmd_list(&tag, args, "LSUB").await,
            "SELECT" => self.cmd_select(&tag, args, false).await,
            "EXAMINE" => self.cmd_select(&tag, args, true).await,
            "STATUS" => self.cmd_status(&tag, args).await,
            "FETCH" => return self.cmd_fetch(&tag, args, false).await,
            "UID" => return self.cmd_uid(&tag, args).await,
            "CLOSE" => self.cmd_close(&tag).await,
            "UNSELECT" => self.cmd_unselect(&tag),
            "EXPUNGE" => self.cmd_expunge(&tag).await,
            "SEARCH" => self.cmd_search(&tag, args, false).await,
            "STORE" => self.cmd_store(&tag, args, false).await,
            "MOVE" => self.cmd_move(&tag, args, false).await,
            "COPY" => self.cmd_copy(&tag, args, false).await,
            "IDLE" => {
                self.idle_tag = Some(tag.clone());
                vec!["+ idling\r\n".to_string()]
            }
            "NAMESPACE" => vec![
                "* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n".to_string(),
                format!("{} OK NAMESPACE completed\r\n", tag),
            ],
            _ => vec![format!("{} BAD Unknown command\r\n", tag)],
        };
        responses.into_iter().map(String::into_bytes).collect()
    }

    /// What an `APPEND` to `mailbox` does (see `handle_append` in the
    /// connection loop): Sent and Drafts are supported, nothing else.
    pub(crate) async fn append_target(&self, mailbox: &str) -> AppendTarget {
        let name = super::utf7::decode(mailbox).unwrap_or_else(|| mailbox.to_string());
        let Some(folder) = self.store.folder_by_imap_path(&name).await else {
            return AppendTarget::Unsupported;
        };
        match folder.special_use.as_deref() {
            Some("\\Sent") => AppendTarget::Sent {
                selected: self
                    .selected_folder
                    .as_ref()
                    .is_some_and(|f| f.id == folder.id),
            },
            Some("\\Drafts") => AppendTarget::Drafts,
            _ => AppendTarget::Unsupported,
        }
    }

    /// Save an `APPEND`ed message as a draft and return the UID it gets in
    /// `mailbox`, so the client can drop its previous autosave. `None` means
    /// the draft is saved but has not shown up within `wait`.
    pub(crate) async fn create_draft(
        &self,
        msg: &ParsedMessage,
        mailbox: &str,
        wait: std::time::Duration,
    ) -> Result<Option<u32>, String> {
        let draft = self.backend.create_draft(msg).await?;
        let element_id = draft.element_id.to_string();
        let mut uid = self.uid_in(mailbox, &element_id, wait).await;
        if uid.is_none() {
            // Without the UID, Thunderbird 140 and 153 take another draft for
            // this one and delete it at the next save.
            self.list_draft(mailbox, &draft).await;
            uid = self.uid_in(mailbox, &element_id, Default::default()).await;
        }
        Ok(uid.filter(|&uid| uid != 0))
    }

    /// Add a draft that was just saved to its folder, as its late event will.
    async fn list_draft(&self, mailbox: &str, draft: &IdTupleGenerated) {
        let (list_id, element_id) = (draft.list_id.to_string(), draft.element_id.to_string());
        let name = super::utf7::decode(mailbox).unwrap_or_else(|| mailbox.to_string());
        let folder = self.store.folder_by_imap_path(&name).await;
        let (Some(local_store), Some(folder)) = (&self.local_store, folder) else {
            return;
        };
        match self.backend.load_mail(&list_id, &element_id).await {
            Ok(Some(mail)) => {
                let mut stored = StoredMail {
                    mail,
                    body_loaded: false,
                    uid: 0,
                    attachments_pending: false,
                };
                assign_uid_and_upsert(&self.store, local_store, &folder, &element_id, &mut stored)
                    .await;
            }
            Ok(None) => {}
            Err(e) => log::warn!("The saved draft could not be listed: {e}"),
        }
    }

    /// The UID of mail `element_id` in `mailbox`, waiting up to `wait` for it
    /// to arrive through the event bus.
    async fn uid_in(
        &self,
        mailbox: &str,
        element_id: &str,
        wait: std::time::Duration,
    ) -> Option<u32> {
        let name = super::utf7::decode(mailbox).unwrap_or_else(|| mailbox.to_string());
        let folder = self.store.folder_by_imap_path(&name).await?;
        let mut changes = self.store.subscribe();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(mail) = self.store.mail_in_folder(&folder.id, element_id).await {
                return Some(mail.uid);
            }
            match tokio::time::timeout_at(deadline, changes.changed()).await {
                Ok(Ok(())) => continue,
                _ => return None,
            }
        }
    }

    /// Find Tuta's own Sent copy of a mail this bridge just sent, so an APPEND
    /// to Sent can answer with `APPENDUID` (UIDPLUS) and the client can find
    /// its copy, for example to run its after-send filters. Waits up to `wait`
    /// for the copy to arrive through the event bus.
    pub(crate) async fn sent_copy(
        &self,
        mailbox: &str,
        message_id: Option<&str>,
        wait: std::time::Duration,
    ) -> SentCopy {
        let Some(id) = message_id else {
            return SentCopy::Unknown;
        };
        let Some(element_id) = self.backend.sent_mail_element_id(id).await else {
            return SentCopy::Unknown;
        };
        match self.uid_in(mailbox, &element_id, wait).await {
            Some(uid) => SentCopy::Found(uid),
            None => SentCopy::Pending,
        }
    }

    /// Make the announced UID usable by the next FETCH or STORE without
    /// requiring the client to select Sent again.
    pub(super) async fn report_sent_copy(&mut self, uid: u32) -> (String, SentCopy) {
        if self.seq_to_index(uid, true).is_some() {
            return (String::new(), SentCopy::Found(uid));
        }
        // A recent STORE may not have reached the event bus yet. Keep the
        // session's \Seen flags. Deletion marks already belong to the folder.
        let unread: std::collections::HashMap<_, _> =
            self.mails.iter().map(|m| (m.uid, m.mail.unread)).collect();
        let updates = self.check_new_mail().await.concat();
        for m in &mut self.mails {
            if let Some(&was_unread) = unread.get(&m.uid) {
                m.mail.unread = was_unread;
            }
        }
        // The copy may have left Sent between the lookup and this snapshot.
        let copy = if self.seq_to_index(uid, true).is_some() {
            SentCopy::Found(uid)
        } else {
            SentCopy::Pending
        };
        (updates, copy)
    }

    fn cmd_capability(&self, tag: &str) -> Vec<String> {
        vec![
            "* CAPABILITY IMAP4rev1 AUTH=PLAIN IDLE NAMESPACE UIDPLUS MOVE UNSELECT ID CHILDREN\r\n"
                .to_string(),
            format!("{} OK CAPABILITY completed\r\n", tag),
        ]
    }

    /// ID (RFC 2971): the client says which app it is, which the live view
    /// shows. Allowed in any state.
    fn cmd_id(&mut self, tag: &str, args: &str) -> Vec<String> {
        self.identity = ClientIdentity::from_params(&parse_id_params(args));
        if let (Some(activity), Some(_)) = (&self.activity, &self.listed) {
            activity.identify(self.session_id, &self.identity);
        }
        vec![
            "* ID (\"name\" \"TutaBridge\")\r\n".to_string(),
            format!("{} OK ID completed\r\n", tag),
        ]
    }

    fn cmd_logout(&mut self, tag: &str) -> Vec<String> {
        self.state = State::Logout;
        vec![
            "* BYE TutaBridge signing off\r\n".to_string(),
            format!("{} OK LOGOUT completed\r\n", tag),
        ]
    }

    fn cmd_login(&mut self, tag: &str, args: &str) -> Vec<String> {
        if let Some(ref expected) = self.password_hash {
            let password = zeroize::Zeroizing::new(parse_login_args(args).1);
            if !crate::util::secret_eq(&password, expected) {
                return vec![format!(
                    "{} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n",
                    tag
                )];
            }
        }
        self.state = State::Authenticated;
        self.on_signed_in();
        info!(
            "IMAP session {}: authenticated (bridge session)",
            self.session_id
        );
        vec![format!("{} OK LOGIN completed\r\n", tag)]
    }

    /// LIST and LSUB (RFC 3501 6.3.8 and 6.3.9). Only the mailboxes matching
    /// the reference and pattern are returned: clients that walk the tree a
    /// level at a time (Geary and its forks send `LIST "" "INBOX/%"` for each
    /// folder) loop forever when every LIST returns every folder.
    async fn cmd_list(&self, tag: &str, args: &str, command: &str) -> Vec<String> {
        if self.state == State::NotAuthenticated {
            return vec![format!("{} NO Not authenticated\r\n", tag)];
        }
        let Some((reference, pattern)) = parse_list_args(args) else {
            return vec![format!("{} BAD Invalid {} arguments\r\n", tag, command)];
        };

        let mut responses = Vec::new();
        if pattern.is_empty() {
            // An empty pattern asks for the hierarchy delimiter and the root.
            responses.push(format!("* {} (\\Noselect) \"/\" \"\"\r\n", command));
            responses.push(format!("{} OK {} completed\r\n", tag, command));
            return responses;
        }

        // Names go out in modified UTF-7, so match the pattern against that.
        let canonical = normalize_inbox(&format!("{}{}", reference, pattern));
        let folders = self.store.list_folders().await;
        for folder in &folders {
            let name = super::utf7::encode(&folder.imap_path);
            if !list_pattern_matches(canonical.as_bytes(), normalize_inbox(&name).as_bytes()) {
                continue;
            }
            let mut attrs: Vec<&str> = Vec::new();
            if command == "LIST" {
                let prefix = format!("{}/", folder.imap_path);
                let has_children = folders.iter().any(|f| f.imap_path.starts_with(&prefix));
                attrs.push(if has_children {
                    "\\HasChildren"
                } else {
                    "\\HasNoChildren"
                });
            }
            if let Some(special) = folder.special_use.as_deref() {
                attrs.push(special);
            }
            responses.push(format!(
                "* {} ({}) \"/\" \"{}\"\r\n",
                command,
                attrs.join(" "),
                name.replace('\\', "\\\\").replace('"', "\\\"")
            ));
        }
        responses.push(format!("{} OK {} completed\r\n", tag, command));

        responses
    }

    async fn cmd_select(&mut self, tag: &str, args: &str, examine: bool) -> Vec<String> {
        if self.state == State::NotAuthenticated {
            return vec![format!("{} NO Not authenticated\r\n", tag)];
        }

        let raw_name = args.trim().trim_matches('"');
        let folder_name = super::utf7::decode(raw_name).unwrap_or_else(|| raw_name.to_string());
        let folder = match self.store.folder_by_imap_path(&folder_name).await {
            Some(f) => f,
            None => {
                return vec![format!(
                    "{} NO [NONEXISTENT] Mailbox does not exist\r\n",
                    tag
                )];
            }
        };
        let folder_id = folder.id.clone();
        self.deletions = match self
            .store
            .imap_deletions(&folder_id, self.local_store.as_deref())
            .await
        {
            Ok(flags) => flags,
            Err(e) => {
                log::warn!("Failed to load IMAP deletion marks: {e}");
                self.leave_mailbox();
                return vec![format!("{tag} NO Cannot load mailbox flags\r\n")];
            }
        };
        self.report_folder(Some(folder.imap_path.clone()));
        self.selected_folder = Some(folder);
        self.locally_expunged.clear();
        self.examined = examine;
        self.state = State::Selected;

        match self.refresh_mails(&folder_id).await {
            Ok(uid_next) => {
                let count = self.mails.len();
                let first_unseen = self
                    .mails
                    .iter()
                    .position(|m| m.mail.unread)
                    .map(|i| i + 1)
                    .unwrap_or(0);

                let mut keywords = String::new();
                for (_, keyword) in label_keywords(&self.store.labels().await) {
                    keywords.push(' ');
                    keywords.push_str(&keyword);
                }
                let permanent_flags = if examine {
                    "* OK [PERMANENTFLAGS ()] Read-only\r\n".to_string()
                } else {
                    // Thunderbird stores no tags at all without `\*`.
                    format!(
                        "* OK [PERMANENTFLAGS (\\Seen \\Flagged \\Deleted{keywords} \\*)] Limited\r\n"
                    )
                };
                let done = if examine {
                    format!("{} OK [READ-ONLY] EXAMINE completed\r\n", tag)
                } else {
                    format!("{} OK [READ-WRITE] SELECT completed\r\n", tag)
                };
                let mut resp = vec![
                    format!("* {} EXISTS\r\n", count),
                    "* 0 RECENT\r\n".to_string(),
                    format!(
                        "* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft{keywords})\r\n"
                    ),
                    permanent_flags,
                    format!(
                        "* OK [UIDVALIDITY {}] UIDs valid\r\n",
                        self.store.uid_validity()
                    ),
                    format!("* OK [UIDNEXT {}] Predicted next UID\r\n", uid_next),
                ];
                if first_unseen > 0 {
                    resp.push(format!("* OK [UNSEEN {}] First unseen\r\n", first_unseen));
                }
                resp.push(done);
                resp
            }
            Err(e) => {
                log::error!("Failed to load mails for {}: {}", folder_name, e);
                let done = if examine {
                    format!("{} OK [READ-ONLY] EXAMINE completed\r\n", tag)
                } else {
                    format!("{} OK [READ-WRITE] SELECT completed\r\n", tag)
                };
                vec![
                    "* 0 EXISTS\r\n".to_string(),
                    "* 0 RECENT\r\n".to_string(),
                    done,
                ]
            }
        }
    }

    async fn cmd_status(&self, tag: &str, args: &str) -> Vec<String> {
        if self.state == State::NotAuthenticated {
            return vec![format!("{} NO Not authenticated\r\n", tag)];
        }
        let (raw_name, _) = parse_imap_token(args.trim());
        let folder_name = super::utf7::decode(&raw_name).unwrap_or_else(|| raw_name.clone());
        let Some(folder) = self.store.folder_by_imap_path(&folder_name).await else {
            return vec![format!(
                "{} NO [NONEXISTENT] Mailbox does not exist\r\n",
                tag
            )];
        };
        let (stored, uid_next) = self.store.folder_with_uid_next(&folder.id).await;
        let count = stored.len();
        let unseen = stored.iter().filter(|m| m.mail.unread).count();
        vec![
            format!(
                "* STATUS \"{}\" (MESSAGES {} UNSEEN {} RECENT 0 UIDNEXT {} UIDVALIDITY {})\r\n",
                raw_name,
                count,
                unseen,
                uid_next,
                self.store.uid_validity()
            ),
            format!("{} OK STATUS completed\r\n", tag),
        ]
    }

    async fn cmd_fetch(&mut self, tag: &str, args: &str, uid_mode: bool) -> Vec<Vec<u8>> {
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag).into_bytes()];
        }

        let (seq_set, items) = parse_fetch_args(args);
        if body_sections(&items).is_none() {
            return vec![format!("{} BAD Malformed BODY section\r\n", tag).into_bytes()];
        }
        let indices = self.resolve_sequence_set(&seq_set, uid_mode);
        let keywords = if items.to_ascii_uppercase().contains("FLAGS") {
            self.refresh_label_memberships().await
        } else {
            Vec::new()
        };

        let mut responses = Vec::new();

        for idx in indices {
            if idx >= self.mails.len() {
                continue;
            }

            let elem_id = self.mails[idx]
                .mail
                ._id
                .as_ref()
                .map(|id| id.element_id.to_string());

            // Make sure we have a renderable body before answering a body
            // FETCH. The mailbox lists every message, but only the newest
            // `sync_limit` bodies are pre-warmed — older ones are fetched
            // here, on demand, the first time a client opens them.
            if needs_body(&items) {
                // The syncer (or another connection) may have fetched it
                // since our snapshot; the disk cache also counts. A saved
                // body can also be lost, on a full disk or in a power cut:
                // download it again rather than serve a mail without text.
                let available = match &elem_id {
                    Some(eid) => self.store.get_body(eid).await.is_some(),
                    None => false,
                };
                if available {
                    self.mails[idx].body_loaded = true;
                } else {
                    // Fetch the body on demand, unless this mail is in a
                    // post-failure cooldown (do not re-hit a throttled server
                    // on every client redraw).
                    if let Some(eid) = &elem_id {
                        if self.store.body_fetch_on_cooldown(eid) {
                            return vec![format!(
                                "{} NO [UNAVAILABLE] message body temporarily unavailable, try again later\r\n",
                                tag
                            ).into_bytes()];
                        }
                    }
                    let mail = self.mails[idx].mail.clone();
                    match self.backend.load_mail_details(&mail).await {
                        Ok(details) => {
                            let atts = match self.backend.load_attachments(&mail).await {
                                Ok(atts) => atts,
                                Err(e) => {
                                    log::warn!("On-demand attachments unavailable: {e}");
                                    if let Some(eid) = &elem_id {
                                        self.store.mark_body_fetch_failed(eid);
                                    }
                                    return vec![format!("{} NO [UNAVAILABLE] message attachments cannot be fetched\r\n", tag).into_bytes()];
                                }
                            };
                            let refs: Vec<(&TutanotaFile, &[u8])> =
                                atts.iter().map(|(f, d)| (f, d.as_slice())).collect();
                            let rfc = mail_to_rfc2822(&mail, details.as_ref(), &refs);
                            if let (Some(eid), Some(folder)) = (&elem_id, &self.selected_folder) {
                                if let Some(ls) = &self.local_store {
                                    crate::sync::persist_body(ls, eid, &rfc, details.as_ref());
                                    if let Some(d) = &details {
                                        crate::sync::index_message_id(ls, eid, d);
                                    }
                                }
                                self.store
                                    .update_complete_mail(&folder.id, eid, details, rfc)
                                    .await;
                            }
                            self.mails[idx].body_loaded = true;
                            self.report(ActivityEvent::BodyDownloaded {
                                client: self.session_id,
                            });
                        }
                        Err(e) => {
                            log::warn!(
                                "On-demand body fetch failed for uid={}: {e}",
                                self.mails[idx].uid
                            );
                            if let Some(eid) = &elem_id {
                                self.store.mark_body_fetch_failed(eid);
                            }
                            return vec![format!(
                                "{} NO [UNAVAILABLE] could not fetch message body, try again later\r\n",
                                tag
                            ).into_bytes()];
                        }
                    }
                }
            }

            // One body lookup per message, shared by every FETCH item that
            // needs content. Real body requests may fall back to the disk
            // cache; decoration items (sizes, envelopes, structures) use the
            // warm cache only, so building a message list never storms the
            // disk with per-mail decrypts.
            let body = match &elem_id {
                Some(eid) if needs_body(&items) && self.mails[idx].body_loaded => {
                    self.store.get_body(eid).await
                }
                // A numbered part is served from a body the bridge already
                // holds, on disk included, and never downloads one: clients
                // ask for part 1 of every listed message to build previews.
                Some(eid) if wants_body_part(&items) => self.store.get_body(eid).await,
                Some(eid) if fetch_items_use_content(&items) => self.store.bodies().cached(eid),
                _ => None,
            };

            let cached = &self.mails[idx];
            let seq = idx + 1;
            let deleted = lock_recover(&self.deletions.uids).contains(&cached.uid);
            let resp = build_fetch_response(
                seq,
                cached,
                &items,
                uid_mode,
                body.as_deref(),
                deleted,
                self.is_draft(&cached.mail),
                &keywords,
            );
            responses.push(resp);
        }

        if let (false, Some(folder)) = (responses.is_empty(), &self.selected_folder) {
            self.report(ActivityEvent::Synced {
                client: self.session_id,
                folder: folder.imap_path.clone(),
                messages: responses.len(),
            });
        }
        let cmd_name = if uid_mode { "UID FETCH" } else { "FETCH" };
        responses.push(format!("{} OK {} completed\r\n", tag, cmd_name).into_bytes());
        responses
    }

    async fn cmd_search(&mut self, tag: &str, args: &str, uid_mode: bool) -> Vec<String> {
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag)];
        }

        let query = search::parse(args);
        let ctx = self.resolve_body_search(&query);
        let keywords = self.refresh_label_memberships().await;
        let deleted = lock_recover(&self.deletions.uids).clone();

        let ids: Vec<u32> = self
            .mails
            .iter()
            .enumerate()
            .filter(|(i, cached)| {
                // Warm-cache lookup only: search must not pull thousands of
                // bodies off the disk. A cold body falls back to the
                // metadata-rendered placeholder (real headers, stub body).
                let body = cached
                    .mail
                    ._id
                    .as_ref()
                    .and_then(|id| self.store.bodies().cached(&id.element_id.to_string()));
                let mut view = Self::build_search_view(
                    *i,
                    cached,
                    body.as_deref(),
                    deleted.contains(&cached.uid),
                    self.is_draft(&cached.mail),
                );
                view.keywords = mail_keywords(&cached.mail, &keywords).collect();
                search::matches(&query, &view, &ctx)
            })
            .map(|(i, cached)| if uid_mode { cached.uid } else { (i + 1) as u32 })
            .collect();

        let id_str = ids
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(" ");

        let cmd = if uid_mode { "UID SEARCH" } else { "SEARCH" };
        vec![
            format!("* SEARCH {}\r\n", id_str),
            format!("{} OK {} completed\r\n", tag, cmd),
        ]
    }

    /// Project a cached message onto the fields IMAP SEARCH compares. Derived
    /// strings (From / To / Cc / Bcc / headers) are owned by the [`MsgView`];
    /// the cheap ones (subject, body) borrow straight from `cached`.
    fn build_search_view<'a>(
        idx: usize,
        cached: &'a CachedMail,
        body: Option<&crate::body_cache::BodyEntry>,
        deleted: bool,
        draft: bool,
    ) -> MsgView<'a> {
        // A cold body means headers/size come from the placeholder rendering
        // (real headers from metadata, stub body), same as unloaded messages.
        let placeholder: Option<String> = if body.is_none() {
            Some(mail_to_rfc2822(&cached.mail, None, &[]))
        } else {
            None
        };
        let rfc: &str = body
            .map(|b| b.rfc2822.as_str())
            .or(placeholder.as_deref())
            .unwrap_or("");
        let headers = extract_headers(rfc);
        let size = rfc.len() as u64;

        let details = body.and_then(|b| b.details.as_ref());
        let addresses = address_headers(&cached.mail, body);

        let sent_ms = details
            .map(|d| d.sentDate.as_millis())
            .unwrap_or_else(|| cached.mail.receivedDate.as_millis());

        let element_id = cached
            .mail
            ._id
            .as_ref()
            .map(|id| id.element_id.0.as_str())
            .unwrap_or("");

        MsgView {
            seq: (idx + 1) as u32,
            uid: cached.uid,
            element_id,
            subject: &cached.mail.subject,
            from: format_address(&cached.mail.sender),
            to: join_mailboxes(&addresses.to),
            cc: join_mailboxes(&addresses.cc),
            bcc: join_mailboxes(&addresses.bcc),
            headers,
            date_ms: cached.mail.receivedDate.as_millis(),
            sent_ms,
            unread: cached.mail.unread,
            deleted,
            draft,
            keywords: Vec::new(),
            size,
        }
    }

    /// Resolve the `BODY`/`TEXT` terms of a query against the full-text index,
    /// once per distinct term. With no local store (unit tests) the context is
    /// empty, so body terms match nothing.
    fn resolve_body_search(&self, query: &search::SearchKey) -> search::SearchContext {
        let mut ctx = search::SearchContext::empty();
        let Some(local_store) = &self.local_store else {
            return ctx;
        };
        for term in search::collect_body_terms(query) {
            match local_store.search_body(&term) {
                Ok(ids) => {
                    ctx.body_hits.insert(term, ids.into_iter().collect());
                }
                Err(e) => log::warn!("FTS body search failed for {term:?}: {e}"),
            }
        }
        ctx
    }

    async fn cmd_store(&mut self, tag: &str, args: &str, uid_mode: bool) -> Vec<String> {
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag)];
        }
        if self.examined {
            return vec![format!("{} NO Mailbox is read-only\r\n", tag)];
        }

        let cmd = if uid_mode { "UID STORE" } else { "STORE" };
        let Some((set, flags)) = parse_store_args(args) else {
            return vec![format!("{tag} BAD Invalid {cmd} arguments\r\n")];
        };
        let indices = self.resolve_sequence_set(set, uid_mode);
        let store = self.store.clone();
        let changes_labels = flags.operation == StoreOperation::Replace
            || flags
                .keywords
                .split_ascii_whitespace()
                .any(|flag| !flag.starts_with('\\'));
        let _label_writer =
            if changes_labels && !indices.is_empty() && !store.labels().await.is_empty() {
                Some(store.label_writer.lock().await)
            } else {
                None
            };
        let keywords = self.refresh_label_memberships().await;
        // Keep a simultaneous CLOSE or UID EXPUNGE from acting on a mark
        // while it is being cancelled. Other folders remain independent.
        let deletions = self.deletions.clone();
        let _writer = if flags.deleted.is_some() {
            Some(deletions.writer.lock().await)
        } else {
            None
        };
        // A failed remote update must not leave a deletion armed.
        if flags.deleted == Some(false) {
            if let Err(e) = self.set_deleted(&indices, false) {
                log::warn!("{cmd} failed: {e}");
                return vec![format!("{tag} NO {cmd} failed\r\n")];
            }
        }
        // Use the current mail IDs before a deletion mark can move them to Trash.
        if let Err(e) = self.store_labels(&indices, &flags, &keywords).await {
            log::warn!("Failed to apply labels on server: {e}");
            return vec![format!("{tag} NO Could not apply labels\r\n")];
        }
        if let Err(e) = self.store_flags(&indices, &flags).await {
            log::warn!("{cmd} failed: {e}");
            return vec![format!("{tag} NO {cmd} failed\r\n")];
        }

        let mut responses = Vec::new();
        if !flags.silent {
            let deleted = lock_recover(&self.deletions.uids);
            for i in indices {
                let m = &self.mails[i];
                let uid = if uid_mode {
                    format!("UID {} ", m.uid)
                } else {
                    String::new()
                };
                let flags = mail_flags(
                    &m.mail,
                    deleted.contains(&m.uid),
                    self.is_draft(&m.mail),
                    &keywords,
                );
                responses.push(format!("* {} FETCH ({uid}{flags})\r\n", i + 1));
            }
        }
        responses.push(format!("{tag} OK {cmd} completed\r\n"));
        responses
    }

    async fn store_flags(
        &mut self,
        indices: &[usize],
        flags: &StoreFlags<'_>,
    ) -> Result<(), String> {
        if let Some(seen) = flags.seen {
            let ids: Vec<_> = indices
                .iter()
                .filter_map(|&i| self.mails[i].mail._id.clone())
                .collect();
            let count = ids.len();
            if count > 0 {
                match self.backend.set_unread_status(ids, !seen).await {
                    Ok(()) => {
                        for &i in indices {
                            self.mails[i].mail.unread = !seen;
                        }
                        self.report(ActivityEvent::MarkedRead {
                            client: self.session_id,
                            count,
                            read: seen,
                        });
                    }
                    Err(e) if flags.deleted == Some(true) => return Err(e),
                    // Clients set \Seen by themselves when a mail is opened, and
                    // Thunderbird shows an alert on NO. The FETCH reply already
                    // reports the unchanged flags.
                    Err(e) => log::warn!("Failed to update read status on server: {e}"),
                }
            }
        }
        if flags.deleted == Some(true) {
            self.set_deleted(indices, true)?;
            if let Err(e) = self.trash_marked(indices).await {
                // Answer NO without the mark: the client shows the mail again
                // rather than hiding one that is still in the folder.
                self.set_deleted(indices, false)?;
                return Err(e);
            }
        }
        Ok(())
    }

    fn in_bin(&self) -> bool {
        self.selected_folder
            .as_ref()
            .is_some_and(|f| matches!(f.kind, MailSetKind::Trash | MailSetKind::Spam))
    }

    /// Thunderbird uses the \Draft flag to decide whether to issue UID EXPUNGE
    /// for a superseded draft. It then expunges all the mails that it marked
    /// together. In Trash and Spam that deletes for good, so no flag there.
    fn is_draft(&self, mail: &Mail) -> bool {
        // Tuta MailState.DRAFT.
        mail.state == 0 && !self.in_bin()
    }

    /// Clients hide a mail as soon as it is marked and may expunge it days
    /// later, or never, so move it to Trash now. In Trash and Spam only an
    /// expunge deletes, because it is for good.
    async fn trash_marked(&self, indices: &[usize]) -> Result<(), String> {
        let ids = self.ids_still_here(indices)?;
        if self.in_bin() || ids.is_empty() {
            return Ok(());
        }
        let count = ids.len();
        self.backend
            .trash_mails(ids)
            .await
            .map_err(|e| format!("trash: {e}"))?;
        lock_recover(&self.deletions.trashed).extend(indices.iter().map(|&i| self.mails[i].uid));
        self.report(ActivityEvent::Deleted {
            client: self.session_id,
            count,
        });
        Ok(())
    }

    /// The ids of these mails, without those already moved to Trash.
    fn ids_still_here(&self, indices: &[usize]) -> Result<Vec<tutasdk::IdTupleGenerated>, String> {
        let trashed = lock_recover(&self.deletions.trashed);
        indices
            .iter()
            .map(|&i| &self.mails[i])
            .filter(|m| !trashed.contains(&m.uid))
            .map(|m| m.mail._id.clone().ok_or_else(|| "missing mail id".into()))
            .collect()
    }

    fn set_deleted(&self, indices: &[usize], deleted: bool) -> Result<(), String> {
        let folder = self.selected_folder.as_ref().ok_or("no selected folder")?;
        let marks = lock_recover(&self.deletions.uids);
        let mut changes = Vec::new();
        for &idx in indices {
            let m = &self.mails[idx];
            if marks.contains(&m.uid) != deleted {
                if m.uid == 0 {
                    return Err("unassigned UID".into());
                }
                let id = m.mail._id.as_ref().ok_or("missing mail id")?;
                changes.push((m.uid, id.element_id.0.as_str()));
            }
        }
        drop(marks);
        if changes.is_empty() {
            return Ok(());
        }
        if let Some(db) = &self.local_store {
            db.set_imap_deleted(&folder.id, &changes, deleted)
                .map_err(|e| e.to_string())?;
        }
        let mut marks = lock_recover(&self.deletions.uids);
        for (uid, _) in changes {
            if deleted {
                marks.insert(uid);
            } else {
                marks.remove(&uid);
            }
        }
        Ok(())
    }

    fn clear_removed_marks(&self, indices: &[usize]) {
        if let Err(e) = self.set_deleted(indices, false) {
            // Tuta already accepted the removal. Do not send it again from
            // another selection while waiting for the event to drop the row.
            log::warn!("Failed to clear removed IMAP deletion marks: {e}");
            let mut marks = lock_recover(&self.deletions.uids);
            for &i in indices {
                marks.remove(&self.mails[i].uid);
            }
        }
    }

    async fn store_labels(
        &mut self,
        indices: &[usize],
        flags: &StoreFlags<'_>,
        keywords: &[(IdTupleGenerated, String)],
    ) -> Result<(), String> {
        let mut requested = Vec::new();
        for flag in flags
            .keywords
            .split_ascii_whitespace()
            .filter(|f| !f.starts_with('\\'))
        {
            if let Some((id, _)) = keywords
                .iter()
                .find(|(_, kw)| kw.eq_ignore_ascii_case(flag))
            {
                if !requested.contains(id) {
                    requested.push(id.clone());
                }
            } else {
                debug!("Ignoring unknown IMAP keyword {flag:?}");
            }
        }
        let (added, removed) = match flags.operation {
            StoreOperation::Add => (requested, Vec::new()),
            StoreOperation::Remove => (Vec::new(), requested),
            // Remove the labels any of these mails carries that were not
            // asked for. Folder memberships are not labels, so they stay.
            StoreOperation::Replace => {
                let removed = keywords
                    .iter()
                    .map(|(id, _)| id.clone())
                    .filter(|id| !requested.contains(id))
                    .filter(|id| {
                        indices
                            .iter()
                            .any(|&i| self.mails[i].mail.sets.contains(id))
                    })
                    .collect();
                (requested, removed)
            }
        };
        if added.is_empty() && removed.is_empty() {
            return Ok(());
        }
        let mails: Vec<_> = indices
            .iter()
            .filter_map(|&i| self.mails[i].mail._id.clone())
            .collect();
        if mails.is_empty() {
            return Ok(());
        }

        self.backend
            .apply_labels(mails.clone(), added.clone(), removed.clone())
            .await?;
        self.store
            .update_mail_labels(&mails, &added, &removed)
            .await;
        self.refresh_label_memberships().await;
        Ok(())
    }

    async fn refresh_label_memberships(&mut self) -> Vec<(IdTupleGenerated, String)> {
        let keywords = label_keywords(&self.store.labels().await);
        let generation = self.store.generation();
        if !keywords.is_empty() && self.label_membership_generation != Some(generation) {
            if let Some(folder) = &self.selected_folder {
                // Keep the selected sequence numbers; only refresh the label
                // memberships of UIDs that are still in the shared store.
                let mut memberships = self.store.mail_sets_in_folder(&folder.id).await;
                for mail in &mut self.mails {
                    if let Some(sets) = memberships.remove(&mail.uid) {
                        mail.mail.sets = sets;
                    }
                }
                self.label_membership_generation = Some(generation);
            }
        }
        keywords
    }

    async fn cmd_uid(&mut self, tag: &str, args: &str) -> Vec<Vec<u8>> {
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag).into_bytes()];
        }

        let parts: Vec<&str> = args.splitn(2, ' ').collect();
        let subcmd = parts.first().map(|s| s.to_uppercase()).unwrap_or_default();
        let subargs = parts.get(1).unwrap_or(&"");

        let responses = match subcmd.as_str() {
            "FETCH" => return self.cmd_fetch(tag, subargs, true).await,
            "SEARCH" => self.cmd_search(tag, subargs, true).await,
            "STORE" => self.cmd_store(tag, subargs, true).await,
            "MOVE" => self.cmd_move(tag, subargs, true).await,
            "COPY" => self.cmd_copy(tag, subargs, true).await,
            "EXPUNGE" => self.cmd_uid_expunge(tag, subargs).await,
            _ => vec![format!("{} BAD Unknown UID subcommand\r\n", tag)],
        };
        responses.into_iter().map(String::into_bytes).collect()
    }

    /// CLOSE removes the mails flagged \Deleted, without telling the client
    /// (RFC 3501 6.4.2), unless the mailbox was opened with EXAMINE. It has
    /// no NO answer: clients take it as "left the mailbox" whatever happens,
    /// so a failed removal is logged and the mails stay where they are.
    async fn cmd_close(&mut self, tag: &str) -> Vec<String> {
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag)];
        }
        if !self.examined {
            if let Err(e) = self.expunge_deleted(None).await {
                log::warn!("CLOSE could not remove deleted mails: {e}");
            }
        }
        self.leave_mailbox();
        vec![format!("{} OK CLOSE completed\r\n", tag)]
    }

    /// UNSELECT (RFC 3691): leave the mailbox without removing anything, for
    /// clients that keep mails flagged \Deleted.
    fn cmd_unselect(&mut self, tag: &str) -> Vec<String> {
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag)];
        }
        self.leave_mailbox();
        vec![format!("{} OK UNSELECT completed\r\n", tag)]
    }

    fn leave_mailbox(&mut self) {
        self.report_folder(None);
        self.state = State::Authenticated;
        self.selected_folder = None;
        self.locally_expunged.clear();
        self.examined = false;
        self.mails.clear();
    }

    async fn cmd_expunge(&mut self, tag: &str) -> Vec<String> {
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag)];
        }
        if self.examined {
            return vec![format!("{} NO Mailbox is read-only\r\n", tag)];
        }
        match self.expunge_deleted(None).await {
            Ok(mut responses) => {
                responses.push(format!("{} OK EXPUNGE completed\r\n", tag));
                responses
            }
            Err(e) => {
                log::warn!("EXPUNGE failed: {e}");
                vec![format!("{} NO EXPUNGE failed\r\n", tag)]
            }
        }
    }

    /// UID EXPUNGE (RFC 4315, which UIDPLUS advertises): only the mails both
    /// flagged \Deleted and named in the set go.
    async fn cmd_uid_expunge(&mut self, tag: &str, args: &str) -> Vec<String> {
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag)];
        }
        let set = args.trim();
        // The set is checked whole first: a lenient read of `3:` would name
        // every UID up to 3 and delete them.
        if !is_sequence_set(set) {
            return vec![format!("{} BAD UID EXPUNGE needs a valid UID set\r\n", tag)];
        }
        if self.examined {
            return vec![format!("{} NO Mailbox is read-only\r\n", tag)];
        }
        let uids: std::collections::HashSet<u32> = self
            .resolve_sequence_set(set, true)
            .into_iter()
            .map(|i| self.mails[i].uid)
            .collect();
        match self.expunge_deleted(Some(&uids)).await {
            Ok(mut responses) => {
                responses.push(format!("{} OK UID EXPUNGE completed\r\n", tag));
                responses
            }
            Err(e) => {
                log::warn!("UID EXPUNGE failed: {e}");
                vec![format!("{} NO UID EXPUNGE failed\r\n", tag)]
            }
        }
    }

    /// Remove the mails flagged \Deleted (all of them, or those whose UID is
    /// in `only`) on Tuta, then from this session's view. Returns the
    /// untagged EXPUNGE lines. On failure nothing is removed from the view.
    async fn expunge_deleted(
        &mut self,
        only: Option<&std::collections::HashSet<u32>>,
    ) -> Result<Vec<String>, String> {
        let _writer = self.deletions.writer.lock().await;
        // Check the shared marks at purge time. Another session might have
        // cancelled a deletion, or the mail might already have moved. The ones
        // that we moved to Trash still need their answer.
        if lock_recover(&self.deletions.uids).is_empty() {
            return Ok(Vec::new());
        }
        if let (Some(db), Some(folder)) = (&self.local_store, &self.selected_folder) {
            let current = db.deleted_uids(&folder.id).map_err(|e| e.to_string())?;
            let trashed = lock_recover(&self.deletions.trashed);
            lock_recover(&self.deletions.uids)
                .retain(|uid| current.contains(uid) || trashed.contains(uid));
        }
        let indices: Vec<_> = {
            let marks = lock_recover(&self.deletions.uids);
            self.mails
                .iter()
                .enumerate()
                .filter(|(_, m)| {
                    marks.contains(&m.uid) && only.is_none_or(|uids| uids.contains(&m.uid))
                })
                .map(|(i, _)| i)
                .collect()
        };
        let deleted_ids = self.ids_still_here(&indices)?;
        let deleted_count = deleted_ids.len();
        if !deleted_ids.is_empty() {
            // Trash and Spam are where Tuta deletes permanently; anywhere else
            // an expunged mail goes to Trash.
            match self.selected_folder.as_ref() {
                Some(folder) if matches!(folder.kind, MailSetKind::Trash | MailSetKind::Spam) => {
                    self.backend
                        .delete_mails(deleted_ids, folder)
                        .await
                        .map_err(|e| format!("delete from {}: {e}", folder.imap_path))?;
                }
                _ => {
                    self.backend
                        .trash_mails(deleted_ids)
                        .await
                        .map_err(|e| format!("trash: {e}"))?;
                }
            }
            self.report(ActivityEvent::Deleted {
                client: self.session_id,
                count: deleted_count,
            });
        }
        self.clear_removed_marks(&indices);

        let mut responses = Vec::new();
        for (removed, i) in indices.into_iter().enumerate() {
            let index = i - removed;
            responses.push(format!("* {} EXPUNGE\r\n", index + 1));
            self.locally_expunged.insert(self.mails.remove(index).uid);
        }
        Ok(responses)
    }

    /// MOVE / UID MOVE (RFC 6851): move messages to another mailbox. Tuta
    /// folders are exclusive, so this maps directly to a server-side move; the
    /// messages are then expunged from the source view.
    async fn cmd_move(&mut self, tag: &str, args: &str, uid_mode: bool) -> Vec<String> {
        let label = if uid_mode { "UID MOVE" } else { "MOVE" };
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag)];
        }
        if self.examined {
            return vec![format!("{} NO Mailbox is read-only\r\n", tag)];
        }

        let (seq_set, rest) = args.trim().split_once(' ').unwrap_or((args.trim(), ""));
        let (raw_name, _) = parse_imap_token(rest.trim());
        let folder_name = super::utf7::decode(&raw_name).unwrap_or_else(|| raw_name.clone());
        let target = match self.store.folder_by_imap_path(&folder_name).await {
            Some(f) => f,
            None => return vec![format!("{} NO [TRYCREATE] Mailbox does not exist\r\n", tag)],
        };

        let indices = self.resolve_sequence_set(seq_set, uid_mode);
        let mail_ids: Vec<_> = indices
            .iter()
            .filter_map(|&i| self.mails.get(i))
            .filter_map(|m| m.mail._id.clone())
            .collect::<Vec<_>>();

        if mail_ids.is_empty() {
            return vec![format!("{} OK {} completed\r\n", tag, label)];
        }

        let moved: std::collections::HashSet<String> = mail_ids
            .iter()
            .map(|id| id.element_id.to_string())
            .collect();

        let count = mail_ids.len();
        let _writer = self.deletions.writer.lock().await;
        if let Err(e) = self.backend.move_mails(mail_ids, &target).await {
            log::warn!("{} to {} failed: {}", label, folder_name, e);
            return vec![format!("{} NO {} failed\r\n", tag, label)];
        }
        self.clear_removed_marks(&indices);
        self.report(ActivityEvent::Moved {
            client: self.session_id,
            count,
            folder: target.imap_path.clone(),
        });

        // Expunge the moved messages from the source view (RFC 6851).
        let mut responses = Vec::new();
        let mut seq = 1u32;
        let mut i = 0;
        while i < self.mails.len() {
            let is_moved = self.mails[i]
                .mail
                ._id
                .as_ref()
                .map(|id| moved.contains(&id.element_id.to_string()))
                .unwrap_or(false);
            if is_moved {
                responses.push(format!("* {} EXPUNGE\r\n", seq));
                self.locally_expunged.insert(self.mails.remove(i).uid);
            } else {
                seq += 1;
                i += 1;
            }
        }
        responses.push(format!("{} OK {} completed\r\n", tag, label));
        responses
    }

    /// Tuta folders are exclusive, so a mail cannot be in two of them and
    /// COPY is refused, with one exception: UID COPY to Trash, answered OK
    /// without touching the mail. Geary and its forks never send MOVE: they
    /// delete with UID COPY to Trash, flag \Deleted, UID EXPUNGE, and that
    /// flag is what sends the mail to Trash. Refused from Trash and Spam,
    /// where an expunge deletes for good and the mail would be lost.
    async fn cmd_copy(&self, tag: &str, args: &str, uid_mode: bool) -> Vec<String> {
        if self.state != State::Selected {
            return vec![format!("{} NO No mailbox selected\r\n", tag)];
        }
        let (set, rest) = args.trim().split_once(' ').unwrap_or((args.trim(), ""));
        let (raw_name, _) = parse_imap_token(rest.trim());
        let folder_name = super::utf7::decode(&raw_name).unwrap_or_else(|| raw_name.clone());
        let to_trash = self
            .store
            .folder_by_imap_path(&folder_name)
            .await
            .is_some_and(|f| f.kind == MailSetKind::Trash);
        let from_bin = self
            .selected_folder
            .as_ref()
            .is_some_and(|f| matches!(f.kind, MailSetKind::Trash | MailSetKind::Spam));
        if uid_mode && to_trash && !from_bin && !self.examined {
            if !is_sequence_set(set) {
                return vec![format!("{} BAD UID COPY needs a valid UID set\r\n", tag)];
            }
            return vec![format!("{} OK UID COPY completed\r\n", tag)];
        }
        vec![format!(
            "{} NO [CANNOT] COPY is not supported; use MOVE\r\n",
            tag
        )]
    }

    /// Reload the session's view of `folder_id`. Returns the folder's
    /// `UIDNEXT` as of that same read.
    async fn refresh_mails(&mut self, folder_id: &str) -> Result<u32, String> {
        let (stored, uid_next) = self.store.folder_with_uid_next(folder_id).await;
        self.replace_mails(stored);
        debug!(
            "Refreshed {} mails for {} from store",
            self.mails.len(),
            folder_id
        );
        Ok(uid_next)
    }

    fn replace_mails(&mut self, mut stored: Vec<crate::sync::StoredMail>) {
        self.mails.clear();
        self.label_membership_generation = None;
        // UIDs are stable and assigned by the store; sort ascending so message
        // sequence order matches UID order, as IMAP clients expect.
        stored.sort_by_key(|m| m.uid);

        for sm in stored {
            self.mails.push(CachedMail {
                mail: sm.mail,
                body_loaded: sm.body_loaded,
                uid: sm.uid,
            });
        }
    }

    fn resolve_sequence_set(&self, seq_set: &str, uid_mode: bool) -> Vec<usize> {
        let max = if uid_mode {
            self.mails.iter().map(|m| m.uid).max().unwrap_or(0)
        } else {
            self.mails.len() as u32
        };

        let mut result = Vec::new();
        for part in seq_set.split(',') {
            let part = part.trim();
            if let Some((start, end)) = part.split_once(':') {
                let s = parse_seq_num(start, max);
                let e = parse_seq_num(end, max);
                let (lo, hi) = if s <= e { (s, e) } else { (e, s) };
                if uid_mode {
                    for (idx, mail) in self.mails.iter().enumerate() {
                        if mail.uid >= lo && mail.uid <= hi {
                            result.push(idx);
                        }
                    }
                } else {
                    let lo = lo.max(1);
                    let hi = hi.min(self.mails.len() as u32);
                    for n in lo..=hi {
                        result.push((n - 1) as usize);
                    }
                }
            } else {
                let n = parse_seq_num(part, max);
                if let Some(idx) = self.seq_to_index(n, uid_mode) {
                    result.push(idx);
                }
            }
        }
        result.sort();
        result.dedup();
        result
    }

    fn seq_to_index(&self, num: u32, uid_mode: bool) -> Option<usize> {
        if uid_mode {
            self.mails.iter().position(|m| m.uid == num)
        } else if num >= 1 && (num as usize) <= self.mails.len() {
            Some((num - 1) as usize)
        } else {
            None
        }
    }
}

/// To / Cc / Bcc / Reply-To of a message as the client should see them.
/// Exact from the details while they are in memory; parsed back from the
/// rendered message for a body reloaded from disk, which is all the disk
/// keeps after a restart; the envelope `firstRecipient` for a body never
/// loaded, as its placeholder renders. Bcc is never rendered, so it is only
/// known while the details are warm.
fn address_headers(mail: &Mail, body: Option<&crate::body_cache::BodyEntry>) -> AddressHeaders {
    let pairs = |addrs: &[MailAddress]| {
        addrs
            .iter()
            .map(|a| (a.name.clone(), a.address.clone()))
            .collect()
    };
    match body {
        Some(entry) => match &entry.details {
            Some(d) => AddressHeaders {
                to: pairs(&d.recipients.toRecipients),
                cc: pairs(&d.recipients.ccRecipients),
                bcc: pairs(&d.recipients.bccRecipients),
                reply_to: reply_to_addresses(d)
                    .map(|(name, address)| (name.to_string(), address.to_string()))
                    .collect(),
            },
            None => parse_address_headers(&entry.rfc2822),
        },
        None => AddressHeaders {
            to: pairs(mail.firstRecipient.as_slice()),
            ..AddressHeaders::default()
        },
    }
}

/// `Name <addr>, ...` for SEARCH substring matching.
fn join_mailboxes(mailboxes: &[(String, String)]) -> String {
    mailboxes
        .iter()
        .map(|(name, address)| format_name_and_address(name, address))
        .collect::<Vec<_>>()
        .join(", ")
}

/// True when any FETCH item needs message content (body, headers, size,
/// structure, envelope) rather than pure metadata flags. Gates the per-message
/// body-cache lookup in `cmd_fetch`.
fn fetch_items_use_content(items: &str) -> bool {
    let u = items.to_ascii_uppercase();
    u.contains("BODY") || u.contains("RFC822") || u.contains("ENVELOPE")
}

fn mail_flags(
    mail: &Mail,
    deleted: bool,
    draft: bool,
    keywords: &[(IdTupleGenerated, String)],
) -> String {
    let mut flags = Vec::new();
    if !mail.unread {
        flags.push("\\Seen");
    }
    if deleted {
        flags.push("\\Deleted");
    }
    if draft {
        flags.push("\\Draft");
    }
    flags.extend(mail_keywords(mail, keywords));
    format!("FLAGS ({})", flags.join(" "))
}

fn mail_keywords<'a>(
    mail: &'a Mail,
    keywords: &'a [(IdTupleGenerated, String)],
) -> impl Iterator<Item = &'a str> {
    keywords
        .iter()
        .filter(|(id, _)| mail.sets.contains(id))
        .map(|(_, keyword)| keyword.as_str())
}

/// `body` is the message's cached body when available. Items answered from the
/// rendered message fall back to a placeholder rendering (real headers from
/// metadata, stub body) when it is not, which is what unloaded messages have
/// always returned.
#[allow(clippy::too_many_arguments)]
fn build_fetch_response(
    seq: usize,
    cached: &CachedMail,
    items: &str,
    uid_mode: bool,
    body: Option<&crate::body_cache::BodyEntry>,
    deleted: bool,
    draft: bool,
    keywords: &[(IdTupleGenerated, String)],
) -> Vec<u8> {
    let items_upper = items.to_ascii_uppercase();
    let mut parts = Vec::new();

    // Render the placeholder lazily: pure-metadata fetches (FLAGS, UID,
    // INTERNALDATE) never pay for it.
    let placeholder: Option<String> = if body.is_none() && fetch_items_use_content(items) {
        Some(mail_to_rfc2822(&cached.mail, None, &[]))
    } else {
        None
    };
    let rfc: Option<&str> = body.map(|b| b.rfc2822.as_str()).or(placeholder.as_deref());

    if uid_mode || items_upper.contains("UID") {
        parts.push(format!("UID {}", cached.uid));
    }

    if items_upper.contains("FLAGS") {
        parts.push(mail_flags(&cached.mail, deleted, draft, keywords));
    }

    if items_upper.contains("INTERNALDATE") {
        let date = format_internal_date(cached.mail.receivedDate.as_millis());
        parts.push(format!("INTERNALDATE \"{}\"", date));
    }

    if items_upper.contains("RFC822.SIZE") {
        let size = rfc.map(|r| r.len()).unwrap_or(0);
        parts.push(format!("RFC822.SIZE {}", size));
    }

    if items_upper.contains("ENVELOPE") {
        let addresses = address_headers(&cached.mail, body);
        parts.push(format!("ENVELOPE {}", build_envelope(cached, &addresses)));
    }

    if items_upper.contains("BODYSTRUCTURE") {
        let bs = rfc
            .map(crate::mail::compute_bodystructure)
            .unwrap_or_else(|| {
                "(\"TEXT\" \"HTML\" (\"CHARSET\" \"UTF-8\") NIL NIL \"BASE64\" 0 0)".to_owned()
            });
        parts.push(format!("BODYSTRUCTURE {}", bs));
    }

    let mut parts: Vec<Vec<u8>> = parts.into_iter().map(String::into_bytes).collect();
    for BodySection {
        name: section,
        partial,
    } in body_sections(items).unwrap_or_default()
    {
        if let Some(rfc) = rfc {
            let real = body.map(|b| b.rfc2822.as_str());
            let Some(content) = section_content(rfc, real, section) else {
                continue;
            };
            let bytes = content.as_bytes();
            let (content, origin) = match partial {
                Some((start, count)) => {
                    let from = start.min(bytes.len());
                    let to = start.saturating_add(count).min(bytes.len());
                    (&bytes[from..to], format!("<{start}>"))
                }
                None => (bytes, String::new()),
            };
            let mut part =
                format!("BODY[{section}]{origin} {{{}}}\r\n", content.len()).into_bytes();
            part.extend_from_slice(content);
            parts.push(part);
        }
    }
    if items_upper.contains("RFC822.HEADER") {
        if let Some(rfc) = rfc {
            let headers = extract_headers(rfc);
            parts.push(format!("RFC822.HEADER {{{}}}\r\n{}", headers.len(), headers).into_bytes());
        }
    }

    let has_rfc822_full = items_upper
        .split_whitespace()
        .any(|t| t.trim_matches(|c| c == '(' || c == ')') == "RFC822");
    if has_rfc822_full {
        if let Some(rfc) = rfc {
            parts.push(format!("RFC822 {{{}}}\r\n{}", rfc.len(), rfc).into_bytes());
        }
    }

    let mut response = format!("* {seq} FETCH (").into_bytes();
    response.extend_from_slice(&parts.join(b" ".as_slice()));
    response.extend_from_slice(b")\r\n");
    response
}
/// The reference and mailbox pattern of a LIST or LSUB command, each a quoted
/// string or an atom. Reject LIST-EXTENDED options: they are not supported.
fn parse_list_args(args: &str) -> Option<(String, String)> {
    let (reference, rest) = next_astring(args.trim_start())?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let (pattern, rest) = next_astring(rest.trim_start())?;
    rest.trim().is_empty().then_some((reference, pattern))
}

/// One quoted string or atom at the start of `input`, and what follows it.
fn next_astring(input: &str) -> Option<(String, &str)> {
    if let Some(quoted) = input.strip_prefix('"') {
        let mut value = String::new();
        let mut chars = quoted.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => value.push(chars.next()?.1),
                '"' => return Some((value, &quoted[i + 1..])),
                _ => value.push(c),
            }
        }
        return None;
    }
    let end = input.find(char::is_whitespace).unwrap_or(input.len());
    if end == 0
        || input[..end]
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'(' | b')' | b'{' | b'"' | b'\\'))
    {
        return None;
    }
    Some((input[..end].to_string(), &input[end..]))
}

/// INBOX is case-insensitive (RFC 3501 5.1): spell its first segment
/// `INBOX` so `inbox/%` and `INBOX/%` match the same names.
fn normalize_inbox(name: &str) -> String {
    let bytes = name.as_bytes();
    if bytes.len() >= 5
        && bytes[..5].eq_ignore_ascii_case(b"INBOX")
        && matches!(bytes.get(5), None | Some(b'/') | Some(b'%') | Some(b'*'))
    {
        format!("INBOX{}", &name[5..])
    } else {
        name.to_string()
    }
}

/// LIST wildcards: `*` matches anything, `%` anything but the `/` delimiter.
/// Dynamic programming over (pattern, name) prefixes, so no pattern can make
/// it backtrack exponentially.
fn list_pattern_matches(pattern: &[u8], name: &[u8]) -> bool {
    // row[j]: the pattern so far matches the first j bytes of the name.
    let mut row = vec![false; name.len() + 1];
    row[0] = true;
    for &p in pattern {
        let mut next = vec![false; name.len() + 1];
        match p {
            b'*' | b'%' => {
                for j in 0..=name.len() {
                    next[j] =
                        row[j] || (j > 0 && next[j - 1] && (p == b'*' || name[j - 1] != b'/'));
                }
            }
            _ => {
                for j in 1..=name.len() {
                    next[j] = row[j - 1] && name[j - 1] == p;
                }
            }
        }
        row = next;
    }
    row[name.len()]
}

/// Parse `HEADER.FIELDS (...)` / `HEADER.FIELDS.NOT (...)` out of a FETCH item
/// list. Returns the section echoed as the client sent it, the field names
/// uppercased for matching, and whether the match is negated.
///
/// Clients match FETCH data items to their pending request by the literal
/// section string (RFC 3501 §7.4.2), so the response must echo the requested
/// field list — answering with a rewritten list makes strict clients (Apple
/// Mail) drop the data on the floor.
fn parse_header_fields_section(items: &str) -> Option<(String, Vec<String>, bool)> {
    // ASCII-only uppercasing: it preserves byte offsets, so indices found in
    // `upper` stay valid for slicing `items`. `to_uppercase()` can grow the
    // string (one char mapping to several), shifting the offsets and panicking
    // the slice below on crafted non-ASCII input.
    let upper = items.to_ascii_uppercase();
    let start = upper.find("HEADER.FIELDS")?;
    let negate = upper[start..].starts_with("HEADER.FIELDS.NOT");
    let open = start + upper[start..].find('(')?;
    let close = open + upper[open..].find(')')?;
    let keyword = if negate {
        "HEADER.FIELDS.NOT"
    } else {
        "HEADER.FIELDS"
    };
    let section = format!("{} {}", keyword, &items[open..=close]);
    let fields = upper[open + 1..close]
        .split_whitespace()
        .map(|f| f.trim_matches('"').to_string())
        .collect();
    Some((section, fields, negate))
}

/// Header lines matching (or, when negated, not matching) `fields` — with
/// continuation lines kept attached to their header — terminated by the blank
/// line that delimits a HEADER.FIELDS section.
fn filter_header_fields(rfc: &str, fields: &[String], negate: bool) -> String {
    let header_len = rfc.find("\r\n\r\n").map(|p| p + 2).unwrap_or(rfc.len());
    let mut out = String::new();
    let mut keep = false;
    for line in rfc[..header_len].split_inclusive("\r\n") {
        if !line.starts_with(' ') && !line.starts_with('\t') {
            let name = line.split(':').next().unwrap_or("").trim().to_uppercase();
            keep = fields.iter().any(|f| *f == name) != negate;
        }
        if keep {
            out.push_str(line);
        }
    }
    out.push_str("\r\n");
    out
}

/// RFC 3501 §7.4.2 envelope. From and sender are the mail's sender, the
/// reply-to slot falls back to it when the header is absent; the other
/// address lists come from [`address_headers`]. Bcc and in-reply-to stay NIL.
fn build_envelope(cached: &CachedMail, addresses: &AddressHeaders) -> String {
    let mail = &cached.mail;
    let date = format_rfc2822_date(mail.receivedDate.as_millis());
    let subject = imap_string(&mail.subject);

    let sender = [(mail.sender.name.clone(), mail.sender.address.clone())];
    let from = envelope_address_list(&sender);
    let reply_to = if addresses.reply_to.is_empty() {
        from.clone()
    } else {
        envelope_address_list(&addresses.reply_to)
    };
    let to = envelope_address_list(&addresses.to);
    let cc = envelope_address_list(&addresses.cc);

    let msg_id = mail
        ._id
        .as_ref()
        .map(|id| format!("<{}.{}@tutabridge.local>", id.list_id, id.element_id))
        .unwrap_or_default();
    let msg_id = imap_string(&msg_id);

    format!("(\"{date}\" {subject} {from} {from} {reply_to} {to} {cc} NIL NIL {msg_id})")
}

/// An ENVELOPE address list: `((addr) (addr) ...)`, or `NIL` when empty.
fn envelope_address_list(mailboxes: &[(String, String)]) -> String {
    if mailboxes.is_empty() {
        return "NIL".to_string();
    }
    let inner = mailboxes
        .iter()
        .map(|(name, address)| format_envelope_mailbox(name, address))
        .collect::<Vec<_>>()
        .join(" ");
    format!("({inner})")
}

/// Encode a string as an IMAP nstring. Safe 7-bit text becomes a quoted string;
/// a value holding CR, LF, or 8-bit bytes becomes a server-side literal
/// ({N}CRLF<octets>), since a quoted string may not contain any of those. An
/// empty value becomes "". Without this, a mail subject or sender name with an
/// embedded newline produces a malformed FETCH response and the client cannot
/// parse the message list (an empty mailbox in Thunderbird).
fn imap_string(s: &str) -> String {
    if s.is_empty() {
        return "\"\"".to_string();
    }
    if s.bytes().any(|b| b == b'\r' || b == b'\n' || b >= 0x80) {
        format!("{{{}}}\r\n{}", s.len(), s)
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// One ENVELOPE address structure: `(name NIL mailbox host)`.
fn format_envelope_mailbox(name: &str, address: &str) -> String {
    let (user, domain) = address.split_once('@').unwrap_or((address, ""));
    let name = if name.is_empty() {
        "NIL".to_string()
    } else {
        imap_string(name)
    };
    format!(
        "({} NIL {} {})",
        name,
        imap_string(user),
        imap_string(domain)
    )
}

/// A sequence set as RFC 3501 writes it: comma-separated numbers or ranges,
/// each bound a non-zero number or `*`.
fn is_sequence_set(set: &str) -> bool {
    let bound = |b: &str| {
        b == "*" || (b.parse::<u32>().is_ok_and(|n| n > 0) && b.bytes().all(|c| c.is_ascii_digit()))
    };
    !set.is_empty()
        && set.split(',').all(|item| match item.split_once(':') {
            Some((lo, hi)) => bound(lo) && bound(hi),
            None => bound(item),
        })
}

fn parse_seq_num(s: &str, max: u32) -> u32 {
    if s == "*" {
        max
    } else {
        s.parse::<u32>().unwrap_or(0)
    }
}

fn parse_fetch_args(args: &str) -> (String, String) {
    // A sequence set holds no space or parenthesis, so it ends at the first
    // one. Searching the whole line for `(` would split a bare
    // `BODY.PEEK[HEADER.FIELDS (...)]` item inside its field list.
    let args = args.trim_start();
    let end = args
        .find(|c: char| c.is_whitespace() || c == '(')
        .unwrap_or(args.len());
    (args[..end].to_string(), args[end..].trim().to_string())
}

#[derive(Debug, PartialEq)]
enum StoreOperation {
    Replace,
    Add,
    Remove,
}

#[derive(Debug, PartialEq)]
struct StoreFlags<'a> {
    seen: Option<bool>,
    deleted: Option<bool>,
    silent: bool,
    operation: StoreOperation,
    keywords: &'a str,
}

fn parse_store_args(args: &str) -> Option<(&str, StoreFlags<'_>)> {
    let (set, rest) = args.trim().split_once(' ')?;
    if !is_sequence_set(set) {
        return None;
    }
    let (item, flags) = rest.trim_start().split_once(' ')?;
    let item = item.to_ascii_uppercase();
    let operation = match item.strip_suffix(".SILENT").unwrap_or(&item) {
        "FLAGS" => StoreOperation::Replace,
        "+FLAGS" => StoreOperation::Add,
        "-FLAGS" => StoreOperation::Remove,
        _ => return None,
    };
    let flags = flags.trim();
    let flags = match flags.strip_prefix('(') {
        Some(list) => list.strip_suffix(')')?,
        None => flags,
    };
    if flags.contains(['(', ')']) {
        return None;
    }
    // FLAGS replaces the entire set, including flags omitted by the client.
    let change = |name| {
        let present = flags
            .split_ascii_whitespace()
            .any(|f| f.eq_ignore_ascii_case(name));
        match operation {
            StoreOperation::Replace => Some(present),
            StoreOperation::Add => present.then_some(true),
            StoreOperation::Remove => present.then_some(false),
        }
    };
    Some((
        set,
        StoreFlags {
            seen: change(r"\Seen"),
            deleted: change(r"\Deleted"),
            silent: item.ends_with(".SILENT"),
            operation,
            keywords: flags,
        },
    ))
}

/// The keyword Thunderbird gives a tag of this name (`nsMsgTagService::AddTag`),
/// so a label matches its tag. Thunderbird lowercases it; keywords ignore case.
fn label_keyword(name: &str) -> String {
    let mut keyword = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_graphic() && !b"=()[]{}%*\"\\<>;&".contains(&byte) {
            keyword.push(byte as char);
        } else {
            keyword.push_str(&format!("={byte:02x}"));
        }
    }
    // Thunderbird replaces a longer key with a hash of the name.
    if keyword.len() > 50 {
        return format!("&x-moz-{}", hex::encode(&Sha256::digest(name)[..16]));
    }
    keyword
}

fn label_keywords(labels: &[LabelInfo]) -> Vec<(IdTupleGenerated, String)> {
    let mut keywords: Vec<_> = labels
        .iter()
        .map(|label| (label.id.clone(), label_keyword(&label.name)))
        .filter(|(_, keyword)| !keyword.is_empty())
        .collect();
    keywords.sort_by(|(a, _), (b, _)| a.element_id.as_str().cmp(b.element_id.as_str()));

    // Reserve every unsuffixed keyword so a collision can't take a name
    // that already belongs to another label.
    let mut used: HashSet<_> = keywords
        .iter()
        .map(|(_, kw)| kw.to_ascii_lowercase())
        .collect();
    let mut seen = HashSet::new();
    for (_, keyword) in &mut keywords {
        if !seen.insert(keyword.to_ascii_lowercase()) {
            for suffix in 2.. {
                let candidate = format!("{keyword}_{suffix}");
                if used.insert(candidate.to_ascii_lowercase()) {
                    *keyword = candidate;
                    break;
                }
            }
        }
    }
    keywords
}

/// The octets of one BODY section, `None` for a section that cannot be
/// served. `rfc` is the message as rendered for this FETCH, which is a
/// placeholder with a stub body when `real`, the downloaded message, is
/// absent: enough for header sections, never for a numbered part.
fn section_content<'a>(rfc: &'a str, real: Option<&'a str>, section: &str) -> Option<Cow<'a, str>> {
    let upper = section.to_ascii_uppercase();
    match upper.as_str() {
        "" => Some(Cow::Borrowed(rfc)),
        "TEXT" => Some(Cow::Borrowed(
            rfc.split_once("\r\n\r\n").map_or("", |(_, body)| body),
        )),
        "HEADER" => Some(Cow::Owned(extract_headers(rfc))),
        _ if upper.starts_with("HEADER.FIELDS") => {
            let (_, fields, negate) = parse_header_fields_section(section)?;
            Some(Cow::Owned(filter_header_fields(rfc, &fields, negate)))
        }
        _ => crate::mail::mime::section(real?, section),
    }
}

/// Whether a FETCH asks for a numbered MIME part (`BODY[1]`, `BODY[2.MIME]`).
fn wants_body_part(items: &str) -> bool {
    body_sections(items)
        .unwrap_or_default()
        .iter()
        .any(|s| s.name.starts_with(|c: char| c.is_ascii_digit()))
}

#[derive(Debug, PartialEq)]
struct BodySection<'a> {
    name: &'a str,
    partial: Option<(usize, usize)>,
}

/// Top-level BODY sections and optional (offset, count) byte ranges.
fn body_sections(items: &str) -> Option<Vec<BodySection<'_>>> {
    let mut sections = Vec::new();
    let mut rest = items;
    while let Some(open) = rest.find('[') {
        let name = rest[..open]
            .rsplit(|c: char| c.is_whitespace() || c == '(')
            .next()?;
        let tail = &rest[open + 1..];
        let close = tail.find(']')?;
        if name.eq_ignore_ascii_case("BODY") || name.eq_ignore_ascii_case("BODY.PEEK") {
            let partial = if let Some(range) = tail[close + 1..].strip_prefix('<') {
                let (range, _) = range.split_once('>')?;
                let (start, count) = range.split_once('.')?;
                if !start.bytes().all(|b| b.is_ascii_digit())
                    || !count.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                let count = count.parse::<usize>().ok()?;
                if count == 0 {
                    return None;
                }
                Some((start.parse().ok()?, count))
            } else {
                None
            };
            sections.push(BodySection {
                name: &tail[..close],
                partial,
            });
        }
        rest = &tail[close + 1..];
    }
    Some(sections)
}

/// Only full-message and TEXT requests need an on-demand body download.
/// Header and metadata requests must not download the whole mailbox.
fn needs_body(items: &str) -> bool {
    if body_sections(items)
        .unwrap_or_default()
        .iter()
        .any(|s| s.name.is_empty() || s.name.eq_ignore_ascii_case("TEXT"))
    {
        return true;
    }
    items
        .split(|c: char| c == '(' || c == ')' || c.is_whitespace())
        .any(|token| token.eq_ignore_ascii_case("RFC822"))
}

/// The `(field value ...)` list of an ID command as pairs; `NIL` (no list)
/// or a `NIL` value yields nothing for it.
fn parse_id_params(args: &str) -> Vec<(String, String)> {
    let Some(inner) = args
        .trim()
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return Vec::new();
    };
    let mut tokens = Vec::new();
    let mut rest = inner.trim_start();
    // RFC 2971 allows 30 pairs at most.
    while !rest.is_empty() && tokens.len() < 60 {
        let (token, after) = parse_imap_token(rest);
        if after.len() == rest.len() {
            break;
        }
        tokens.push(token);
        rest = after.trim_start();
    }
    tokens
        .chunks_exact(2)
        .filter(|pair| !pair[1].eq_ignore_ascii_case("NIL"))
        .map(|pair| (pair[0].clone(), pair[1].clone()))
        .collect()
}

fn parse_login_args(args: &str) -> (String, String) {
    let args = args.trim();
    let (user, rest) = parse_imap_token(args);
    let (pass, _) = parse_imap_token(rest.trim_start());
    (user, pass)
}

fn parse_imap_token(s: &str) -> (String, &str) {
    if s.starts_with('"') {
        // Unescaping cannot grow the token. Reserve before copying so a
        // password never leaves an old allocation behind during growth.
        let mut result = String::with_capacity(s.len() - 1);
        let mut chars = s[1..].char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => {
                    if let Some((_, escaped)) = chars.next() {
                        result.push(escaped);
                    }
                }
                '"' => return (result, &s[i + 2..]),
                _ => result.push(c),
            }
        }
        (result, "")
    } else {
        let end = s.find(char::is_whitespace).unwrap_or(s.len());
        (
            s[..end].to_string(),
            if end < s.len() { &s[end..] } else { "" },
        )
    }
}

fn parse_command(line: &str) -> (String, String, &str) {
    let parts: Vec<&str> = line.splitn(3, ' ').collect();
    let tag = parts.first().unwrap_or(&"*").to_string();
    let cmd = parts.get(1).unwrap_or(&"").to_string();
    // LOGIN arguments contain the password. Borrow the wiped connection
    // buffer, including when parse_append probes a non-APPEND command.
    let args = parts.get(2).copied().unwrap_or("");
    (tag, cmd, args)
}

/// What an `APPEND` can do with its target mailbox.
pub(crate) enum AppendTarget {
    /// Tuta already keeps mail sent through the bridge here.
    Sent { selected: bool },
    /// The message is saved as a draft.
    Drafts,
    /// Tuta cannot create a mail anywhere else.
    Unsupported,
}

/// Where an APPEND to Sent stands relative to the mails this bridge sent.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SentCopy {
    /// Tuta's copy is in Sent under this UID.
    Found(u32),
    /// Sent through this bridge, but Tuta's copy has not arrived yet.
    Pending,
    /// Not sent through this bridge recently: nothing would keep it.
    Unknown,
}

/// A parsed `APPEND` command: the tag, the target mailbox, and the size of the
/// trailing `{N}` message literal the client is about to send.
pub(crate) struct AppendRequest {
    pub tag: String,
    pub mailbox: String,
    pub literal_size: usize,
}

/// Parse an `APPEND` command line. Returns `None` if it is not a well-formed
/// APPEND (so the caller falls back to normal command handling). The literal
/// reading itself happens at the socket level, since the session is line based.
pub(crate) fn parse_append(line: &str) -> Option<AppendRequest> {
    let (tag, cmd, args) = parse_command(line);
    if !cmd.eq_ignore_ascii_case("APPEND") {
        return None;
    }
    let mailbox = append_first_token(args)?;
    let literal_size = append_literal_size(args)?;
    Some(AppendRequest {
        tag,
        mailbox,
        literal_size,
    })
}

/// The first argument token of an APPEND (the mailbox), honoring quoting.
fn append_first_token(args: &str) -> Option<String> {
    let s = args.trim_start();
    if let Some(rest) = s.strip_prefix('"') {
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    } else {
        let end = s.find(char::is_whitespace).unwrap_or(s.len());
        (end > 0).then(|| s[..end].to_string())
    }
}

/// The size declared by the trailing `{N}` (or non-sync `{N+}`) literal.
fn append_literal_size(args: &str) -> Option<usize> {
    let open = args.rfind('{')?;
    let close = args[open..].find('}')? + open;
    args[open + 1..close]
        .trim_end_matches('+')
        .parse::<usize>()
        .ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crypto_primitives::{aes::Aes256Key, key::GenericAesKey};

    // Existing text assertions decode strictly; partial-literal tests use the byte API.
    impl ImapSession {
        pub(crate) async fn handle_command(&mut self, line: &str) -> Vec<String> {
            self.handle_command_bytes(line)
                .await
                .into_iter()
                .map(|bytes| String::from_utf8(bytes).expect("text response"))
                .collect()
        }
    }

    fn build_fetch_response(
        seq: usize,
        cached: &CachedMail,
        items: &str,
        uid_mode: bool,
        body: Option<&crate::body_cache::BodyEntry>,
    ) -> String {
        String::from_utf8(super::build_fetch_response(
            seq,
            cached,
            items,
            uid_mode,
            body,
            false,
            false,
            &[],
        ))
        .expect("text response")
    }

    use base64::Engine;
    use tutasdk::date::DateTime;
    use tutasdk::entities::generated::tutanota::{MailAddress, MailDetails};
    use tutasdk::GeneratedId;
    use tutasdk::IdTupleGenerated;

    fn test_id(s: &str) -> GeneratedId {
        GeneratedId(s.to_string())
    }

    fn make_test_mail(uid: u32, subject: &str, unread: bool) -> CachedMail {
        CachedMail {
            mail: Mail {
                _id: Some(IdTupleGenerated::new(
                    test_id("mail_list"),
                    test_id("mail_elem"),
                )),
                _permissions: test_id("perm1"),
                _format: 0,
                _ownerEncSessionKey: None,
                subject: subject.to_string(),
                receivedDate: DateTime::from_millis(1735130245000),
                state: 2,
                unread,
                confidential: false,
                replyType: 0,
                _ownerGroup: None,
                differentEnvelopeSender: None,
                listUnsubscribe: false,
                movedTime: None,
                phishingStatus: 0,
                authStatus: None,
                method: 0,
                recipientCount: 1,
                encryptionAuthStatus: None,
                _ownerKeyVersion: None,
                processingState: 0,
                processNeeded: false,
                sendAt: None,
                serverClassificationData: None,
                _kdfNonce: None,
                sender: MailAddress {
                    _id: None,
                    name: "Sender".to_string(),
                    address: "sender@tuta.com".to_string(),
                    contact: None,
                    _errors: Default::default(),
                },
                attachments: vec![],
                conversationEntry: IdTupleGenerated::new(
                    test_id("conv_list"),
                    test_id("conv_elem"),
                ),
                firstRecipient: Some(MailAddress {
                    _id: None,
                    name: "Recip".to_string(),
                    address: "recip@test.com".to_string(),
                    contact: None,
                    _errors: Default::default(),
                }),
                mailDetails: None,
                mailDetailsDraft: None,
                bucketKey: None,
                sets: vec![],
                clientSpamClassifierResult: None,
                _errors: Default::default(),
            },
            body_loaded: true,
            uid,
        }
    }

    /// The body entry `make_test_mail` used to carry inline; tests pass it to
    /// `build_fetch_response` explicitly now that bodies live in the cache.
    fn make_test_body() -> crate::body_cache::BodyEntry {
        crate::body_cache::BodyEntry {
            details: None,
            rfc2822: "Date: Wed, 25 Dec 2024 12:30:45 +0000\r\nFrom: sender@tuta.com\r\nSubject: Test\r\n\r\nBody\r\n".to_string(),
        }
    }

    // --- imap_string / ENVELOPE encoding ---

    #[test]
    fn imap_string_quotes_plain_ascii() {
        assert_eq!(imap_string("Hello world"), "\"Hello world\"");
    }

    #[test]
    fn imap_string_escapes_quote_and_backslash() {
        assert_eq!(imap_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }

    #[test]
    fn imap_string_empty_is_empty_quotes() {
        assert_eq!(imap_string(""), "\"\"");
    }

    #[test]
    fn imap_string_uses_literal_for_newline() {
        // A quoted string may not contain CR/LF, so it must become a literal.
        let s = "La\nselection";
        assert_eq!(imap_string(s), format!("{{{}}}\r\n{}", s.len(), s));
    }

    #[test]
    fn imap_string_uses_literal_for_8bit() {
        let s = "sélection"; // UTF-8 'é' is 8-bit
        assert_eq!(imap_string(s), format!("{{{}}}\r\n{}", s.len(), s));
    }

    #[test]
    fn build_envelope_newline_subject_uses_literal() {
        // Regression: a newline in the subject used to be emitted as a quoted
        // string, producing a malformed FETCH response that broke the client's
        // parse of the message list (an empty mailbox in Thunderbird).
        let subj = "La\nselection Courtois - Le bien du mois";
        let env = build_envelope(&make_test_mail(1, subj, false), &AddressHeaders::default());
        assert!(
            env.contains(&format!("{{{}}}\r\n{}", subj.len(), subj)),
            "subject must be a literal, got: {env}"
        );
        assert!(
            !env.contains("\"La"),
            "subject must not be a quoted string holding the newline: {env}"
        );
    }

    // --- address_headers / build_envelope ---

    fn mailbox(name: &str, address: &str) -> (String, String) {
        (name.to_string(), address.to_string())
    }

    /// Details with a To, a Cc and a Reply-To, as a received mail carries them.
    fn full_details() -> MailDetails {
        use tutasdk::entities::generated::tutanota::EncryptedMailAddress;

        let mut details = make_details("<p>b</p>");
        details.recipients.ccRecipients = vec![MailAddress {
            _id: None,
            name: "Zoë".to_string(),
            address: "zoe@test.com".to_string(),
            contact: None,
            _errors: Default::default(),
        }];
        details.replyTos = vec![
            EncryptedMailAddress {
                _id: None,
                name: "Support".to_string(),
                address: " help@replies.example.com ".to_string(),
                _errors: Default::default(),
            },
            EncryptedMailAddress {
                _id: None,
                name: String::new(),
                address: String::new(),
                _errors: Default::default(),
            },
        ];
        details
    }

    /// A body fetched during this run: rendered message plus its details.
    fn warm(mail: &Mail, details: MailDetails) -> crate::body_cache::BodyEntry {
        crate::body_cache::BodyEntry {
            rfc2822: crate::mail::mail_to_rfc2822(mail, Some(&details), &[]),
            details: Some(details),
        }
    }

    /// A body reloaded from disk: the rendered message without its details.
    fn disk_reloaded(mail: &Mail, details: &MailDetails) -> crate::body_cache::BodyEntry {
        crate::body_cache::BodyEntry {
            details: None,
            rfc2822: crate::mail::mail_to_rfc2822(mail, Some(details), &[]),
        }
    }

    fn expected_full() -> AddressHeaders {
        AddressHeaders {
            to: vec![mailbox("Recip", "recip@test.com")],
            cc: vec![mailbox("Zoë", "zoe@test.com")],
            bcc: vec![],
            reply_to: vec![mailbox("Support", "help@replies.example.com")],
        }
    }

    #[test]
    fn address_headers_come_from_details_while_they_are_warm() {
        let mail = make_mail("m1", "Receipt", false);
        let mut entry = warm(&mail, full_details());
        // A rendered message that disagrees must lose to the details.
        entry.rfc2822 = "To: other@x.com\r\nReply-To: other@x.com\r\n\r\nbody".to_string();
        assert_eq!(address_headers(&mail, Some(&entry)), expected_full());
    }

    #[test]
    fn address_headers_are_parsed_back_from_a_body_reloaded_from_disk() {
        // After a restart the disk only holds the rendered message: the
        // addresses must round-trip through it, display names decoded.
        let mail = make_mail("m1", "Receipt", false);
        let entry = disk_reloaded(&mail, &full_details());
        assert_eq!(address_headers(&mail, Some(&entry)), expected_full());
    }

    #[test]
    fn address_headers_of_an_unloaded_body_are_the_first_recipient() {
        let mail = make_mail("m1", "Receipt", false);
        assert_eq!(
            address_headers(&mail, None),
            AddressHeaders {
                to: vec![mailbox("Recip", "recip@test.com")],
                ..AddressHeaders::default()
            }
        );
    }

    #[test]
    fn build_envelope_lists_reply_to_and_cc() {
        let env = build_envelope(&make_test_mail(1, "Receipt", false), &expected_full());
        let from = "((\"Sender\" NIL \"sender\" \"tuta.com\"))";
        let reply_to = "((\"Support\" NIL \"help\" \"replies.example.com\"))";
        let to = "((\"Recip\" NIL \"recip\" \"test.com\"))";
        let cc = "(({4}\r\nZoë NIL \"zoe\" \"test.com\"))";
        assert!(
            env.ends_with(&format!(
                "{from} {from} {reply_to} {to} {cc} NIL NIL \"<mail_list.mail_elem@tutabridge.local>\")"
            )),
            "{env}"
        );
    }

    #[test]
    fn build_envelope_date_is_rfc2822() {
        // RFC 3501 §7.4.2: the envelope date is the message's Date: header —
        // an RFC 2822/5322 date-time — so it must not use the INTERNALDATE
        // format ("25-Dec-2024 12:37:25 +0000").
        let mut cached = make_test_mail(1, "Receipt", false);
        cached.mail.receivedDate = DateTime::from_millis(1735130245000);
        let env = build_envelope(&cached, &AddressHeaders::default());
        assert!(
            env.starts_with("(\"Wed, 25 Dec 2024 12:37:25 +0000\" "),
            "ENVELOPE date must be an RFC 2822 date-time, got: {env}"
        );
    }

    #[test]
    fn build_envelope_without_reply_to_or_cc_falls_back_to_from_and_nil() {
        // RFC 3501 §7.4.2: the reply-to slot repeats From when the header is
        // absent; an empty list is a bare NIL, not an empty parenthesised list.
        let addresses = AddressHeaders {
            to: vec![mailbox("Recip", "recip@test.com")],
            ..AddressHeaders::default()
        };
        let env = build_envelope(&make_test_mail(1, "Receipt", false), &addresses);
        let from = "((\"Sender\" NIL \"sender\" \"tuta.com\"))";
        let to = "((\"Recip\" NIL \"recip\" \"test.com\"))";
        assert!(
            env.contains(&format!("{from} {from} {from} {to} NIL NIL NIL ")),
            "{env}"
        );
    }

    // --- parse_command ---

    #[test]
    fn test_parse_command_full() {
        let (tag, cmd, args) = parse_command("A001 LOGIN user pass");
        assert_eq!(tag, "A001");
        assert_eq!(cmd, "LOGIN");
        assert_eq!(args, "user pass");
    }

    #[test]
    fn test_parse_command_no_args() {
        let (tag, cmd, args) = parse_command("A002 NOOP");
        assert_eq!(tag, "A002");
        assert_eq!(cmd, "NOOP");
        assert_eq!(args, "");
    }

    #[test]
    fn test_parse_command_tag_only() {
        let (tag, cmd, args) = parse_command("A003");
        assert_eq!(tag, "A003");
        assert_eq!(cmd, "");
        assert_eq!(args, "");
    }

    #[test]
    fn test_parse_command_empty() {
        let (tag, cmd, args) = parse_command("");
        assert_eq!(tag, "");
        assert_eq!(cmd, "");
        assert_eq!(args, "");
    }

    // --- parse_fetch_args ---

    #[test]
    fn test_parse_fetch_args_with_parens() {
        let (seq, items) = parse_fetch_args("1:* (FLAGS UID)");
        assert_eq!(seq, "1:*");
        assert_eq!(items, "(FLAGS UID)");
    }

    #[test]
    fn test_parse_fetch_args_without_parens() {
        let (seq, items) = parse_fetch_args("1 FLAGS");
        assert_eq!(seq, "1");
        assert_eq!(items, "FLAGS");
    }

    #[test]
    fn test_parse_fetch_args_complex() {
        let (seq, items) = parse_fetch_args("1:5 (BODY.PEEK[HEADER.FIELDS (DATE FROM)])");
        assert_eq!(seq, "1:5");
        assert_eq!(items, "(BODY.PEEK[HEADER.FIELDS (DATE FROM)])");
    }

    // --- parse_store_args ---

    #[test]
    fn test_parse_store_args() {
        let (seq, flags) = parse_store_args("1:3 +FLAGS (\\Seen)").unwrap();
        assert_eq!(seq, "1:3");
        assert_eq!(flags.seen, Some(true));
        assert_eq!(flags.deleted, None);
        assert!(!flags.silent);
        assert_eq!(
            parse_store_args(r"1 +flags \DeletedX").unwrap().1.deleted,
            None
        );
    }

    // --- parse_seq_num ---

    #[test]
    fn test_parse_seq_num_number() {
        assert_eq!(parse_seq_num("42", 100), 42);
    }

    #[test]
    fn test_parse_seq_num_star() {
        assert_eq!(parse_seq_num("*", 100), 100);
    }

    #[test]
    fn test_parse_seq_num_invalid() {
        assert_eq!(parse_seq_num("abc", 100), 0);
    }

    #[test]
    fn test_parse_seq_num_zero() {
        assert_eq!(parse_seq_num("0", 100), 0);
    }

    // --- needs_body ---

    #[test]
    fn fetch_args_split_at_the_end_of_the_sequence_set() {
        // Geary and Convey send a lone item without the surrounding list.
        assert_eq!(
            parse_fetch_args("1:2 body.peek[header.fields (references)]"),
            (
                "1:2".to_string(),
                "body.peek[header.fields (references)]".to_string()
            )
        );
        assert_eq!(
            parse_fetch_args("1:*(FLAGS)"),
            ("1:*".to_string(), "(FLAGS)".to_string())
        );
        assert_eq!(parse_fetch_args("7"), ("7".to_string(), String::new()));
    }

    #[test]
    fn test_needs_body() {
        assert!(needs_body("(BODY[])"));
        assert!(needs_body("(BODY.PEEK[])"));
        assert!(needs_body("(RFC822)"));
        assert!(!needs_body("(ENVELOPE)"));
        assert!(needs_body("(FLAGS BODY[])"));
        assert!(!needs_body("(FLAGS)"));
        assert!(!needs_body("(FLAGS UID INTERNALDATE)"));
        assert!(!needs_body("(RFC822.SIZE)"));
        assert!(!needs_body("(BODYSTRUCTURE)"));
    }

    // --- build_fetch_response ---

    #[test]
    fn test_build_fetch_response_flags_only() {
        let cached = make_test_mail(1, "Test", false);
        let resp = build_fetch_response(1, &cached, "(FLAGS)", false, None);
        assert_eq!(resp, "* 1 FETCH (FLAGS (\\Seen))\r\n");
    }

    #[test]
    fn test_build_fetch_response_flags_unread() {
        let cached = make_test_mail(1, "Test", true);
        let resp = build_fetch_response(1, &cached, "(FLAGS)", false, None);
        assert_eq!(resp, "* 1 FETCH (FLAGS ())\r\n");
    }

    #[test]
    fn test_build_fetch_response_uid_mode() {
        let cached = make_test_mail(42, "Test", false);
        let resp = build_fetch_response(3, &cached, "(FLAGS)", true, None);
        assert!(resp.contains("UID 42"));
        assert!(resp.contains("FLAGS (\\Seen)"));
    }

    #[test]
    fn test_build_fetch_response_internaldate() {
        let cached = make_test_mail(1, "Test", false);
        let resp = build_fetch_response(1, &cached, "(INTERNALDATE)", false, None);
        assert!(resp.contains("INTERNALDATE \"25-Dec-2024 12:37:25 +0000\""));
    }

    #[test]
    fn test_build_fetch_response_rfc822_size() {
        let cached = make_test_mail(1, "Test", false);
        let body = make_test_body();
        let resp = build_fetch_response(1, &cached, "(RFC822.SIZE)", false, Some(&body));
        assert!(resp.contains(&format!("RFC822.SIZE {}", body.rfc2822.len())));
    }

    #[test]
    fn test_build_fetch_response_rfc822_size_placeholder_when_cold() {
        // Without a cached body the size comes from the metadata-rendered
        // placeholder, never 0.
        let cached = make_test_mail(1, "Test", false);
        let resp = build_fetch_response(1, &cached, "(RFC822.SIZE)", false, None);
        assert!(!resp.contains("RFC822.SIZE 0"), "got: {resp}");
        assert!(resp.contains("RFC822.SIZE "));
    }

    #[test]
    fn test_build_fetch_response_envelope() {
        let cached = make_test_mail(1, "Hello World", false);
        let resp = build_fetch_response(1, &cached, "(ENVELOPE)", false, None);
        assert!(resp.contains("ENVELOPE"));
        assert!(resp.contains("Hello World"));
        assert!(resp.contains("\"sender\" \"tuta.com\""));
    }

    #[test]
    fn test_build_fetch_response_body_peek() {
        let cached = make_test_mail(1, "Test", false);
        let body = make_test_body();
        let resp = build_fetch_response(1, &cached, "(BODY.PEEK[])", false, Some(&body));
        assert!(resp.contains("BODY[] {"));
        assert!(resp.contains("From: sender@tuta.com"));
    }

    #[test]
    fn test_build_fetch_response_rfc822_full() {
        let cached = make_test_mail(1, "Test", false);
        let body = make_test_body();
        let resp = build_fetch_response(1, &cached, "(RFC822)", false, Some(&body));
        assert!(resp.contains("RFC822 {"));
        assert!(resp.contains("From: sender@tuta.com"));
    }

    // --- format_envelope_addr ---

    #[test]
    fn envelope_mailbox_with_name() {
        assert_eq!(
            format_envelope_mailbox("John Doe", "john@example.com"),
            "(\"John Doe\" NIL \"john\" \"example.com\")"
        );
    }

    #[test]
    fn envelope_mailbox_without_name() {
        assert_eq!(
            format_envelope_mailbox("", "john@example.com"),
            "(NIL NIL \"john\" \"example.com\")"
        );
    }

    #[test]
    fn envelope_mailbox_without_domain() {
        assert_eq!(
            format_envelope_mailbox("", "localonly"),
            "(NIL NIL \"localonly\" \"\")"
        );
    }

    #[test]
    fn envelope_mailbox_escapes_quotes_in_name() {
        // Inner quotes are backslash-escaped inside the IMAP quoted string.
        assert_eq!(
            format_envelope_mailbox("John \"JD\" Doe", "john@example.com"),
            "(\"John \\\"JD\\\" Doe\" NIL \"john\" \"example.com\")"
        );
    }

    // --- extract_headers (via rfc2822 module) ---

    #[test]
    fn test_extract_headers_from_rfc() {
        let rfc = "Date: Mon, 01 Jan 2024\r\nFrom: a@b.com\r\n\r\nBody content";
        let headers = extract_headers(rfc);
        assert_eq!(headers, "Date: Mon, 01 Jan 2024\r\nFrom: a@b.com\r\n\r\n");
    }

    // --- parse_command edge cases ---

    #[test]
    fn test_parse_command_with_extra_spaces() {
        let (tag, cmd, args) = parse_command("A1 FETCH 1:* (FLAGS UID)");
        assert_eq!(tag, "A1");
        assert_eq!(cmd, "FETCH");
        assert_eq!(args, "1:* (FLAGS UID)");
    }

    // --- build_fetch_response: combined items ---

    #[test]
    fn test_build_fetch_response_multiple_items() {
        let cached = make_test_mail(5, "Multi", true);
        let resp = build_fetch_response(3, &cached, "(FLAGS UID INTERNALDATE)", false, None);
        assert!(resp.starts_with("* 3 FETCH ("));
        assert!(resp.contains("FLAGS ()"));
        assert!(resp.contains("UID 5"));
        assert!(resp.contains("INTERNALDATE"));
    }

    // --- needs_body: RFC822 not matching RFC822.HEADER etc ---

    #[test]
    fn test_needs_body_rfc822_variants() {
        assert!(needs_body("(RFC822)"));
        assert!(!needs_body("(RFC822.SIZE)"));
        assert!(!needs_body("(RFC822.HEADER)"));
        assert!(!needs_body("(RFC822.TEXT)"));
        assert!(needs_body("(RFC822.SIZE RFC822)"));
        assert!(needs_body("(FLAGS RFC822)"));
    }

    // --- parse_fetch_args: edge cases ---

    #[test]
    fn test_parse_fetch_args_star_range() {
        let (seq, items) = parse_fetch_args("1:* (FLAGS)");
        assert_eq!(seq, "1:*");
        assert_eq!(items, "(FLAGS)");
    }

    // --- parse_seq_num: large numbers ---

    #[test]
    fn test_parse_seq_num_large_number() {
        assert_eq!(parse_seq_num("999999", 100), 999999);
    }

    #[test]
    fn test_parse_seq_num_negative() {
        assert_eq!(parse_seq_num("-1", 100), 0);
    }

    // --- build_envelope: subject with quotes ---

    #[test]
    fn test_build_envelope_subject_with_quotes() {
        let cached = make_test_mail(1, "Re: \"Important\" stuff", false);
        let resp = build_fetch_response(1, &cached, "(ENVELOPE)", false, None);
        assert!(resp.contains("\\\"Important\\\""));
        assert!(!resp.contains("\"\"Important\"\""));
    }

    // --- HEADER.FIELDS: section echo and field filtering ---

    #[test]
    fn header_fields_response_echoes_requested_list_verbatim() {
        let cached = make_test_mail(1, "Test", false);
        // Apple Mail-style request: long list, lowercase, includes fields the
        // message doesn't have. The response section must echo this list.
        let body = make_test_body();
        let resp = build_fetch_response(
            1,
            &cached,
            "(BODY.PEEK[HEADER.FIELDS (date subject from x-priority x-universally-unique-identifier)])",
            false,
            Some(&body),
        );
        assert!(
            resp.contains(
                "BODY[HEADER.FIELDS (date subject from x-priority x-universally-unique-identifier)]"
            ),
            "section must echo the client's field list: {resp}"
        );
        assert!(resp.contains("Subject: Test"));
        assert!(resp.contains("From: sender@tuta.com"));
    }

    #[test]
    fn header_fields_filters_to_requested_fields() {
        let rfc = "Date: Wed, 25 Dec 2024 12:30:45 +0000\r\nFrom: a@b.c\r\nX-Long: first\r\n\tcontinued\r\nSubject: Hi\r\n\r\nBody\r\n";
        let got = filter_header_fields(rfc, &["SUBJECT".into(), "X-LONG".into()], false);
        assert_eq!(got, "X-Long: first\r\n\tcontinued\r\nSubject: Hi\r\n\r\n");
        // Negated: everything except the listed fields.
        let not = filter_header_fields(rfc, &["X-LONG".into(), "DATE".into()], true);
        assert_eq!(not, "From: a@b.c\r\nSubject: Hi\r\n\r\n");
    }

    #[test]
    fn parse_header_fields_section_variants() {
        let (section, fields, negate) =
            parse_header_fields_section("(BODY.PEEK[HEADER.FIELDS (From To)])").unwrap();
        assert_eq!(section, "HEADER.FIELDS (From To)");
        assert_eq!(fields, vec!["FROM".to_string(), "TO".to_string()]);
        assert!(!negate);

        let (section, fields, negate) =
            parse_header_fields_section("(BODY[HEADER.FIELDS.NOT (received)])").unwrap();
        assert_eq!(section, "HEADER.FIELDS.NOT (received)");
        assert_eq!(fields, vec!["RECEIVED".to_string()]);
        assert!(negate);

        assert!(parse_header_fields_section("(FLAGS UID)").is_none());
    }

    #[test]
    fn parse_header_fields_section_survives_length_changing_unicode() {
        // 'ﬀ' (3 bytes) uppercases to "FF" (2 bytes) under to_uppercase(),
        // shrinking the string and shifting every later byte offset; the parser
        // must not slice `items` with offsets computed on the shifted string.
        let (section, fields, negate) =
            parse_header_fields_section("(ﬀ BODY.PEEK[HEADER.FIELDS (From To)])").unwrap();
        assert_eq!(section, "HEADER.FIELDS (From To)");
        assert_eq!(fields, vec!["FROM".to_string(), "TO".to_string()]);
        assert!(!negate);
    }

    #[test]
    fn bare_header_fetch_returns_all_headers() {
        let cached = make_test_mail(1, "Test", false);
        let body = make_test_body();
        let resp = build_fetch_response(1, &cached, "(BODY.PEEK[HEADER])", false, Some(&body));
        assert!(resp.contains("BODY[HEADER] {"), "got: {resp}");
        assert!(resp.contains("Subject: Test"));
        let resp = build_fetch_response(1, &cached, "(RFC822.HEADER)", false, Some(&body));
        assert!(resp.contains("RFC822.HEADER {"), "got: {resp}");
    }

    // --- needs_body: only real body content triggers an on-demand fetch ---

    #[test]
    fn needs_body_skips_metadata_and_header_fetches() {
        // List-building items are answered from metadata, no fetch.
        assert!(!needs_body("(FLAGS UID)"));
        assert!(!needs_body("(ENVELOPE)"));
        assert!(!needs_body("(FLAGS UID RFC822.SIZE ENVELOPE)"));
        assert!(!needs_body(
            "(BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE)])"
        ));
        assert!(!needs_body("(UID RFC822.SIZE BODYSTRUCTURE FLAGS)"));
        assert!(!needs_body("(RFC822.HEADER)"));
        assert!(!needs_body("(BODY.PEEK[1.MIME])"));
    }

    #[test]
    fn needs_body_triggers_for_body_content() {
        assert!(needs_body("(BODY[])"));
        assert!(needs_body("(BODY.PEEK[])"));
        assert!(needs_body("(RFC822)"));
        assert!(needs_body("(FLAGS BODY.PEEK[])"));
        assert!(needs_body("BODY[]"));
    }

    #[test]
    fn text_fetch_preserves_body_bytes_and_combines_sections() {
        let cached = make_test_mail(1, "Test", true);
        let content = "--boundary\r\nContent-Type: text/plain\r\n\r\nété\r\n--boundary--\r\n";
        let body = crate::body_cache::BodyEntry {
            details: None,
            rfc2822: format!("Subject: Test\r\nFrom: sender@example.test\r\n\r\n{content}"),
        };
        for request in ["BODY.PEEK[TEXT]", "body.peek[text]", "BODY[TEXT]"] {
            let section = request.split_once('[').unwrap().1;
            let response = build_fetch_response(1, &cached, request, false, Some(&body));
            assert_eq!(
                response,
                format!(
                    "* 1 FETCH (BODY[{section} {{{}}}\r\n{content})\r\n",
                    content.len()
                )
            );
            assert!(needs_body(request));
        }
        let response = build_fetch_response(1, &cached,
            "(BODY.PEEK[HEADER.FIELDS (subject)] BODY.PEEK[TEXT] BODY.PEEK[HEADER.FIELDS (from)] RFC822.HEADER)",
            true, Some(&body));
        assert_eq!(response, format!(
            "* 1 FETCH (UID 1 BODY[HEADER.FIELDS (subject)] {{17}}\r\nSubject: Test\r\n\r\n BODY[TEXT] {{{}}}\r\n{content} BODY[HEADER.FIELDS (from)] {{29}}\r\nFrom: sender@example.test\r\n\r\n RFC822.HEADER {{44}}\r\nSubject: Test\r\nFrom: sender@example.test\r\n\r\n)\r\n",
            content.len()));
    }

    #[test]
    fn partial_fetch_returns_exact_octets_and_origin() {
        let cached = make_test_mail(1, "Test", true);
        let body = crate::body_cache::BodyEntry {
            details: None,
            rfc2822: "Subject: Test\r\n\r\naéz".into(),
        };
        for (start, count, bytes) in [
            (0, 2, &b"a\xc3"[..]),
            (2, 1, &b"\xa9"[..]),
            (3, 99, &b"z"[..]),
            (4, 1, &b""[..]),
            (99, 1, &b""[..]),
            (usize::MAX, 1, &b""[..]),
            (1, usize::MAX, &b"\xc3\xa9z"[..]),
        ] {
            let request = format!("BODY.PEEK[TEXT]<{start}.{count}>");
            let response = super::build_fetch_response(
                1,
                &cached,
                &request,
                false,
                Some(&body),
                false,
                false,
                &[],
            );
            let mut expected =
                format!("* 1 FETCH (BODY[TEXT]<{start}> {{{}}}\r\n", bytes.len()).into_bytes();
            expected.extend_from_slice(bytes);
            expected.extend_from_slice(b")\r\n");
            assert_eq!(response, expected);
        }
        assert_eq!(
            build_fetch_response(
                1,
                &cached,
                "BODY.PEEK[HEADER.FIELDS (Subject)]<1.4>",
                false,
                Some(&body)
            ),
            "* 1 FETCH (BODY[HEADER.FIELDS (Subject)]<1> {4}\r\nubje)\r\n"
        );
    }

    #[test]
    fn body_sections_handles_unicode_and_rejects_malformed_ranges() {
        assert_eq!(
            body_sections("(é BODY.PEEK[TEXT] BODY[HEADER])")
                .unwrap()
                .iter()
                .map(|s| s.name)
                .collect::<Vec<_>>(),
            vec!["TEXT", "HEADER"]
        );
        assert_eq!(body_sections("(NOTBODY[TEXT])"), Some(vec![]));
        for request in [
            "BODY.PEEK[TEXT",
            "BODY.PEEK[TEXT]<0.0>",
            "BODY[]<1.2.3>",
            "BODY[]<+1.2>",
            "BODY[]<1>",
            "BODY[]<1.2",
        ] {
            assert!(body_sections(request).is_none(), "{request}");
        }
    }

    #[tokio::test]
    async fn text_fetch_loads_cold_body_once_and_keeps_peek_unread() {
        let mail = make_mail("text", "Test", true);
        let details = make_details(&format!("<p>{}</p>", "Synthetic body ".repeat(500)));
        let expected = mail_to_rfc2822(&mail, Some(&details), &[]);
        let content = expected.split_once("\r\n\r\n").unwrap().1;
        let backend = Arc::new(MockBackend::with_mails(vec![mail.clone()]));
        backend.add_details("text", details);
        let store = MailStore::new();
        store.set_folder_list(vec![inbox_folder()]).await;
        store
            .set_folder(
                "inbox",
                vec![StoredMail {
                    mail,
                    body_loaded: false,
                    uid: 1,
                    attachments_pending: false,
                }],
            )
            .await;
        let mut session = ImapSession::new(store, backend.clone(), None, None);
        session.handle_command("a LOGIN u p").await;
        session.handle_command("b SELECT INBOX").await;
        let response = session
            .handle_command("c UID FETCH 1 (BODY.PEEK[HEADER.FIELDS (subject)])")
            .await;
        assert!(response[0].contains("Subject: Test"));
        let response = session
            .handle_command("c UID FETCH 1 (BODY.PEEK[TEXT]<0.0>)")
            .await;
        assert!(response[0].starts_with("c BAD "));
        assert_eq!(*backend.details_calls.lock().unwrap(), 0);
        let response = session
            .handle_command_bytes("c UID FETCH 1 (UID BODY.PEEK[]<0.4096>)")
            .await;
        let mut wanted = b"* 1 FETCH (UID 1 BODY[]<0> {4096}\r\n".to_vec();
        wanted.extend_from_slice(&expected.as_bytes()[..4096]);
        wanted.extend_from_slice(b")\r\n");
        assert_eq!(response[0], wanted);
        for _ in 0..2 {
            let response = session
                .handle_command(
                    "d UID FETCH 1 (BODY.PEEK[TEXT] BODY.PEEK[HEADER.FIELDS (subject)])",
                )
                .await;
            assert!(response[0].contains(&format!("BODY[TEXT] {{{}}}\r\n{content}", content.len())));
            assert!(
                response[0].contains("BODY[HEADER.FIELDS (subject)] {17}\r\nSubject: Test\r\n\r\n")
            );
            assert_eq!(response.last().unwrap(), "d OK UID FETCH completed\r\n");
        }
        assert_eq!(*backend.details_calls.lock().unwrap(), 1);
        assert!(backend.unread_calls.lock().unwrap().is_empty());
        assert!(session.mails[0].mail.unread);

        // Drive the real writer with a literal containing only half of 'é'.
        session.store.bodies().insert(
            "text",
            crate::body_cache::BodyEntry {
                details: None,
                rfc2822: "Subject: Test\r\n\r\naéz".into(),
            },
        );
        let mut reader = &b"e UID FETCH 1 (BODY.PEEK[TEXT]<2.1>)\r\n"[..];
        let mut writer = Vec::new();
        let mut watch = session.store.subscribe();
        super::super::run_connection_loop(&mut reader, &mut writer, &mut session, &mut watch)
            .await
            .unwrap();
        assert_eq!(
            writer,
            b"* 1 FETCH (UID 1 BODY[TEXT]<2> {1}\r\n\xa9)\r\ne OK UID FETCH completed\r\n"
        );
    }

    /// A power cut can leave an empty file for a mail that counts as loaded.
    #[tokio::test]
    async fn a_lost_body_is_downloaded_again_or_refused() {
        let dir = std::env::temp_dir().join(format!("tb-lost-{}", rand::random::<u64>()));
        let local = open_cache(&dir);
        let mail = make_mail("lost", "s", false);
        local
            .upsert_mail_metadata(&crate::sync::mail_to_metadata(&mail, "inbox", 1))
            .unwrap();
        std::fs::write(dir.join("mails/lost.eml.enc"), b"").unwrap();
        let backend = Arc::new(MockBackend::new());
        backend.add_details("lost", make_details("<p>The text</p>"));
        let text = base64::engine::general_purpose::STANDARD.encode("<p>The text</p>");
        for offline in [true, false] {
            let store = MailStore::new();
            store.bodies().set_local_store(local.clone());
            store.set_folder_list(vec![inbox_folder()]).await;
            crate::sync::load_cached_folder(&store, &local, &inbox_folder())
                .await
                .unwrap();
            assert!(store.get_folder("inbox").await[0].body_loaded);
            let mut s = ImapSession::new(store, backend.clone(), None, Some(local.clone()));
            s.handle_command("a LOGIN u p").await;
            s.handle_command("b SELECT INBOX").await;
            backend.set_fail_details(offline);
            let r = s.handle_command("c UID FETCH 1 (BODY.PEEK[])").await;
            assert_eq!(r[0].starts_with("c NO [UNAVAILABLE]"), offline, "{r:?}");
            assert_eq!(r[0].contains(&text), !offline, "{r:?}");
        }
        assert!(local.read_eml("lost").unwrap().unwrap().contains(&text));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Geary and Convey build each list preview from the first 256 octets of
    /// part 1 and its MIME header (#118).
    #[tokio::test]
    async fn numbered_parts_are_served_from_a_held_body_without_downloading() {
        let mail = make_mail("text", "Test", true);
        let details = make_details("<p>Synthetic body</p>");
        let rfc = mail_to_rfc2822(&mail, Some(&details), &[]);
        let backend = Arc::new(MockBackend::with_mails(vec![mail.clone()]));
        backend.add_details("text", details);
        let store = MailStore::new();
        store.set_folder_list(vec![inbox_folder()]).await;
        store
            .set_folder(
                "inbox",
                vec![StoredMail {
                    mail,
                    body_loaded: false,
                    uid: 1,
                    attachments_pending: false,
                }],
            )
            .await;
        let mut session = ImapSession::new(store, backend.clone(), None, None);
        session.handle_command("a LOGIN u p").await;
        session.handle_command("b SELECT INBOX").await;

        // Not downloaded yet: no data, and the preview does not fetch it.
        for command in [
            "c uid fetch 1 body.peek[1]<0.256>",
            "c uid fetch 1 body.peek[1.mime]",
            "c UID FETCH 1 (BODY[1])",
        ] {
            assert_eq!(
                session.handle_command(command).await,
                ["* 1 FETCH (UID 1)\r\n", "c OK UID FETCH completed\r\n"],
                "{command}"
            );
        }
        assert_eq!(*backend.details_calls.lock().unwrap(), 0);

        session.store.bodies().insert(
            "text",
            crate::body_cache::BodyEntry {
                details: None,
                rfc2822: rfc,
            },
        );
        let plain = base64::engine::general_purpose::STANDARD.encode("Synthetic body\n");
        assert_eq!(
            session
                .handle_command("d uid fetch 1 body.peek[1]<0.256>")
                .await[0],
            format!(
                "* 1 FETCH (UID 1 BODY[1]<0> {{{}}}\r\n{plain})\r\n",
                plain.len()
            )
        );
        assert_eq!(
            session.handle_command("e uid fetch 1 body.peek[1.mime]").await[0],
            "* 1 FETCH (UID 1 BODY[1.mime] {78}\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n)\r\n"
        );
        // The size BODYSTRUCTURE announces for part 1 is what BODY[1] returns.
        let response = session
            .handle_command("f UID FETCH 1 (BODYSTRUCTURE BODY.PEEK[1] BODY.PEEK[3])")
            .await;
        assert!(response[0].contains(&format!("\"BASE64\" {} 1)", plain.len())));
        assert!(response[0].ends_with(&format!(" BODY[1] {{{}}}\r\n{plain})\r\n", plain.len())));
        assert_eq!(*backend.details_calls.lock().unwrap(), 0);
    }

    #[test]
    fn numbered_parts_never_come_from_the_placeholder() {
        let cached = make_test_mail(1, "Test", true);
        // Without the downloaded body the message is a stub: its header
        // sections are real, its parts are not.
        let response = build_fetch_response(
            1,
            &cached,
            "(BODY.PEEK[1] BODY.PEEK[1.MIME] BODY.PEEK[HEADER.FIELDS (Subject)])",
            false,
            None,
        );
        assert_eq!(
            response,
            "* 1 FETCH (BODY[HEADER.FIELDS (Subject)] {17}\r\nSubject: Test\r\n\r\n)\r\n"
        );
        assert!(wants_body_part("(UID BODY.PEEK[1]<0.256>)"));
        assert!(wants_body_part("body.peek[2.mime]"));
        assert!(!wants_body_part(
            "(BODY.PEEK[TEXT] BODY[] BODY[HEADER] RFC822.SIZE)"
        ));
        assert!(!needs_body("(BODY.PEEK[1] BODY.PEEK[1.MIME])"));
    }

    /// The commands Geary and Convey send to list and open a message (#118):
    /// one item per FETCH, lowercase, without the surrounding list.
    #[tokio::test]
    async fn lone_fetch_items_without_a_list_are_answered() {
        let mails = vec![
            make_mail("one", "First", true),
            make_mail("two", "Second", true),
        ];
        let backend = Arc::new(MockBackend::with_mails(mails.clone()));
        backend.add_details("one", make_details("<p>Synthetic body</p>"));
        let store = MailStore::new();
        store.set_folder_list(vec![inbox_folder()]).await;
        let stored = mails
            .into_iter()
            .zip(1..)
            .map(|(mail, uid)| StoredMail {
                mail,
                body_loaded: false,
                uid,
                attachments_pending: false,
            })
            .collect();
        store.set_folder("inbox", stored).await;
        let mut session = ImapSession::new(store, backend.clone(), None, None);
        session.handle_command("a LOGIN u p").await;
        session.handle_command("b SELECT INBOX").await;

        let response = session
            .handle_command("c uid fetch 1:2 body.peek[header.fields (date from subject)]")
            .await;
        assert_eq!(response.len(), 3, "{response:?}");
        assert!(
            response[0].starts_with("* 1 FETCH (UID 1 BODY[header.fields (date from subject)] {")
        );
        assert!(response[0].contains("Subject: First\r\n"));
        assert!(response[1].starts_with("* 2 FETCH (UID 2 "));
        assert!(response[1].contains("Subject: Second\r\n"));
        assert_eq!(response[2], "c OK UID FETCH completed\r\n");
        // Listing headers downloads no body.
        assert_eq!(*backend.details_calls.lock().unwrap(), 0);

        let response = session
            .handle_command("d uid fetch 1 body.peek[text]")
            .await;
        assert!(response[0].starts_with("* 1 FETCH (UID 1 BODY[text] {"));
        assert_eq!(*backend.details_calls.lock().unwrap(), 1);
    }

    // =================================================================
    // Integration tests with MockBackend
    // =================================================================

    use crate::mail::ParsedMessage;
    use crate::sync::MailStore;
    use crate::tuta::MailBackend;
    use std::sync::Mutex;
    use tutasdk::entities::generated::tutanota::{Body, Recipients};

    type LabelCall = (
        Vec<IdTupleGenerated>,
        Vec<IdTupleGenerated>,
        Vec<IdTupleGenerated>,
    );

    struct MockBackend {
        mails: Mutex<Vec<Mail>>,
        details: Mutex<std::collections::HashMap<String, MailDetails>>,
        trashed: Mutex<Vec<IdTupleGenerated>>,
        deleted: Mutex<Vec<(Vec<IdTupleGenerated>, String)>>,
        fail_expunge: Mutex<bool>,
        fail_seen: Mutex<bool>,
        unread_calls: Mutex<Vec<(Vec<IdTupleGenerated>, bool)>>,
        sent: Mutex<Vec<ParsedMessage>>,
        moved: Mutex<Vec<(Vec<IdTupleGenerated>, String)>>,
        label_calls: Mutex<Vec<LabelCall>>,
        fail_labels: Mutex<bool>,
        fail_details: Mutex<bool>,
        attachment_failure: Mutex<u8>,
        details_calls: Mutex<usize>,
        attachments: Mutex<Vec<(TutanotaFile, Vec<u8>)>>,
        /// Submitted Message-ID -> element id of the mail sent with it.
        sent_ids: Mutex<std::collections::HashMap<String, String>>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                mails: Mutex::new(Vec::new()),
                details: Mutex::new(std::collections::HashMap::new()),
                trashed: Mutex::new(Vec::new()),
                deleted: Mutex::new(Vec::new()),
                fail_expunge: Mutex::new(false),
                fail_seen: Mutex::new(false),
                unread_calls: Mutex::new(Vec::new()),
                sent: Mutex::new(Vec::new()),
                moved: Mutex::new(Vec::new()),
                label_calls: Mutex::new(Vec::new()),
                fail_labels: Mutex::new(false),
                fail_details: Mutex::new(false),
                attachment_failure: Mutex::new(0),
                details_calls: Mutex::new(0),
                attachments: Mutex::new(Vec::new()),
                sent_ids: Mutex::new(std::collections::HashMap::new()),
            }
        }

        fn set_fail_details(&self, v: bool) {
            *self.fail_details.lock().unwrap() = v;
        }

        fn with_mails(mails: Vec<Mail>) -> Self {
            let m = Self::new();
            *m.mails.lock().unwrap() = mails;
            m
        }

        fn add_details(&self, element_id: &str, details: MailDetails) {
            self.details
                .lock()
                .unwrap()
                .insert(element_id.to_string(), details);
        }
    }

    use crate::sync::StoredMail;
    use crate::tuta::FolderInfo;
    use tutabridge_tuta::folder_system::MailSetKind;

    fn inbox_folder() -> FolderInfo {
        FolderInfo {
            id: "inbox".to_string(),
            list_id: "folders".to_string(),
            entries_list_id: "inbox_entries".to_string(),
            kind: MailSetKind::Inbox,
            imap_path: "INBOX".to_string(),
            special_use: None,
        }
    }

    #[tokio::test]
    async fn uid_move_moves_to_target_and_expunges() {
        let m1 = make_mail("e1", "one", false);
        let m2 = make_mail("e2", "two", false);
        let backend = Arc::new(MockBackend::with_mails(vec![m1.clone(), m2.clone()]));
        let store = MailStore::new();
        let target = FolderInfo {
            id: "cust".to_string(),
            list_id: "folders".to_string(),
            entries_list_id: "cust_entries".to_string(),
            kind: MailSetKind::Custom,
            imap_path: "Work".to_string(),
            special_use: None,
        };
        store.set_folder_list(vec![inbox_folder(), target]).await;
        store
            .set_folder(
                "inbox",
                vec![
                    StoredMail {
                        mail: m1,
                        body_loaded: false,
                        uid: 1,
                        attachments_pending: false,
                    },
                    StoredMail {
                        mail: m2,
                        body_loaded: false,
                        uid: 2,
                        attachments_pending: false,
                    },
                ],
            )
            .await;
        let mut session = ImapSession::new(store, backend.clone(), None, None);
        session.handle_command("a LOGIN u p").await;
        session.handle_command("b SELECT INBOX").await;

        let resp = session.handle_command("c UID MOVE 1 Work").await;
        assert!(
            resp.iter().any(|r| r.contains("EXPUNGE")),
            "expected EXPUNGE, got {resp:?}"
        );
        assert!(resp.last().unwrap().contains("OK UID MOVE"));

        let moved = backend.moved.lock().unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].1, "cust");
        assert_eq!(moved[0].0.len(), 1);
    }

    #[tokio::test]
    async fn on_demand_body_fetch_failure_returns_no_and_cooldowns() {
        let mail = make_mail("ed", "subj", false);
        let backend = Arc::new(MockBackend::with_mails(vec![mail.clone()]));
        backend.set_fail_details(true);
        let store = MailStore::new();
        store.set_folder_list(vec![inbox_folder()]).await;
        store
            .set_folder(
                "inbox",
                vec![StoredMail {
                    mail,
                    body_loaded: false,
                    uid: 1,
                    attachments_pending: false,
                }],
            )
            .await;
        let mut session = ImapSession::new(store.clone(), backend.clone(), None, None);
        session.handle_command("a LOGIN u p").await;
        session.handle_command("b SELECT INBOX").await;

        // A failed on-demand body fetch returns NO [UNAVAILABLE] (not a fake
        // body) and arms the shared cooldown.
        let resp = session.handle_command("c UID FETCH 1 (BODY[])").await;
        assert!(
            resp.last().unwrap().contains("NO [UNAVAILABLE]"),
            "expected NO on failure, got {resp:?}"
        );
        assert!(store.body_fetch_on_cooldown("ed"));

        // While cooling down, a repeat fetch is short-circuited to NO without
        // touching the backend, even though it would now succeed.
        backend.set_fail_details(false);
        let resp2 = session.handle_command("d UID FETCH 1 (BODY[])").await;
        assert!(
            resp2.last().unwrap().contains("NO [UNAVAILABLE]"),
            "cooldown should keep returning NO, got {resp2:?}"
        );
    }

    #[tokio::test]
    async fn on_demand_body_fetch_indexes_the_message_id_and_body() {
        use crypto_primitives::{aes::Aes256Key, key::GenericAesKey};
        let path =
            std::env::temp_dir().join(format!("tutabridge-fetch-index-{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[23; 32]).unwrap());
        let local =
            Arc::new(LocalStore::open(&path.join("cache.db"), &path.join("mails"), key).unwrap());
        let mail = make_mail("ef", "subj", false);
        let backend = Arc::new(MockBackend::with_mails(vec![mail.clone()]));
        let mut details = make_details("<p>zanzibar</p>");
        details.headers = Some(tutasdk::entities::generated::tutanota::Header {
            _id: None,
            headers: None,
            compressedHeaders: Some("Message-ID: <fetched@example.org>\r\n".into()),
            _errors: Default::default(),
        });
        backend.add_details("ef", details);
        let store = MailStore::new();
        store.set_folder_list(vec![inbox_folder()]).await;
        store
            .set_folder(
                "inbox",
                vec![StoredMail {
                    mail,
                    body_loaded: false,
                    uid: 1,
                    attachments_pending: false,
                }],
            )
            .await;
        let mut session = ImapSession::new(store, backend, None, Some(local.clone()));
        session.handle_command("a LOGIN u p").await;
        session.handle_command("b SELECT INBOX").await;

        // The body is cached complete now, so prefetch will skip this mail:
        // FETCH has to index the id itself.
        let resp = session.handle_command("c UID FETCH 1 (BODY.PEEK[])").await;
        assert!(resp.last().unwrap().contains("OK"), "{resp:?}");
        assert!(local.knows_message_id("fetched@example.org"));
        for command in ["d UID SEARCH BODY zanzibar", "e UID SEARCH TEXT zanzibar"] {
            let result = session.handle_command(command).await;
            assert_eq!(result[0], "* SEARCH 1\r\n", "{command}");
        }
        let _ = std::fs::remove_dir_all(&path);
    }

    #[tokio::test]
    async fn message_id_backfill_fetches_only_cached_mail() {
        use crypto_primitives::{aes::Aes256Key, key::GenericAesKey};
        let path =
            std::env::temp_dir().join(format!("tutabridge-backfill-{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[29; 32]).unwrap());
        let local = LocalStore::open(&path.join("cache.db"), &path.join("mails"), key).unwrap();
        let (cached, uncached) = (make_mail("bc", "a", false), make_mail("bu", "b", false));
        let backend = MockBackend::with_mails(vec![cached.clone(), uncached.clone()]);
        for (eid, id) in [("bc", "cached@example.org"), ("bu", "uncached@example.org")] {
            let mut details = make_details("body");
            details.headers = Some(tutasdk::entities::generated::tutanota::Header {
                _id: None,
                headers: None,
                compressedHeaders: Some(format!("Message-ID: <{id}>\r\n")),
                _errors: Default::default(),
            });
            backend.add_details(eid, details);
        }
        let store = MailStore::new();
        store.set_folder_list(vec![inbox_folder()]).await;
        let stored = |mail, body_loaded, uid| StoredMail {
            mail,
            body_loaded,
            uid,
            attachments_pending: false,
        };
        store
            .set_folder(
                "inbox",
                vec![stored(cached, true, 1), stored(uncached, false, 2)],
            )
            .await;
        let (_tx, shutdown) = tokio::sync::watch::channel(false);

        crate::sync::backfill_message_ids(&store, &local, &backend, 10, &shutdown).await;

        // The uncached mail is left to prefetch, which indexes it as it
        // downloads it, so the backfill does not fetch it a second time.
        assert_eq!(*backend.details_calls.lock().unwrap(), 1);
        assert!(local.knows_message_id("cached@example.org"));
        assert!(!local.knows_message_id("uncached@example.org"));
        let _ = std::fs::remove_dir_all(&path);
    }

    #[tokio::test]
    async fn attachment_failure_never_publishes_a_partial_message_after_restart() {
        use crate::sync::{load_cached_folder, mail_to_metadata, prefetch_details};
        use crypto_primitives::{aes::Aes256Key, key::GenericAesKey};
        for prefetch in [false, true] {
            for with_body in [false, true] {
                for failure in [1, 2, 3] {
                    let path = std::env::temp_dir()
                        .join(format!("tutabridge-completeness-{}", rand::random::<u64>()));
                    let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[19; 32]).unwrap());
                    let open = || {
                        Arc::new(
                            LocalStore::open(
                                &path.join("cache.db"),
                                &path.join("mails"),
                                key.clone(),
                            )
                            .unwrap(),
                        )
                    };
                    let local = open();
                    let mut mail = make_mail("attachment-mail", "test", false);
                    let file_id = IdTupleGenerated::new(test_id("files"), test_id("file"));
                    mail.attachments.push(file_id.clone());
                    local
                        .upsert_mail_metadata(&mail_to_metadata(&mail, "inbox", 1))
                        .unwrap();
                    let backend = Arc::new(MockBackend::with_mails(vec![mail.clone()]));
                    if with_body {
                        backend.add_details("attachment-mail", make_details("body"));
                    }
                    *backend.attachment_failure.lock().unwrap() = failure;
                    backend.attachments.lock().unwrap().push((
                        TutanotaFile {
                            _id: Some(file_id),
                            _permissions: test_id("permissions"),
                            _format: 0,
                            _ownerEncSessionKey: None,
                            name: "complete.txt".into(),
                            size: 7,
                            mimeType: Some("text/plain".into()),
                            _ownerGroup: None,
                            cid: None,
                            _ownerKeyVersion: None,
                            _kdfNonce: None,
                            parent: None,
                            subFiles: None,
                            blobs: vec![],
                            _errors: Default::default(),
                        },
                        b"payload".to_vec(),
                    ));
                    let store = MailStore::new();
                    store.set_folder_list(vec![inbox_folder()]).await;
                    load_cached_folder(&store, &local, &inbox_folder())
                        .await
                        .unwrap();
                    if prefetch {
                        let mut retries = Default::default();
                        prefetch_details(
                            &store,
                            &local,
                            backend.as_ref(),
                            &inbox_folder(),
                            0,
                            &mut retries,
                        )
                        .await;
                        let calls = *backend.details_calls.lock().unwrap();
                        prefetch_details(
                            &store,
                            &local,
                            backend.as_ref(),
                            &inbox_folder(),
                            0,
                            &mut retries,
                        )
                        .await;
                        assert_eq!(
                            *backend.details_calls.lock().unwrap(),
                            calls,
                            "immediate sweeps must not retry failed attachments"
                        );
                    } else {
                        let mut session = ImapSession::new(
                            store.clone(),
                            backend.clone(),
                            None,
                            Some(local.clone()),
                        );
                        session.handle_command("a LOGIN u p").await;
                        session.handle_command("b SELECT INBOX").await;
                        let response = session.handle_command("c UID FETCH 1 (BODY.PEEK[])").await;
                        assert!(response.last().unwrap().contains("NO [UNAVAILABLE]"));
                        assert!(!response.iter().any(|line| line.starts_with("* 1 FETCH")));
                        assert!(store.body_fetch_on_cooldown("attachment-mail"));
                        // Listing still works while the complete message is unavailable.
                        let headers = session
                            .handle_command("d UID FETCH 1 (FLAGS ENVELOPE)")
                            .await;
                        assert!(headers.last().unwrap().contains("OK"));
                    }
                    assert!(
                        !local.has_eml("attachment-mail"),
                        "failed attachment must not persist a final eml"
                    );
                    assert!(store.get_body("attachment-mail").await.is_none());
                    assert_eq!(local.fts_count().unwrap(), 0);
                    assert!(!store.get_folder("inbox").await[0].body_loaded);
                    assert!(!local.load_folder_metadata("inbox").unwrap()[0].has_details);
                    drop(store);
                    drop(local);

                    // A new store and database handle must not discover a fake complete body.
                    let local = open();
                    let store = MailStore::new();
                    store.set_folder_list(vec![inbox_folder()]).await;
                    load_cached_folder(&store, &local, &inbox_folder())
                        .await
                        .unwrap();
                    let row = &store.get_folder("inbox").await[0];
                    assert!(!row.body_loaded);
                    assert_eq!(row.uid, 1);
                    *backend.attachment_failure.lock().unwrap() = 0;
                    if prefetch {
                        prefetch_details(
                            &store,
                            &local,
                            backend.as_ref(),
                            &inbox_folder(),
                            0,
                            &mut Default::default(),
                        )
                        .await;
                    }
                    let mut session =
                        ImapSession::new(store.clone(), backend.clone(), None, Some(local.clone()));
                    session.handle_command("a LOGIN u p").await;
                    session.handle_command("b SELECT INBOX").await;
                    let response = session
                        .handle_command("c UID FETCH 1 (BODY.PEEK[])")
                        .await
                        .join("");
                    assert!(response.contains("c OK"));
                    assert!(response.contains("complete.txt"));
                    let rfc = local.read_eml("attachment-mail").unwrap().unwrap();
                    assert!(rfc.contains("complete.txt"));
                    assert!(
                        rfc.contains("cGF5bG9hZA=="),
                        "the complete payload must be persisted"
                    );
                    assert!(store.get_folder("inbox").await[0].body_loaded);
                    assert!(local.load_folder_metadata("inbox").unwrap()[0].has_details);
                    assert_eq!(
                        local.search_body("body").unwrap().len(),
                        usize::from(with_body)
                    );
                    assert!(local.search_body("payload").unwrap().is_empty());
                    drop(session);
                    drop(store);
                    drop(local);
                    std::fs::remove_dir_all(path).unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn copy_is_rejected() {
        let backend = Arc::new(MockBackend::with_mails(vec![]));
        let (_store, mut session) = make_session(backend).await;
        session.handle_command("a LOGIN u p").await;
        session.handle_command("b SELECT INBOX").await;
        let resp = session.handle_command("c UID COPY 1 Work").await;
        assert!(
            resp[0].contains("NO"),
            "COPY should be rejected, got {resp:?}"
        );
    }

    #[test]
    fn parse_append_extracts_mailbox_and_size() {
        let r = parse_append("a1 APPEND \"Sent\" (\\Seen) {310}").unwrap();
        assert_eq!(r.tag, "a1");
        assert_eq!(r.mailbox, "Sent");
        assert_eq!(r.literal_size, 310);

        // Bare (unquoted) mailbox, no flags.
        let r = parse_append("x APPEND Drafts {42}").unwrap();
        assert_eq!(r.mailbox, "Drafts");
        assert_eq!(r.literal_size, 42);

        // Non-synchronizing literal {N+}.
        let r = parse_append("y APPEND \"Sent\" {7+}").unwrap();
        assert_eq!(r.literal_size, 7);

        // Not an APPEND, or missing the literal.
        assert!(parse_append("z SELECT INBOX").is_none());
        assert!(parse_append("z APPEND Sent").is_none());
    }

    #[tokio::test]
    async fn append_target_is_sent_or_drafts_only() {
        let backend = Arc::new(MockBackend::with_mails(vec![]));
        let store = MailStore::new();
        store
            .set_folder_list(vec![inbox_folder(), sent_folder(), drafts_folder()])
            .await;
        let session = ImapSession::new(store, backend, None, None);

        let target = |name| session.append_target(name);
        assert!(matches!(
            target("Sent").await,
            AppendTarget::Sent { selected: false }
        ));
        assert!(matches!(target("Drafts").await, AppendTarget::Drafts));
        assert!(matches!(target("INBOX").await, AppendTarget::Unsupported));
        assert!(matches!(
            target("Nonexistent").await,
            AppendTarget::Unsupported
        ));
    }

    /// Its event can be 90 s late when the connection to Tuta has just died.
    #[tokio::test(start_paused = true)]
    async fn a_draft_whose_event_is_late_still_gets_its_uid() {
        let dir = std::env::temp_dir().join(format!("tb-late-{}", rand::random::<u64>()));
        let local = open_cache(&dir);
        let mut mail = make_mail("late", "s", false);
        mail.state = 0;
        let backend = Arc::new(MockBackend::with_mails(vec![mail.clone()]));
        let store = MailStore::new();
        store.set_folder_list(vec![drafts_folder()]).await;
        let s = ImapSession::new(store.clone(), backend, None, Some(local.clone()));
        let msg = crate::mail::parser::parse_rfc2822("Subject: s\r\n\r\ntext");
        let wait = std::time::Duration::from_secs(2);
        let uid = s.create_draft(&msg, "Drafts", wait).await.unwrap();
        assert_eq!(uid, Some(1));

        // The event does not number it again.
        let mut late = StoredMail {
            mail,
            body_loaded: false,
            uid: 0,
            attachments_pending: false,
        };
        assign_uid_and_upsert(&store, &local, &drafts_folder(), "late", &mut late).await;
        let listed = store.get_folder("drafts").await;
        assert_eq!(listed.iter().map(|m| m.uid).collect::<Vec<_>>(), [1]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn drafts_folder() -> FolderInfo {
        FolderInfo {
            id: "drafts".into(),
            list_id: "folders".into(),
            entries_list_id: "drafts_entries".into(),
            kind: MailSetKind::Draft,
            imap_path: "Drafts".into(),
            special_use: Some("\\Drafts".into()),
        }
    }

    fn sent_folder() -> FolderInfo {
        FolderInfo {
            id: "sent".into(),
            list_id: "folders".into(),
            entries_list_id: "sent_entries".into(),
            kind: MailSetKind::Sent,
            imap_path: "Sent".into(),
            special_use: Some("\\Sent".into()),
        }
    }

    #[tokio::test]
    async fn append_to_sent_makes_the_uid_usable_without_reselecting_sent() {
        for selected in ["Sent", "INBOX"] {
            let store = MailStore::new();
            store.set_uid_validity(77);
            store
                .set_folder_list(vec![inbox_folder(), sent_folder()])
                .await;
            store
                .upsert_mail_in_folder("sent", stored_mail("old", 3, true))
                .await;
            let backend = Arc::new(MockBackend::new());
            backend
                .sent_ids
                .lock()
                .unwrap()
                .insert("abc@client".into(), "sent-1".into());
            let mut session = ImapSession::new(store.clone(), backend.clone(), None, None);
            session.handle_command("t0 LOGIN user pass").await;
            session
                .handle_command(&format!("t1 SELECT {selected}"))
                .await;
            if selected == "Sent" {
                session
                    .handle_command("t2 UID STORE 3 +FLAGS (\\Seen \\Deleted)")
                    .await;
            }

            // Both folders change after SELECT. APPEND should only refresh Sent.
            store
                .upsert_mail_in_folder("inbox", stored_mail("other", 5, false))
                .await;
            store
                .upsert_mail_in_folder("sent", stored_mail("sent-1", 9, true))
                .await;
            let message = "Message-ID: <abc@client>\r\n\r\nBody\r\n";
            let input = format!(
                "a1 APPEND Sent {{{}}}\r\n{message}\r\n\
                 a2 UID STORE 9 +FLAGS.SILENT (\\Seen)\r\n\
                 a3 UID FETCH 3,9 (FLAGS)\r\n",
                message.len()
            );
            let mut output = Vec::new();
            crate::imap::run_connection_loop(
                &mut input.as_bytes(),
                &mut output,
                &mut session,
                &mut store.subscribe(),
            )
            .await
            .unwrap();
            let reply = String::from_utf8(output).unwrap();
            let (updates, fetch) = reply
                .split_once(
                    "a1 OK [APPENDUID 77 9] APPEND completed\r\na2 OK UID STORE completed\r\n",
                )
                .unwrap_or_else(|| panic!("{reply}"));
            if selected == "INBOX" {
                assert_eq!(updates, "+ OK\r\n");
                assert_eq!(fetch, "a3 OK UID FETCH completed\r\n");
                continue;
            }
            assert_eq!(updates, "+ OK\r\n* 2 EXISTS\r\n");
            assert!(fetch.contains("UID 3 FLAGS (\\Seen \\Deleted)"), "{reply}");
            assert!(fetch.contains("UID 9 FLAGS (\\Seen)"), "{reply}");
            let calls = backend.unread_calls.lock().unwrap();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[1].0[0].element_id.to_string(), "sent-1");
        }
    }

    #[tokio::test]
    async fn sent_append_announces_a_returning_message_under_its_new_uid() {
        let store = MailStore::new();
        store.set_folder_list(vec![sent_folder()]).await;
        store
            .set_folder(
                "sent",
                vec![stored_mail("a", 3, true), stored_mail("b", 4, true)],
            )
            .await;
        let mut session = signed_in(&store).await;
        session.handle_command("t1 SELECT Sent").await;

        // A round trip through another folder keeps the Tuta ID but changes the UID.
        store.remove_mail_from_folder("sent", "a").await;
        store
            .upsert_mail_in_folder("sent", stored_mail("a", 5, true))
            .await;
        assert_eq!(
            session.report_sent_copy(5).await,
            ("* 1 EXPUNGE\r\n* 2 EXISTS\r\n".into(), SentCopy::Found(5))
        );
        let fetch = session.handle_command("t2 FETCH 1:2 (UID)").await;
        assert!(
            fetch[0].contains("UID 4") && fetch[1].contains("UID 5"),
            "{fetch:?}"
        );
    }

    #[tokio::test]
    async fn sent_append_does_not_restore_a_local_expunge_or_move_awaiting_the_event_bus() {
        for (action, removed_uid, kept_uid) in [
            ("UID EXPUNGE 3", 3, 4),
            ("UID MOVE 3 INBOX", 3, 4),
            ("UID MOVE 4 INBOX", 4, 3),
        ] {
            let store = MailStore::new();
            store
                .set_folder_list(vec![sent_folder(), inbox_folder()])
                .await;
            store
                .set_folder(
                    "sent",
                    vec![stored_mail("a", 3, true), stored_mail("b", 4, true)],
                )
                .await;
            let mut session = signed_in(&store).await;
            session.handle_command("t1 SELECT Sent").await;
            session
                .handle_command("t2 UID STORE 3 +FLAGS (\\Deleted)")
                .await;
            let removed = session.handle_command(&format!("t3 {action}")).await;
            assert!(removed[0].contains("EXPUNGE"), "{removed:?}");
            // Tuta accepted the removal, but the shared store still has the old UID.
            store
                .upsert_mail_in_folder("sent", stored_mail("new", 9, true))
                .await;
            assert_eq!(
                session.report_sent_copy(9).await,
                ("* 2 EXISTS\r\n".into(), SentCopy::Found(9)),
                "{action}"
            );
            let fetch = session.handle_command("t4 FETCH 1:2 (UID)").await;
            assert!(
                fetch[0].contains(&format!("UID {kept_uid}")) && fetch[1].contains("UID 9"),
                "{fetch:?}"
            );
            assert!(session.check_new_mail().await.is_empty());
            assert_eq!(
                session.report_sent_copy(removed_uid).await,
                (String::new(), SentCopy::Pending)
            );

            let eid = if removed_uid == 3 { "a" } else { "b" };
            store.remove_mail_from_folder("sent", eid).await;
            assert!(session.check_new_mail().await.is_empty());
            assert!(session.locally_expunged.is_empty());
            store
                .upsert_mail_in_folder("sent", stored_mail(eid, 12, true))
                .await;
            assert_eq!(session.check_new_mail().await, ["* 3 EXISTS\r\n"]);
            let returned = session.handle_command("t5 UID FETCH 12 (FLAGS)").await;
            assert!(returned[0].contains("UID 12 FLAGS ()"), "{returned:?}");
        }
    }

    #[tokio::test]
    async fn sent_copy_waits_for_tuta_copy_of_a_mail_sent_here() {
        let backend = Arc::new(MockBackend::new());
        backend
            .sent_ids
            .lock()
            .unwrap()
            .insert("abc@client".into(), "sent-1".into());
        let store = MailStore::new();
        store
            .set_folder_list(vec![inbox_folder(), sent_folder()])
            .await;
        let session = ImapSession::new(store.clone(), backend, None, None);
        // The copy arrives through the event bus shortly after the APPEND.
        let arriving = store.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            arriving
                .upsert_mail_in_folder(
                    "sent",
                    StoredMail {
                        mail: make_mail("sent-1", "Hello", false),
                        body_loaded: false,
                        uid: 7,
                        attachments_pending: false,
                    },
                )
                .await;
        });
        let copy = session
            .sent_copy(
                "Sent",
                Some("abc@client"),
                std::time::Duration::from_secs(5),
            )
            .await;
        assert_eq!(copy, SentCopy::Found(7));
    }

    #[tokio::test]
    async fn sent_copy_tells_unknown_mail_from_a_late_copy() {
        let backend = Arc::new(MockBackend::new());
        backend
            .sent_ids
            .lock()
            .unwrap()
            .insert("abc@client".into(), "sent-1".into());
        let store = MailStore::new();
        store
            .set_folder_list(vec![inbox_folder(), sent_folder()])
            .await;
        let session = ImapSession::new(store, backend, None, None);
        let short = std::time::Duration::from_millis(50);
        assert_eq!(
            session.sent_copy("Sent", Some("other@client"), short).await,
            SentCopy::Unknown
        );
        assert_eq!(
            session.sent_copy("Sent", None, short).await,
            SentCopy::Unknown
        );
        assert_eq!(
            session.sent_copy("Sent", Some("abc@client"), short).await,
            SentCopy::Pending
        );
    }

    async fn populate_store(store: &MailStore, mails: &[Mail]) {
        store.set_folder_list(vec![inbox_folder()]).await;
        let stored: Vec<StoredMail> = mails
            .iter()
            .enumerate()
            .map(|(i, m)| StoredMail {
                mail: m.clone(),
                body_loaded: false,
                uid: (i + 1) as u32,
                attachments_pending: false,
            })
            .collect();
        store.set_folder("inbox", stored).await;
    }

    async fn make_session(backend: Arc<MockBackend>) -> (Arc<MailStore>, ImapSession) {
        let store = MailStore::new();
        let mails = backend.mails.lock().unwrap().clone();
        populate_store(&store, &mails).await;
        let session = ImapSession::new(store.clone(), backend, None, None);
        (store, session)
    }

    #[async_trait::async_trait]
    impl MailBackend for MockBackend {
        async fn load_mail_ids_for_folder(
            &self,
            _folder: &FolderInfo,
            _limit: usize,
        ) -> Result<Vec<Mail>, String> {
            Ok(self.mails.lock().unwrap().clone())
        }
        async fn create_draft(&self, _: &ParsedMessage) -> Result<IdTupleGenerated, String> {
            let id = self.mails.lock().unwrap()[0]._id.clone();
            Ok(id.unwrap())
        }

        async fn load_mail(
            &self,
            _list_id: &str,
            element_id: &str,
        ) -> Result<Option<Mail>, String> {
            Ok(self
                .mails
                .lock()
                .unwrap()
                .iter()
                .find(|m| {
                    m._id
                        .as_ref()
                        .map(|id| id.element_id.to_string())
                        .as_deref()
                        == Some(element_id)
                })
                .cloned())
        }
        async fn decrypt_inline_mail(&self, _json: &str) -> Result<Option<Mail>, String> {
            // Tests stub: the inline path is exercised by handler tests with
            // an explicit recorded payload, not through the mock's body.
            Ok(None)
        }
        async fn decrypt_inline_mail_set_entry(
            &self,
            _json: &str,
        ) -> Result<Option<tutasdk::entities::generated::tutanota::MailSetEntry>, String> {
            Ok(None)
        }
        async fn decrypt_inline_mail_details_blob(
            &self,
            _json: &str,
        ) -> Result<Option<MailDetails>, String> {
            Ok(None)
        }
        async fn load_mail_details(&self, mail: &Mail) -> Result<Option<MailDetails>, String> {
            *self.details_calls.lock().unwrap() += 1;
            if *self.fail_details.lock().unwrap() {
                return Err("simulated Too Many Requests".to_string());
            }
            let key = mail
                ._id
                .as_ref()
                .map(|id| id.element_id.to_string())
                .unwrap_or_default();
            Ok(self.details.lock().unwrap().get(&key).cloned())
        }
        async fn load_attachments(
            &self,
            _mail: &Mail,
        ) -> Result<
            Vec<(
                tutasdk::entities::generated::tutanota::TutanotaFile,
                Vec<u8>,
            )>,
            tutabridge_tuta::mail::AttachmentError,
        > {
            use tutabridge_tuta::mail::{AttachmentError, ContractError};
            match *self.attachment_failure.lock().unwrap() {
                1 => Err(ContractError::KeyUnavailable.into()),
                2 => Err(AttachmentError::Transport(
                    tutasdk::ApiCallError::RestClient {
                        source: tutasdk::bindings::rest_client::RestClientError::NetworkError,
                    },
                )),
                3 => Err(AttachmentError::Indeterminate(
                    tutasdk::ApiCallError::internal("test".into()),
                )),
                _ => Ok(self.attachments.lock().unwrap().clone()),
            }
        }
        async fn list_folders(&self) -> Result<Vec<FolderInfo>, String> {
            Ok(vec![inbox_folder()])
        }
        async fn set_unread_status(
            &self,
            mail_ids: Vec<IdTupleGenerated>,
            unread: bool,
        ) -> Result<(), String> {
            self.unread_calls.lock().unwrap().push((mail_ids, unread));
            if *self.fail_seen.lock().unwrap() {
                return Err("server unavailable".into());
            }
            Ok(())
        }
        async fn trash_mails(&self, mail_ids: Vec<IdTupleGenerated>) -> Result<(), String> {
            if *self.fail_expunge.lock().unwrap() {
                return Err("server unavailable".into());
            }
            self.trashed.lock().unwrap().extend(mail_ids);
            Ok(())
        }
        async fn delete_mails(
            &self,
            mail_ids: Vec<IdTupleGenerated>,
            folder: &FolderInfo,
        ) -> Result<(), String> {
            // Let a concurrent CLOSE run before this call returns.
            tokio::task::yield_now().await;
            if *self.fail_expunge.lock().unwrap() {
                return Err("server unavailable".into());
            }
            self.deleted
                .lock()
                .unwrap()
                .push((mail_ids, folder.id.clone()));
            Ok(())
        }
        async fn move_mails(
            &self,
            mail_ids: Vec<IdTupleGenerated>,
            target: &FolderInfo,
        ) -> Result<(), String> {
            self.moved
                .lock()
                .unwrap()
                .push((mail_ids, target.id.clone()));
            Ok(())
        }
        async fn apply_labels(
            &self,
            mails: Vec<IdTupleGenerated>,
            added: Vec<IdTupleGenerated>,
            removed: Vec<IdTupleGenerated>,
        ) -> Result<(), String> {
            self.label_calls
                .lock()
                .unwrap()
                .push((mails, added, removed));
            if *self.fail_labels.lock().unwrap() {
                return Err("server unavailable".into());
            }
            Ok(())
        }
        async fn send_mail(&self, msg: &ParsedMessage) -> Result<(), String> {
            self.sent.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn sent_mail_element_id(&self, submitted_message_id: &str) -> Option<String> {
            self.sent_ids
                .lock()
                .unwrap()
                .get(submitted_message_id)
                .cloned()
        }
    }

    pub(crate) fn make_mail(element_id: &str, subject: &str, unread: bool) -> Mail {
        Mail {
            _id: Some(IdTupleGenerated::new(test_id("list1"), test_id(element_id))),
            _permissions: test_id("perm1"),
            _format: 0,
            _ownerEncSessionKey: None,
            subject: subject.to_string(),
            receivedDate: DateTime::from_millis(1735130245000),
            state: 2,
            unread,
            confidential: false,
            replyType: 0,
            _ownerGroup: None,
            differentEnvelopeSender: None,
            listUnsubscribe: false,
            movedTime: None,
            phishingStatus: 0,
            authStatus: None,
            method: 0,
            recipientCount: 1,
            encryptionAuthStatus: None,
            _ownerKeyVersion: None,
            processingState: 0,
            processNeeded: false,
            sendAt: None,
            serverClassificationData: None,
            _kdfNonce: None,
            sender: MailAddress {
                _id: None,
                name: "Sender".to_string(),
                address: "sender@tuta.com".to_string(),
                contact: None,
                _errors: Default::default(),
            },
            attachments: vec![],
            conversationEntry: IdTupleGenerated::new(test_id("conv_list"), test_id("conv_elem")),
            firstRecipient: Some(MailAddress {
                _id: None,
                name: "Recip".to_string(),
                address: "recip@test.com".to_string(),
                contact: None,
                _errors: Default::default(),
            }),
            mailDetails: None,
            mailDetailsDraft: None,
            bucketKey: None,
            sets: vec![],
            clientSpamClassifierResult: None,
            _errors: Default::default(),
        }
    }

    fn make_details(body_html: &str) -> MailDetails {
        MailDetails {
            _id: None,
            sentDate: DateTime::from_millis(1735130245000),
            authStatus: 0,
            replyTos: vec![],
            recipients: Recipients {
                _id: None,
                toRecipients: vec![MailAddress {
                    _id: None,
                    name: "Recip".to_string(),
                    address: "recip@test.com".to_string(),
                    contact: None,
                    _errors: Default::default(),
                }],
                ccRecipients: vec![],
                bccRecipients: vec![],
            },
            headers: None,
            body: Body {
                _id: None,
                text: Some(body_html.to_string()),
                compressedText: None,
                _errors: Default::default(),
            },
        }
    }

    // --- Full IMAP session integration tests ---

    #[tokio::test]
    async fn test_full_login_select_fetch_sequence() {
        let m1 = make_mail("m1", "First mail", true);
        let m2 = make_mail("m2", "Second mail", false);
        let d1 = make_details("<p>Body 1</p>");
        let d2 = make_details("<p>Body 2</p>");

        let backend = Arc::new(MockBackend::with_mails(vec![m1.clone(), m2.clone()]));
        let store = MailStore::new();
        let rfc1 = crate::mail::mail_to_rfc2822(&m1, Some(&d1), &[]);
        let rfc2 = crate::mail::mail_to_rfc2822(&m2, Some(&d2), &[]);
        store.set_folder_list(vec![inbox_folder()]).await;
        store
            .set_folder(
                "inbox",
                vec![
                    StoredMail {
                        mail: m1,
                        body_loaded: true,
                        uid: 1,
                        attachments_pending: false,
                    },
                    StoredMail {
                        mail: m2,
                        body_loaded: true,
                        uid: 2,
                        attachments_pending: false,
                    },
                ],
            )
            .await;
        store.bodies().insert(
            "m1",
            crate::body_cache::BodyEntry {
                details: Some(d1),
                rfc2822: rfc1,
            },
        );
        store.bodies().insert(
            "m2",
            crate::body_cache::BodyEntry {
                details: Some(d2),
                rfc2822: rfc2,
            },
        );
        let mut session = ImapSession::new(store, backend, None, None);

        // LOGIN
        let resp = session.handle_command("A001 LOGIN user pass").await;
        assert!(resp[0].contains("OK LOGIN"));

        // LIST
        let resp = session.handle_command("A002 LIST \"\" \"*\"").await;
        assert!(resp.iter().any(|r| r.contains("INBOX")));
        assert!(resp.last().unwrap().contains("OK LIST"));

        // SELECT INBOX
        let resp = session.handle_command("A003 SELECT INBOX").await;
        assert!(resp.iter().any(|r| r.contains("* 2 EXISTS")));
        assert!(resp.iter().any(|r| r.contains("UIDNEXT")));
        assert!(resp
            .iter()
            .any(|r| r.contains("[PERMANENTFLAGS (\\Seen \\Flagged \\Deleted \\*)]")));
        assert!(resp.last().unwrap().contains("OK"));

        // FETCH FLAGS
        let resp = session.handle_command("A004 FETCH 1:* (FLAGS UID)").await;
        assert!(resp[0].contains("* 1 FETCH"));
        assert!(resp[0].contains("FLAGS ()")); // unread → no \Seen
        assert!(resp[1].contains("* 2 FETCH"));
        assert!(resp[1].contains("FLAGS (\\Seen)")); // read → \Seen
        assert!(resp.last().unwrap().contains("OK FETCH"));

        // UID FETCH with BODY
        let resp = session
            .handle_command("A005 UID FETCH 1 (BODY.PEEK[])")
            .await;
        assert!(resp[0].contains("BODY[]"));
        // Body is base64-encoded HTML, verify the literal is present
        let b64_body = base64::engine::general_purpose::STANDARD.encode(b"<p>Body 1</p>");
        assert!(resp[0].contains(&b64_body));
    }

    #[test]
    fn id_params_parse_pairs_and_skip_nil() {
        assert_eq!(
            parse_id_params(r#"("name" "Thunderbird" "version" "128.4" "os" NIL)"#),
            vec![
                ("name".to_string(), "Thunderbird".to_string()),
                ("version".to_string(), "128.4".to_string()),
            ]
        );
        assert!(parse_id_params("NIL").is_empty());
        assert!(parse_id_params("(\"name\"").is_empty());
    }

    #[tokio::test]
    async fn the_live_view_lists_a_signed_in_client_and_hears_its_activity() {
        let backend = Arc::new(MockBackend::with_mails(vec![make_mail(
            "m1",
            "LIVE-VIEW-SUBJECT-5d2e",
            true,
        )]));
        let store = MailStore::new();
        let mails = backend.mails.lock().unwrap().clone();
        populate_store(&store, &mails).await;
        let (changed, _) = tokio::sync::broadcast::channel(16);
        let activity = Activity::new(changed);
        let mut events = activity.subscribe();
        let mut session = ImapSession::new(store, backend.clone(), None, None)
            .with_session_id(9)
            .with_activity(activity.clone(), "127.0.0.1:50999".parse().unwrap());

        let resp = session.handle_command("a CAPABILITY").await;
        assert!(resp[0].contains(" ID"));
        let resp = session
            .handle_command(r#"b ID ("name" "Thunderbird" "version" "128.4")"#)
            .await;
        assert!(resp.last().unwrap().contains("OK ID"));
        assert!(activity.clients().is_empty(), "listed only once signed in");

        session.handle_command("c LOGIN u p").await;
        session.handle_command("d SELECT INBOX").await;
        let clients = activity.clients();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].name.as_deref(), Some("Thunderbird"));
        assert_eq!(clients[0].version.as_deref(), Some("128.4"));
        assert_eq!(clients[0].folder.as_deref(), Some("INBOX"));

        session.handle_command("e FETCH 1:* (FLAGS UID)").await;
        session.handle_command("f STORE 1 +FLAGS (\\Seen)").await;
        let mut seen = Vec::new();
        while let Ok(event) = events.try_recv() {
            seen.push(event);
        }
        assert!(seen.contains(&ActivityEvent::Synced {
            client: 9,
            folder: "INBOX".into(),
            messages: 1,
        }));
        assert!(seen.contains(&ActivityEvent::MarkedRead {
            client: 9,
            count: 1,
            read: true,
        }));
        let json = serde_json::to_string(&seen).unwrap();
        assert!(
            !json.contains("LIVE-VIEW-SUBJECT"),
            "no mail content: {json}"
        );

        drop(session);
        assert!(
            activity.clients().is_empty(),
            "gone when the connection ends"
        );
    }

    #[tokio::test]
    async fn test_store_seen_flag_calls_backend() {
        let backend = Arc::new(MockBackend::with_mails(vec![make_mail(
            "m1",
            "Unread mail",
            true,
        )]));
        let store = MailStore::new();
        populate_store(&store, &backend.mails.lock().unwrap()).await;
        let mut session = ImapSession::new(store, backend.clone(), None, None);

        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        // Mark as read
        let resp = session.handle_command("A003 STORE 1 +FLAGS (\\Seen)").await;
        assert_eq!(resp[0], "* 1 FETCH (FLAGS (\\Seen))\r\n");
        assert!(resp.last().unwrap().contains("OK"));

        // Verify backend was called
        let calls = backend.unread_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, false); // unread=false → marking as read

        // Verify local state updated
        let resp = session.handle_command("A004 FETCH 1 (FLAGS)").await;
        assert!(resp[0].contains("\\Seen"));
    }

    fn label(id: &str, name: &str) -> LabelInfo {
        LabelInfo {
            id: IdTupleGenerated::new(test_id("folders"), test_id(id)),
            name: name.into(),
        }
    }

    #[test]
    fn label_names_map_to_imap_atoms() {
        for (name, keyword) in [
            ("Work", "Work"),
            ("Triage/Receipts", "Triage/Receipts"),
            ("In Progress", "In=20Progress"),
            ("In_Progress", "In_Progress"),
            ("(\"work\")", "=28=22work=22=29"),
            ("café🙂", "caf=c3=a9=f0=9f=99=82"),
            ("\t{}%*\\[]\x7f", "=09=7b=7d=25=2a=5c=5b=5d=7f"),
            ("a=b<c>;&", "a=3db=3cc=3e=3b=26"),
            ("", ""),
        ] {
            assert_eq!(label_keyword(name), keyword);
        }
    }

    #[test]
    fn long_label_names_map_to_a_hash() {
        let longest = "a".repeat(50);
        assert_eq!(label_keyword(&longest), longest);
        assert_eq!(
            label_keyword(&"a".repeat(51)),
            "&x-moz-bfc5fe0e360152ca98c50fab4ed7e307"
        );
        // 9 letters, 54 characters once encoded.
        assert_eq!(
            label_keyword("Квитанции"),
            "&x-moz-55d2378694a86a9c5771fbea36653f13"
        );
    }

    #[test]
    fn deleting_a_label_keeps_the_keywords_of_the_others() {
        let labels = [label("a", "Отчёт"), label("b", "Архив")];
        let before = label_keywords(&labels);
        assert_eq!(label_keywords(&labels[1..]), before[1..]);
    }

    #[test]
    fn label_keyword_collisions_are_resolved_by_id_and_ignore_case() {
        let labels = [
            label("d", "Work_2"),
            label("c", "WORK"),
            label("b", "work"),
            label("a", "Work"),
            label("e", ""),
            label("f", "In Progress"),
            label("g", "In_Progress"),
        ];
        let pairs = label_keywords(&labels);
        assert_eq!(
            pairs
                .iter()
                .map(|(id, name)| (id.element_id.as_str(), name.as_str()))
                .collect::<Vec<_>>(),
            [
                ("a", "Work"),
                ("b", "work_3"),
                ("c", "WORK_4"),
                ("d", "Work_2"),
                ("f", "In=20Progress"),
                ("g", "In_Progress"),
            ]
        );
    }

    #[tokio::test]
    async fn select_examine_and_fetch_show_label_keywords() {
        let work = label("a", "In Progress");
        let receipts = label("b", "Triage/Receipts");
        let mut labelled = make_mail("m1", "Labelled", false);
        labelled.sets = vec![receipts.id.clone(), label("inbox", "").id, work.id.clone()];
        let backend = Arc::new(MockBackend::with_mails(vec![
            labelled,
            make_mail("m2", "Unlabelled", true),
        ]));
        let (store, mut session) = make_session(backend.clone()).await;
        store.set_labels(vec![receipts, work.clone()]).await;
        session.handle_command("a LOGIN user pass").await;

        let flags = "* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft In=20Progress Triage/Receipts)\r\n";
        let select = session.handle_command("b SELECT INBOX").await;
        assert!(select.iter().any(|line| line == flags));
        assert!(select.iter().any(|line| line == "* OK [PERMANENTFLAGS (\\Seen \\Flagged \\Deleted In=20Progress Triage/Receipts \\*)] Limited\r\n"));
        let fetch = session.handle_command("c FETCH 1:2 FLAGS").await;
        assert_eq!(
            fetch[0],
            "* 1 FETCH (FLAGS (\\Seen In=20Progress Triage/Receipts))\r\n"
        );
        assert_eq!(fetch[1], "* 2 FETCH (FLAGS ())\r\n");
        assert_eq!(
            session
                .handle_command("s SEARCH KEYWORD in=20progress")
                .await[0],
            "* SEARCH 1\r\n"
        );
        assert_eq!(
            session
                .handle_command("s UID SEARCH UNKEYWORD In=20Progress")
                .await[0],
            "* SEARCH 2\r\n"
        );
        let mut updated = make_mail("m2", "Unlabelled", true);
        updated.sets.push(work.id);
        store.refresh_mail_in_place(&updated).await;
        assert_eq!(
            session
                .handle_command("s SEARCH KEYWORD in=20progress")
                .await[0],
            "* SEARCH 1 2\r\n"
        );

        let examine = session.handle_command("d EXAMINE INBOX").await;
        assert!(examine.iter().any(|line| line == flags));
        assert!(examine
            .iter()
            .any(|line| line == "* OK [PERMANENTFLAGS ()] Read-only\r\n"));
        assert_eq!(
            session
                .handle_command("e STORE 1 +FLAGS In=20Progress")
                .await,
            ["e NO Mailbox is read-only\r\n"]
        );
        assert!(backend.label_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn store_adds_removes_and_replaces_labels_in_one_call_per_command() {
        let work = label("a", "Work");
        let triage = label("b", "Triage/Receipts");
        let later = label("c", "Later");
        let inbox = label("inbox", "").id;
        let mut first = make_mail("m1", "First", true);
        first.sets = vec![inbox.clone(), work.id.clone()];
        let second = make_mail("m2", "Second", true);
        let m1 = first._id.clone().unwrap();
        let m2 = second._id.clone().unwrap();
        let backend = Arc::new(MockBackend::with_mails(vec![first, second]));
        let (store, mut session) = make_session(backend.clone()).await;
        store
            .set_labels(vec![work.clone(), triage.clone(), later.clone()])
            .await;
        session.handle_command("a LOGIN user pass").await;
        session.handle_command("b SELECT INBOX").await;

        assert_eq!(
            session
                .handle_command("c STORE 1:2 +FLAGS (triage/RECEIPTS $Junk)")
                .await,
            [
                "* 1 FETCH (FLAGS (Work Triage/Receipts))\r\n",
                "* 2 FETCH (FLAGS (Triage/Receipts))\r\n",
                "c OK STORE completed\r\n",
            ]
        );
        let fetch = session.handle_command("d FETCH 1:2 FLAGS").await;
        assert_eq!(fetch[0], "* 1 FETCH (FLAGS (Work Triage/Receipts))\r\n");
        assert_eq!(fetch[1], "* 2 FETCH (FLAGS (Triage/Receipts))\r\n");
        let mut other = ImapSession::new(store.clone(), backend.clone(), None, None);
        other.handle_command("a LOGIN user pass").await;
        other.handle_command("b SELECT INBOX").await;
        assert_eq!(
            session
                .handle_command("e UID STORE 1 -FLAGS.SILENT work")
                .await,
            ["e OK UID STORE completed\r\n"]
        );
        assert_eq!(
            session.handle_command("f FETCH 1 FLAGS").await[0],
            "* 1 FETCH (FLAGS (Triage/Receipts))\r\n"
        );
        assert_eq!(
            other.handle_command("f FETCH 1 FLAGS").await[0],
            "* 1 FETCH (FLAGS (Triage/Receipts))\r\n"
        );

        // Replace two different starting sets with the same label set.
        assert_eq!(
            session
                .handle_command(r"g STORE 2 +FLAGS (\Seen Work)")
                .await,
            [
                "* 2 FETCH (FLAGS (\\Seen Work Triage/Receipts))\r\n",
                "g OK STORE completed\r\n",
            ]
        );
        assert_eq!(
            session
                .handle_command("h UID STORE 1:2 FLAGS.SILENT (Later $NotJunk)")
                .await,
            ["h OK UID STORE completed\r\n"]
        );
        let fetch = session.handle_command("i FETCH 1:2 FLAGS").await;
        assert_eq!(fetch[0], "* 1 FETCH (FLAGS (Later))\r\n");
        assert_eq!(fetch[1], "* 2 FETCH (FLAGS (Later))\r\n");
        assert_eq!(session.mails[0].mail.sets, [inbox, later.id.clone()]);

        assert_eq!(
            session
                .handle_command("j STORE 1 +FLAGS.SILENT ($label1)")
                .await,
            ["j OK STORE completed\r\n"]
        );
        assert_eq!(
            session.handle_command("k STORE 1 FLAGS.SILENT ()").await,
            ["k OK STORE completed\r\n"]
        );
        assert_eq!(
            session.handle_command("l FETCH 1 FLAGS").await[0],
            "* 1 FETCH (FLAGS ())\r\n"
        );
        assert_eq!(
            *backend.label_calls.lock().unwrap(),
            [
                (
                    vec![m1.clone(), m2.clone()],
                    vec![triage.id.clone()],
                    vec![]
                ),
                (vec![m1.clone()], vec![], vec![work.id.clone()]),
                (vec![m2.clone()], vec![work.id.clone()], vec![]),
                (
                    vec![m1.clone(), m2],
                    vec![later.id.clone()],
                    vec![work.id.clone(), triage.id.clone()]
                ),
                (vec![m1], vec![], vec![later.id]),
            ]
        );
    }

    #[tokio::test]
    async fn failed_label_store_returns_no_without_marking_mail_deleted() {
        let work = label("a", "Work");
        let mut mail = make_mail("m1", "First", true);
        mail.sets.push(work.id.clone());
        let backend = Arc::new(MockBackend::with_mails(vec![mail]));
        *backend.fail_labels.lock().unwrap() = true;
        let (store, mut session) = make_session(backend.clone()).await;
        store.set_labels(vec![work]).await;
        session.handle_command("a LOGIN user pass").await;
        session.handle_command("b SELECT INBOX").await;
        assert_eq!(
            session.handle_command("c STORE 1 FLAGS (\\Deleted)").await,
            ["c NO Could not apply labels\r\n"]
        );
        assert_eq!(
            session.handle_command("d FETCH 1 FLAGS").await[0],
            "* 1 FETCH (FLAGS (Work))\r\n"
        );
        assert_eq!(backend.label_calls.lock().unwrap().len(), 1);
        assert!(backend.trashed.lock().unwrap().is_empty());
    }

    /// Expunging in Trash or Spam deletes for real: trashing a mail that is
    /// already in Trash changes nothing, so it would come back on the next
    /// sync.
    #[tokio::test]
    async fn expunge_in_trash_or_spam_deletes_permanently() {
        for (id, kind, path, special_use) in [
            ("trash", MailSetKind::Trash, "Trash", "\\Trash"),
            ("spam", MailSetKind::Spam, "Spam", "\\Junk"),
        ] {
            let backend = Arc::new(MockBackend::with_mails(vec![
                make_mail("m1", "Mail 1", false),
                make_mail("m2", "Mail 2", false),
            ]));
            let store = MailStore::new();
            let folder = FolderInfo {
                id: id.into(),
                list_id: "folders".into(),
                entries_list_id: format!("{id}_entries"),
                kind,
                imap_path: path.into(),
                special_use: Some(special_use.into()),
            };
            store.set_folder_list(vec![inbox_folder(), folder]).await;
            let stored: Vec<StoredMail> = backend
                .mails
                .lock()
                .unwrap()
                .iter()
                .enumerate()
                .map(|(i, m)| StoredMail {
                    mail: m.clone(),
                    body_loaded: false,
                    uid: (i + 1) as u32,
                    attachments_pending: false,
                })
                .collect();
            store.set_folder(id, stored).await;
            let mut session = ImapSession::new(store, backend.clone(), None, None);

            session.handle_command("A001 LOGIN user pass").await;
            session.handle_command(&format!("A002 SELECT {path}")).await;
            session
                .handle_command("A003 STORE 2 +FLAGS (\\Deleted)")
                .await;
            let resp = session.handle_command("A004 EXPUNGE").await;
            assert!(resp.iter().any(|r| r.contains("* 2 EXPUNGE")), "{path}");

            assert!(backend.trashed.lock().unwrap().is_empty(), "{path}");
            let deleted = backend.deleted.lock().unwrap();
            assert_eq!(deleted.len(), 1, "{path}");
            assert_eq!(deleted[0].0.len(), 1, "{path}");
            assert_eq!(deleted[0].1, id, "{path}");
        }
    }

    #[tokio::test]
    async fn failed_expunge_preserves_messages_and_can_be_retried() {
        for (id, kind, path, special_use) in [
            ("trash", MailSetKind::Trash, "Trash", "\\Trash"),
            ("spam", MailSetKind::Spam, "Spam", "\\Junk"),
        ] {
            let backend = Arc::new(MockBackend::with_mails(vec![
                make_mail("m1", "Mail 1", false),
                make_mail("m2", "Mail 2", false),
            ]));
            let store = MailStore::new();
            let folder = FolderInfo {
                id: id.into(),
                list_id: "folders".into(),
                entries_list_id: format!("{id}_entries"),
                kind,
                imap_path: path.into(),
                special_use: Some(special_use.into()),
            };
            store.set_folder_list(vec![folder]).await;
            let stored: Vec<StoredMail> = backend
                .mails
                .lock()
                .unwrap()
                .iter()
                .enumerate()
                .map(|(i, m)| StoredMail {
                    mail: m.clone(),
                    body_loaded: false,
                    uid: (i + 1) as u32,
                    attachments_pending: false,
                })
                .collect();
            store.set_folder(id, stored).await;
            *backend.fail_expunge.lock().unwrap() = true;
            let mut session = ImapSession::new(store, backend.clone(), None, None);

            session.handle_command("A001 LOGIN user pass").await;
            session.handle_command(&format!("A002 SELECT {path}")).await;
            session
                .handle_command("A003 STORE 2 +FLAGS (\\Deleted)")
                .await;
            let resp = session.handle_command("A004 EXPUNGE").await;
            assert_eq!(resp, vec!["A004 NO EXPUNGE failed\r\n"], "{path}");
            assert_eq!(session.mails.len(), 2, "{path}");
            assert_eq!(session.mails[1].uid, 2, "{path}");
            assert!(
                session.handle_command("x FETCH 2 FLAGS").await[0].contains(r"\Deleted"),
                "{path}"
            );
            assert!(backend.trashed.lock().unwrap().is_empty());
            assert!(backend.deleted.lock().unwrap().is_empty());

            // Retrying needs neither a new SELECT nor another STORE.
            *backend.fail_expunge.lock().unwrap() = false;
            let resp = session.handle_command("A005 EXPUNGE").await;
            assert_eq!(
                resp,
                vec!["* 2 EXPUNGE\r\n", "A005 OK EXPUNGE completed\r\n"],
                "{path}"
            );
            assert_eq!(session.mails.len(), 1, "{path}");
            assert_eq!(session.mails[0].uid, 1, "{path}");
            let expected = vec![IdTupleGenerated::new(test_id("list1"), test_id("m2"))];
            if kind == MailSetKind::Inbox {
                assert_eq!(*backend.trashed.lock().unwrap(), expected);
                assert!(backend.deleted.lock().unwrap().is_empty());
            } else {
                assert_eq!(
                    *backend.deleted.lock().unwrap(),
                    vec![(expected, id.into())]
                );
                assert!(backend.trashed.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn test_delete_and_expunge() {
        let backend = Arc::new(MockBackend::with_mails(vec![
            make_mail("m1", "Mail 1", false),
            make_mail("m2", "Mail 2", false),
            make_mail("m3", "Mail 3", false),
        ]));
        let store = MailStore::new();
        populate_store(&store, &backend.mails.lock().unwrap()).await;
        let mut session = ImapSession::new(store, backend.clone(), None, None);

        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        // Mark mail 2 as deleted
        session
            .handle_command("A003 STORE 2 +FLAGS (\\Deleted)")
            .await;

        // Verify deleted flag in FETCH
        let resp = session.handle_command("A004 FETCH 2 (FLAGS)").await;
        assert!(resp[0].contains("\\Deleted"));

        // EXPUNGE
        let resp = session.handle_command("A005 EXPUNGE").await;
        assert!(resp.iter().any(|r| r.contains("* 2 EXPUNGE")));
        assert!(resp.last().unwrap().contains("OK EXPUNGE"));

        // Verify backend was called
        let trashed = backend.trashed.lock().unwrap();
        assert_eq!(trashed.len(), 1);

        // Verify only 2 mails remain
        let resp = session.handle_command("A006 FETCH 1:* (FLAGS UID)").await;
        let fetch_lines: Vec<_> = resp
            .iter()
            .filter(|r| r.contains("* ") && r.contains("FETCH"))
            .collect();
        assert_eq!(fetch_lines.len(), 2);
    }

    #[tokio::test]
    async fn test_uid_stability_across_refresh() {
        let backend = Arc::new(MockBackend::with_mails(vec![
            make_mail("m1", "First", false),
            make_mail("m2", "Second", false),
        ]));
        let store = MailStore::new();
        populate_store(&store, &backend.mails.lock().unwrap()).await;
        let mut session = ImapSession::new(store.clone(), backend.clone(), None, None);

        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        // Get initial UIDs
        let resp = session.handle_command("A003 FETCH 1:* (UID)").await;
        let uid1_first = extract_uid(&resp[0]);
        let uid2_first = extract_uid(&resp[1]);

        // Add a new mail, update both backend and store, re-SELECT
        {
            let mut mails = backend.mails.lock().unwrap();
            mails.push(make_mail("m3", "Third", true));
        }
        populate_store(&store, &backend.mails.lock().unwrap()).await;
        session.handle_command("A004 SELECT INBOX").await;

        // Get UIDs again
        let resp = session.handle_command("A005 FETCH 1:* (UID)").await;
        let uid1_second = extract_uid(&resp[0]);
        let uid2_second = extract_uid(&resp[1]);
        let uid3 = extract_uid(&resp[2]);

        // UIDs for existing mails must be stable
        assert_eq!(uid1_first, uid1_second, "UID for m1 changed after refresh");
        assert_eq!(uid2_first, uid2_second, "UID for m2 changed after refresh");
        // New mail gets a new UID
        assert!(uid3 > uid2_second, "New mail UID should be higher");
    }

    fn extract_uid(line: &str) -> u32 {
        let uid_pos = line.find("UID ").unwrap();
        let rest = &line[uid_pos + 4..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end].parse().unwrap()
    }

    #[tokio::test]
    async fn test_idle_end_with_done() {
        let backend = Arc::new(MockBackend::with_mails(vec![make_mail(
            "m1", "Test", false,
        )]));
        let (_store, mut session) = make_session(backend).await;

        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        // Enter IDLE
        let resp = session.handle_command("A003 IDLE").await;
        assert!(resp[0].contains("+ idling"));
        assert!(session.is_idle());

        // End IDLE
        let resp = session.end_idle();
        assert!(resp[0].contains("A003 OK IDLE terminated"));
        assert!(!session.is_idle());
    }

    #[tokio::test]
    async fn test_search_unseen() {
        let backend = Arc::new(MockBackend::with_mails(vec![
            make_mail("m1", "Read", false),
            make_mail("m2", "Unread", true),
            make_mail("m3", "Also read", false),
        ]));
        let (_store, mut session) = make_session(backend).await;

        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        let resp = session.handle_command("A003 SEARCH UNSEEN").await;
        assert!(resp[0].contains("* SEARCH 2"));
        assert!(!resp[0].contains("1"));
        assert!(!resp[0].contains("3"));
    }

    #[tokio::test]
    async fn test_uid_search_unseen() {
        let backend = Arc::new(MockBackend::with_mails(vec![
            make_mail("m1", "Read", false),
            make_mail("m2", "Unread", true),
        ]));
        let (_store, mut session) = make_session(backend).await;

        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        let resp = session.handle_command("A003 UID SEARCH UNSEEN").await;
        // Should return UID of the unread mail, not sequence number
        let search_line = &resp[0];
        assert!(search_line.contains("* SEARCH"));
        // UID 2 (second mail)
        assert!(search_line.contains("2"));
    }

    #[tokio::test]
    async fn test_search_subject_and_from() {
        let backend = Arc::new(MockBackend::with_mails(vec![
            make_mail("m1", "Invoice March", false),
            make_mail("m2", "Holiday photos", true),
            make_mail("m3", "Invoice April", false),
        ]));
        let (_store, mut session) = make_session(backend).await;
        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        // SUBJECT matches only the two invoices (1 and 3), case-insensitively.
        let resp = session
            .handle_command(r#"A003 SEARCH SUBJECT "invoice""#)
            .await;
        assert_eq!(resp[0], "* SEARCH 1 3\r\n");

        // Combined with UNSEEN, nothing matches (both invoices are read).
        let resp = session
            .handle_command(r#"A004 SEARCH SUBJECT "invoice" UNSEEN"#)
            .await;
        assert_eq!(resp[0], "* SEARCH \r\n");

        // FROM matches the shared sender on every message.
        let resp = session
            .handle_command(r#"A005 SEARCH FROM "sender@tuta.com""#)
            .await;
        assert_eq!(resp[0], "* SEARCH 1 2 3\r\n");

        // A non-matching subject returns an empty set (the regression that
        // motivated real SEARCH: it used to return everything).
        let resp = session
            .handle_command(r#"A006 SEARCH SUBJECT "nonexistent""#)
            .await;
        assert_eq!(resp[0], "* SEARCH \r\n");
    }

    #[tokio::test]
    async fn test_search_header_reply_to_on_warm_body() {
        use tutasdk::entities::generated::tutanota::EncryptedMailAddress;

        let m1 = make_mail("m1", "Receipt", false);
        let m2 = make_mail("m2", "Newsletter", false);
        let mut d1 = make_details("<p>Body 1</p>");
        d1.replyTos = vec![EncryptedMailAddress {
            _id: None,
            name: String::new(),
            address: "no-reply@replies.uber.com".to_string(),
            _errors: Default::default(),
        }];
        let d2 = make_details("<p>Body 2</p>");

        let backend = Arc::new(MockBackend::with_mails(vec![m1.clone(), m2.clone()]));
        let (store, mut session) = make_session(backend).await;
        for (id, mail, details) in [("m1", &m1, d1), ("m2", &m2, d2)] {
            let rfc2822 = crate::mail::mail_to_rfc2822(mail, Some(&details), &[]);
            store.bodies().insert(
                id,
                crate::body_cache::BodyEntry {
                    details: Some(details),
                    rfc2822,
                },
            );
        }
        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        // Only the mail carrying a Reply-To matches, by value or by presence.
        let resp = session
            .handle_command(r#"A003 SEARCH HEADER Reply-To "replies.uber.com""#)
            .await;
        assert_eq!(resp[0], "* SEARCH 1\r\n");
        let resp = session
            .handle_command(r#"A004 SEARCH HEADER Reply-To """#)
            .await;
        assert_eq!(resp[0], "* SEARCH 1\r\n");
    }

    #[tokio::test]
    async fn test_not_authenticated_rejects_commands() {
        let backend = Arc::new(MockBackend::new());
        let (_store, mut session) = make_session(backend).await;

        let resp = session.handle_command("A001 SELECT INBOX").await;
        assert!(resp[0].contains("NO Not authenticated"));

        let resp = session.handle_command("A001 LIST \"\" \"*\"").await;
        assert!(resp[0].contains("NO Not authenticated"));
    }

    fn folder(id: &str, path: &str, special_use: Option<&str>) -> FolderInfo {
        FolderInfo {
            id: id.to_string(),
            list_id: "folders".to_string(),
            entries_list_id: format!("{}_entries", id),
            kind: MailSetKind::Custom,
            imap_path: path.to_string(),
            special_use: special_use.map(str::to_string),
        }
    }

    /// A logged-in session over a small tree: three system folders, a nested
    /// custom folder and one with a non-ASCII name.
    async fn list_session() -> ImapSession {
        let store = MailStore::new();
        store
            .set_folder_list(vec![
                inbox_folder(),
                folder("drafts", "Drafts", Some("\\Drafts")),
                folder("sent", "Sent", Some("\\Sent")),
                folder("work", "Work", None),
                folder("projects", "Work/Projects", None),
                folder("y2026", "Work/Projects/2026", None),
                folder("ecole", "École", None),
            ])
            .await;
        let mut session = ImapSession::new(store, Arc::new(MockBackend::new()), None, None);
        session.handle_command("A001 LOGIN user pass").await;
        session
    }

    async fn list(session: &mut ImapSession, command: &str) -> Vec<String> {
        let resp = session.handle_command(command).await;
        assert!(resp.last().unwrap().contains(" OK "), "{:?}", resp);
        resp[..resp.len() - 1].to_vec()
    }

    #[tokio::test]
    async fn list_star_returns_every_folder_with_child_attributes() {
        let mut session = list_session().await;
        let resp = list(&mut session, "A002 LIST \"\" \"*\"").await;
        assert_eq!(
            resp,
            vec![
                "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n",
                "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Drafts\"\r\n",
                "* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"\r\n",
                "* LIST (\\HasChildren) \"/\" \"Work\"\r\n",
                "* LIST (\\HasChildren) \"/\" \"Work/Projects\"\r\n",
                "* LIST (\\HasNoChildren) \"/\" \"Work/Projects/2026\"\r\n",
                "* LIST (\\HasNoChildren) \"/\" \"&AMk-cole\"\r\n",
            ]
        );
    }

    #[tokio::test]
    async fn list_percent_stays_on_one_level() {
        let mut session = list_session().await;
        let names = |resp: Vec<String>| {
            resp.iter()
                .map(|r| r.rsplit(' ').next().unwrap().trim().to_string())
                .collect::<Vec<_>>()
        };
        let root = list(&mut session, "A002 LIST \"\" \"%\"").await;
        assert_eq!(
            names(root),
            [
                "\"INBOX\"",
                "\"Drafts\"",
                "\"Sent\"",
                "\"Work\"",
                "\"&AMk-cole\""
            ]
        );
        let work = list(&mut session, "A003 LIST \"\" \"Work/%\"").await;
        assert_eq!(names(work), ["\"Work/Projects\""]);
        let deep = list(&mut session, "A004 LIST \"\" Work/*").await;
        assert_eq!(names(deep), ["\"Work/Projects\"", "\"Work/Projects/2026\""]);
        let by_reference = list(&mut session, "A005 LIST \"Work/\" \"%\"").await;
        assert_eq!(names(by_reference), ["\"Work/Projects\""]);
    }

    /// Geary (and Convey, its fork) walks the tree with `LIST "" "<folder>/%"`
    /// for every folder that might have children. When every LIST returned
    /// every folder, each one looked like a child of the others and the walk
    /// never ended.
    #[tokio::test]
    async fn list_children_of_a_leaf_is_empty() {
        let mut session = list_session().await;
        assert!(list(&mut session, "A002 LIST \"\" \"INBOX/%\"")
            .await
            .is_empty());
        assert!(list(&mut session, "A003 LIST \"\" \"Drafts/%\"")
            .await
            .is_empty());
        assert!(list(&mut session, "A004 LIST \"\" \"Nope\"")
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn list_inbox_is_case_insensitive() {
        let mut session = list_session().await;
        for pattern in ["INBOX", "inbox", "\"Inbox\""] {
            let resp = list(&mut session, &format!("A002 LIST \"\" {}", pattern)).await;
            assert_eq!(resp, vec!["* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n"]);
        }
    }

    #[tokio::test]
    async fn list_empty_pattern_returns_the_delimiter() {
        let mut session = list_session().await;
        let resp = list(&mut session, "A002 LIST \"\" \"\"").await;
        assert_eq!(resp, vec!["* LIST (\\Noselect) \"/\" \"\"\r\n"]);
    }

    #[tokio::test]
    async fn list_without_a_pattern_is_bad() {
        let mut session = list_session().await;
        let resp = session.handle_command("A002 LIST \"\"").await;
        assert_eq!(resp, vec!["A002 BAD Invalid LIST arguments\r\n"]);
    }

    #[tokio::test]
    async fn lsub_answers_with_lsub_lines_and_filters() {
        let mut session = list_session().await;
        let resp = list(&mut session, "A002 LSUB \"\" \"Work/%\"").await;
        assert_eq!(resp, vec!["* LSUB () \"/\" \"Work/Projects\"\r\n"]);
    }

    #[tokio::test]
    async fn list_rejects_unsupported_or_extra_arguments() {
        let mut session = list_session().await;
        for command in ["LIST", "LSUB"] {
            for args in [
                r#"(SUBSCRIBED) "" "*""#,
                r#""" "*" RETURN (CHILDREN)"#,
                r#""" ("*" "%")"#,
                r#""" "*" garbage"#,
                r#""""*""#,
            ] {
                let response = session
                    .handle_command(&format!("A002 {command} {args}"))
                    .await;
                assert_eq!(
                    response,
                    vec![format!("A002 BAD Invalid {command} arguments\r\n")],
                    "{command} {args}"
                );
            }
        }
    }

    #[tokio::test]
    async fn list_handles_raw_utf8_without_panicking() {
        let mut session = list_session().await;
        for command in ["LIST", "LSUB"] {
            for args in [r#""" "日本語""#, r#""" "ééé""#, r#""日本語/" "%""#] {
                assert!(list(&mut session, &format!("A002 {command} {args}"))
                    .await
                    .is_empty());
            }
        }
    }

    #[test]
    fn list_wildcards() {
        let m = |p: &str, n: &str| list_pattern_matches(p.as_bytes(), n.as_bytes());
        assert!(m("*", ""));
        assert!(m("*", "a/b/c"));
        assert!(m("%", "abc"));
        assert!(!m("%", "a/b"));
        assert!(m("a/%", "a/b"));
        assert!(!m("a/%", "a/b/c"));
        assert!(m("a/%/c", "a/b/c"));
        assert!(m("a*c", "a/b/c"));
        assert!(!m("a%c", "a/b/c"));
        assert!(m("%b%", "abc"));
        assert!(!m("abc", "ab"));
        // Many stars against a long miss still answers at once.
        assert!(!m(&"*a".repeat(40), &"a".repeat(39)));
    }

    #[test]
    fn list_args_parsing() {
        let p = |a: &str| parse_list_args(a);
        assert_eq!(p("\"\" \"*\""), Some(("".into(), "*".into())));
        assert_eq!(p("\"\" %"), Some(("".into(), "%".into())));
        assert_eq!(p("Work/ \"%\""), Some(("Work/".into(), "%".into())));
        assert_eq!(p("\"\" \"a\\\"b\""), Some(("".into(), "a\"b".into())));
        assert_eq!(p("\"\""), None);
        assert_eq!(p("\"unterminated"), None);
        assert_eq!(p(""), None);
    }

    #[tokio::test]
    async fn test_no_mailbox_selected_rejects_fetch() {
        let backend = Arc::new(MockBackend::new());
        let (_store, mut session) = make_session(backend).await;

        session.handle_command("A001 LOGIN user pass").await;

        let resp = session.handle_command("A002 FETCH 1 (FLAGS)").await;
        assert!(resp[0].contains("NO No mailbox selected"));
    }

    #[tokio::test]
    async fn test_close_resets_state() {
        let backend = Arc::new(MockBackend::with_mails(vec![make_mail(
            "m1", "Test", false,
        )]));
        let (_store, mut session) = make_session(backend).await;

        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;
        session.handle_command("A003 CLOSE").await;

        // Should reject FETCH after CLOSE
        let resp = session.handle_command("A004 FETCH 1 (FLAGS)").await;
        assert!(resp[0].contains("NO No mailbox selected"));
    }

    #[tokio::test]
    async fn test_expunge_sequence_numbers_shift() {
        let backend = Arc::new(MockBackend::with_mails(vec![
            make_mail("m1", "Mail 1", false),
            make_mail("m2", "Mail 2", false),
            make_mail("m3", "Mail 3", false),
            make_mail("m4", "Mail 4", false),
        ]));
        let (_store, mut session) = make_session(backend).await;

        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        // Delete mails 1 and 3
        session
            .handle_command("A003 STORE 1 +FLAGS (\\Deleted)")
            .await;
        session
            .handle_command("A004 STORE 3 +FLAGS (\\Deleted)")
            .await;

        let resp = session.handle_command("A005 EXPUNGE").await;

        // Mail 1 is expunged at seq 1, then mail 3 becomes seq 2
        let expunge_lines: Vec<_> = resp
            .iter()
            .filter(|r| r.starts_with("* ") && r.contains("EXPUNGE"))
            .collect();
        assert_eq!(expunge_lines.len(), 2);
        assert!(expunge_lines[0].contains("* 1 EXPUNGE"));
        assert!(expunge_lines[1].contains("* 2 EXPUNGE"));
    }

    #[tokio::test]
    async fn with_session_id_tags_the_session_for_log_correlation() {
        let backend = Arc::new(MockBackend::new());
        let (_store, session) = make_session(backend).await;
        assert_eq!(
            session.session_id, 0,
            "a session built without with_session_id() is untagged (matches unit-test construction)"
        );

        let backend = Arc::new(MockBackend::new());
        let (_store, session) = make_session(backend).await;
        let session = session.with_session_id(42);
        assert_eq!(session.session_id, 42);
    }

    #[tokio::test]
    async fn test_logout() {
        let backend = Arc::new(MockBackend::new());
        let (_store, mut session) = make_session(backend).await;

        let resp = session.handle_command("A001 LOGOUT").await;
        assert!(resp.iter().any(|r| r.contains("BYE")));
        assert!(session.is_logout());
    }

    #[tokio::test]
    async fn test_namespace() {
        let backend = Arc::new(MockBackend::new());
        let (_store, mut session) = make_session(backend).await;

        let resp = session.handle_command("A001 NAMESPACE").await;
        assert!(resp[0].contains("NAMESPACE"));
        assert!(resp[0].contains("((\"\" \"/\"))"));
    }

    #[tokio::test]
    async fn test_capability() {
        let backend = Arc::new(MockBackend::new());
        let (_store, mut session) = make_session(backend).await;

        let resp = session.handle_command("A001 CAPABILITY").await;
        assert!(resp[0].contains("IMAP4rev1"));
        assert!(resp[0].contains("IDLE"));
    }

    // --- check_new_mail: push diff to the IDLE'd client ---

    async fn session_on_inbox(mails: Vec<Mail>) -> (Arc<MailStore>, ImapSession) {
        let backend = Arc::new(MockBackend::with_mails(mails.clone()));
        let (store, mut session) = make_session(backend).await;
        populate_store(&store, &mails).await;
        session.handle_command("a LOGIN u p").await;
        session.handle_command("b SELECT INBOX").await;
        (store, session)
    }

    #[tokio::test]
    async fn check_new_mail_quiet_when_set_unchanged() {
        // Same mails, same order, same count → nothing to tell the client.
        let m1 = make_mail("e1", "one", false);
        let (_store, mut session) = session_on_inbox(vec![m1]).await;
        let resp = session.check_new_mail().await;
        assert!(resp.is_empty(), "expected no notifications, got {resp:?}");
    }

    #[tokio::test]
    async fn check_new_mail_pushes_exists_on_growth() {
        let m1 = make_mail("e1", "one", false);
        let (store, mut session) = session_on_inbox(vec![m1.clone()]).await;
        let m2 = make_mail("e2", "two", false);
        store
            .set_folder(
                "inbox",
                vec![
                    StoredMail {
                        mail: m1,
                        body_loaded: false,
                        uid: 1,
                        attachments_pending: false,
                    },
                    StoredMail {
                        mail: m2,
                        body_loaded: false,
                        uid: 2,
                        attachments_pending: false,
                    },
                ],
            )
            .await;
        let resp = session.check_new_mail().await;
        // No EXPUNGE — only an added mail. EXISTS reports the new total.
        assert!(!resp.iter().any(|r| r.contains("EXPUNGE")), "got {resp:?}");
        assert!(
            resp.iter().any(|r| r.contains("* 2 EXISTS")),
            "got {resp:?}"
        );
    }

    #[tokio::test]
    async fn check_new_mail_pushes_expunge_on_removal() {
        let m1 = make_mail("e1", "one", false);
        let m2 = make_mail("e2", "two", false);
        let (store, mut session) = session_on_inbox(vec![m1.clone(), m2.clone()]).await;
        // Drop m2 from the store — simulates a server-side delete arriving via
        // the event bus.
        store
            .set_folder(
                "inbox",
                vec![StoredMail {
                    mail: m1,
                    body_loaded: false,
                    uid: 1,
                    attachments_pending: false,
                }],
            )
            .await;
        let resp = session.check_new_mail().await;
        // m2 was seqno 2 in the session view.
        assert!(
            resp.iter().any(|r| r.contains("* 2 EXPUNGE")),
            "got {resp:?}"
        );
        assert!(
            resp.iter().any(|r| r.contains("* 1 EXISTS")),
            "got {resp:?}"
        );
    }

    #[tokio::test]
    async fn check_new_mail_pushes_swap_when_count_unchanged() {
        // Regression test for the MOVE-between-folders bug: a fresh mail
        // arrived (event bus) and an old one fell out of the sync_limit
        // window. Total count stays the same, but the set changed — we must
        // still notify so the client refetches.
        let old1 = make_mail("e1", "one", false);
        let old2 = make_mail("e2", "two", false);
        let (store, mut session) = session_on_inbox(vec![old1.clone(), old2.clone()]).await;
        let new3 = make_mail("e3", "three", false);
        store
            .set_folder(
                "inbox",
                vec![
                    StoredMail {
                        mail: old1,
                        body_loaded: false,
                        uid: 1,
                        attachments_pending: false,
                    },
                    StoredMail {
                        mail: new3,
                        body_loaded: false,
                        uid: 3,
                        attachments_pending: false,
                    },
                ],
            )
            .await;
        let resp = session.check_new_mail().await;
        // e2 was at seqno 2 — must EXPUNGE it. Then EXISTS reports the
        // (unchanged) count so the client refetches and discovers e3.
        assert!(
            resp.iter().any(|r| r.contains("* 2 EXPUNGE")),
            "got {resp:?}"
        );
        assert!(
            resp.iter().any(|r| r.contains("* 2 EXISTS")),
            "got {resp:?}"
        );
    }

    #[tokio::test]
    async fn check_new_mail_expunges_in_descending_seqno() {
        // RFC 3501: when several mails are expunged, seqnos must arrive in
        // descending order so subsequent ones don't shift incorrectly.
        let m1 = make_mail("e1", "1", false);
        let m2 = make_mail("e2", "2", false);
        let m3 = make_mail("e3", "3", false);
        let (store, mut session) = session_on_inbox(vec![m1.clone(), m2, m3]).await;
        // Only m1 survives; m2 and m3 are gone.
        store
            .set_folder(
                "inbox",
                vec![StoredMail {
                    mail: m1,
                    body_loaded: false,
                    uid: 1,
                    attachments_pending: false,
                }],
            )
            .await;
        let resp = session.check_new_mail().await;
        let expunge_idx_3 = resp
            .iter()
            .position(|r| r.contains("* 3 EXPUNGE"))
            .expect("missing 3");
        let expunge_idx_2 = resp
            .iter()
            .position(|r| r.contains("* 2 EXPUNGE"))
            .expect("missing 2");
        assert!(
            expunge_idx_3 < expunge_idx_2,
            "EXPUNGE 3 must come before EXPUNGE 2, got {resp:?}",
        );
    }

    #[tokio::test]
    async fn test_envelope_and_search_survive_a_body_reloaded_from_disk() {
        let m1 = make_mail("m1", "Receipt", false);
        let m2 = make_mail("m2", "Newsletter", false);
        let backend = Arc::new(MockBackend::with_mails(vec![m1.clone(), m2.clone()]));
        let (store, mut session) = make_session(backend).await;
        store
            .bodies()
            .insert("m1", disk_reloaded(&m1, &full_details()));
        store
            .bodies()
            .insert("m2", disk_reloaded(&m2, &make_details("<p>b</p>")));
        session.handle_command("A001 LOGIN user pass").await;
        session.handle_command("A002 SELECT INBOX").await;

        let resp = session.handle_command("A003 FETCH 1 (ENVELOPE)").await;
        assert!(
            resp[0].contains("((\"Support\" NIL \"help\" \"replies.example.com\"))"),
            "reply-to slot: {}",
            resp[0]
        );
        assert!(
            resp[0].contains("Zoë NIL \"zoe\" \"test.com\""),
            "cc slot: {}",
            resp[0]
        );

        let resp = session
            .handle_command(r#"A004 SEARCH CC "zoe@test.com""#)
            .await;
        assert_eq!(resp[0], "* SEARCH 1\r\n");
        let resp = session
            .handle_command(r#"A005 SEARCH TO "recip@test.com""#)
            .await;
        assert_eq!(resp[0], "* SEARCH 1 2\r\n");
    }

    fn folder_with(id: &str, kind: MailSetKind, imap_path: &str) -> FolderInfo {
        FolderInfo {
            id: id.to_string(),
            list_id: "folders".to_string(),
            entries_list_id: format!("{id}_entries"),
            kind,
            imap_path: imap_path.to_string(),
            special_use: None,
        }
    }

    fn stored_mail(eid: &str, uid: u32, unread: bool) -> StoredMail {
        StoredMail {
            mail: make_mail(eid, eid, unread),
            body_loaded: false,
            uid,
            attachments_pending: false,
        }
    }

    #[tokio::test]
    async fn status_and_select_report_per_folder_uidnext() {
        let store = MailStore::new();
        store
            .set_folder_list(vec![
                inbox_folder(),
                folder_with("sent", MailSetKind::Sent, "Sent"),
                folder_with("trash", MailSetKind::Trash, "Trash"),
                folder_with("drafts", MailSetKind::Draft, "Drafts"),
            ])
            .await;
        store
            .set_folder(
                "inbox",
                vec![stored_mail("i1", 1, true), stored_mail("i111", 111, false)],
            )
            .await;
        store
            .set_folder(
                "sent",
                vec![stored_mail("s1", 1, false), stored_mail("s89", 89, false)],
            )
            .await;
        store
            .set_folder(
                "trash",
                vec![stored_mail("t1", 1, false), stored_mail("t7", 7, false)],
            )
            .await;
        store.set_folder("drafts", vec![]).await;

        let mut session = ImapSession::new(store, Arc::new(MockBackend::new()), None, None);
        session.handle_command("A001 LOGIN user pass").await;

        // Before any SELECT, STATUS must report each mailbox's own UIDNEXT.
        let r = session
            .handle_command("A002 STATUS INBOX (MESSAGES UIDNEXT)")
            .await;
        assert!(
            r[0].contains("MESSAGES 2 UNSEEN 1 RECENT 0 UIDNEXT 112 UIDVALIDITY 1"),
            "got {r:?}"
        );
        let r = session
            .handle_command("A003 STATUS Sent (MESSAGES UIDNEXT)")
            .await;
        assert!(r[0].contains("UIDNEXT 90"), "got {r:?}");
        let r = session
            .handle_command("A004 STATUS Trash (MESSAGES UIDNEXT)")
            .await;
        assert!(r[0].contains("UIDNEXT 8"), "got {r:?}");
        let r = session
            .handle_command("A005 STATUS Drafts (MESSAGES UIDNEXT)")
            .await;
        assert!(r[0].contains("UIDNEXT 1"), "got {r:?}");
        // An unknown mailbox has no status: saying "empty, UIDNEXT 1" would
        // tell a client its copy of the mailbox is gone.
        let r = session
            .handle_command("A006 STATUS Nonexistent (MESSAGES UIDNEXT)")
            .await;
        assert_eq!(r, vec!["A006 NO [NONEXISTENT] Mailbox does not exist\r\n"]);

        // After EXAMINE INBOX, STATUS for smaller/empty mailboxes must not inherit INBOX's UIDNEXT.
        let r = session.handle_command("A007 EXAMINE INBOX").await;
        assert!(r.iter().any(|l| l.contains("[UIDNEXT 112]")), "got {r:?}");

        let r = session
            .handle_command("A008 STATUS Sent (MESSAGES UIDNEXT)")
            .await;
        assert!(r[0].contains("UIDNEXT 90"), "got {r:?}");
        let r = session
            .handle_command("A009 STATUS Trash (MESSAGES UIDNEXT)")
            .await;
        assert!(r[0].contains("UIDNEXT 8"), "got {r:?}");
        let r = session
            .handle_command("A010 STATUS Drafts (MESSAGES UIDNEXT)")
            .await;
        assert!(r[0].contains("UIDNEXT 1"), "got {r:?}");

        // Switching to a smaller or empty folder must reset UIDNEXT to that folder's value.
        let r = session.handle_command("A011 EXAMINE Trash").await;
        assert!(r.iter().any(|l| l.contains("[UIDNEXT 8]")), "got {r:?}");
        let r = session.handle_command("A012 SELECT Drafts").await;
        assert!(r.iter().any(|l| l.contains("[UIDNEXT 1]")), "got {r:?}");
    }

    fn open_cache(dir: &std::path::Path) -> Arc<LocalStore> {
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[31; 32]).unwrap());
        Arc::new(LocalStore::open(&dir.join("cache.db"), &dir.join("mails"), key).unwrap())
    }

    async fn signed_in(store: &Arc<MailStore>) -> ImapSession {
        let mut session = ImapSession::new(store.clone(), Arc::new(MockBackend::new()), None, None);
        session.handle_command("A000 LOGIN user pass").await;
        session
    }

    /// The highest-UID mail is deleted on the server, the bridge restarts,
    /// then a mail arrives: `UIDNEXT` holds at every step and the UID is not
    /// handed out again. Driven through the sync and the cache load, since
    /// after the restart only the counter on disk remembers UID 3.
    #[tokio::test]
    async fn uidnext_survives_the_loss_of_the_highest_uid_and_a_restart() {
        let dir = std::env::temp_dir().join(format!(
            "tutabridge-uidnext-monotonic-{}",
            rand::random::<u64>()
        ));
        let inbox = inbox_folder();
        let backend = MockBackend::with_mails(vec![
            make_mail("m3", "three", false),
            make_mail("m2", "two", false),
            make_mail("m1", "one", false),
        ]);

        let local = open_cache(&dir);
        let store = MailStore::new();
        store.set_folder_list(vec![inbox.clone()]).await;
        crate::sync::sync_folder(&store, &local, &backend, &inbox)
            .await
            .unwrap();
        let mut session = signed_in(&store).await;
        let r = session.handle_command("A001 STATUS INBOX (UIDNEXT)").await;
        assert!(
            r[0].contains("MESSAGES 3") && r[0].contains("UIDNEXT 4"),
            "got {r:?}"
        );

        *backend.mails.lock().unwrap() =
            vec![make_mail("m2", "two", false), make_mail("m1", "one", false)];
        crate::sync::sync_folder(&store, &local, &backend, &inbox)
            .await
            .unwrap();
        let r = session.handle_command("A002 STATUS INBOX (UIDNEXT)").await;
        assert!(
            r[0].contains("MESSAGES 2") && r[0].contains("UIDNEXT 4"),
            "got {r:?}"
        );

        // Restart: a new process holds nothing but the files.
        drop((session, store, local));
        let local = open_cache(&dir);
        let store = MailStore::new();
        store.set_folder_list(vec![inbox.clone()]).await;
        crate::sync::load_cached_folder(&store, &local, &inbox)
            .await
            .unwrap();
        let mut session = signed_in(&store).await;
        let r = session.handle_command("A003 STATUS INBOX (UIDNEXT)").await;
        assert!(
            r[0].contains("MESSAGES 2") && r[0].contains("UIDNEXT 4"),
            "got {r:?}"
        );
        let r = session.handle_command("A004 SELECT INBOX").await;
        assert!(r.iter().any(|l| l.contains("[UIDNEXT 4]")), "got {r:?}");

        backend
            .mails
            .lock()
            .unwrap()
            .insert(0, make_mail("m4", "four", false));
        crate::sync::sync_folder(&store, &local, &backend, &inbox)
            .await
            .unwrap();
        let r = session.handle_command("A005 STATUS INBOX (UIDNEXT)").await;
        assert!(
            r[0].contains("MESSAGES 3") && r[0].contains("UIDNEXT 5"),
            "got {r:?}"
        );
        session.handle_command("A006 SELECT INBOX").await;
        let r = session.handle_command("A007 UID FETCH 1:* (UID)").await;
        assert!(r.iter().any(|l| l.contains("(UID 4)")), "got {r:?}");
        assert!(!r.iter().any(|l| l.contains("(UID 3)")), "got {r:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn select_and_status_announce_the_stores_uidvalidity() {
        let store = MailStore::new();
        store.set_folder_list(vec![inbox_folder()]).await;
        store
            .set_folder("inbox", vec![stored_mail("i1", 1, false)])
            .await;
        store.set_uid_validity(1_700_000_000);
        let mut session = signed_in(&store).await;

        let r = session
            .handle_command("A001 STATUS INBOX (UIDVALIDITY)")
            .await;
        assert!(r[0].contains("UIDVALIDITY 1700000000)"), "got {r:?}");
        let r = session.handle_command("A002 SELECT INBOX").await;
        assert!(
            r.iter().any(|l| l.contains("[UIDVALIDITY 1700000000]")),
            "got {r:?}"
        );
    }

    /// INBOX holding three mails on UIDs 1 to 3, next to an empty Trash and
    /// an empty Spam.
    async fn inbox_and_trash(backend: Arc<MockBackend>) -> ImapSession {
        let store = MailStore::new();
        let trash = FolderInfo {
            id: "trash".into(),
            list_id: "folders".into(),
            entries_list_id: "trash_entries".into(),
            kind: MailSetKind::Trash,
            imap_path: "Trash".into(),
            special_use: Some("\\Trash".into()),
        };
        let spam = FolderInfo {
            id: "spam".into(),
            list_id: "folders".into(),
            entries_list_id: "spam_entries".into(),
            kind: MailSetKind::Spam,
            imap_path: "Spam".into(),
            special_use: Some("\\Junk".into()),
        };
        store
            .set_folder_list(vec![inbox_folder(), trash, spam])
            .await;
        let mails = (1..=3)
            .map(|uid| StoredMail {
                mail: make_mail(&format!("m{uid}"), "s", false),
                body_loaded: false,
                uid,
                attachments_pending: false,
            })
            .collect();
        store.set_folder("inbox", mails).await;
        store.set_folder("trash", vec![]).await;
        store.set_folder("spam", vec![]).await;
        let mut session = ImapSession::new(store, backend, None, None);
        session.handle_command("a LOGIN u p").await;
        session
    }

    /// The same three mails, in Trash: a mark there waits for an expunge.
    async fn three_in_trash(backend: Arc<MockBackend>) -> ImapSession {
        let s = inbox_and_trash(backend).await;
        let mails = s.store.get_folder("inbox").await;
        s.store.set_folder("trash", mails).await;
        s
    }

    fn trash_folder() -> FolderInfo {
        FolderInfo {
            id: "trash".into(),
            kind: MailSetKind::Trash,
            imap_path: "Trash".into(),
            ..inbox_folder()
        }
    }

    fn deleted_for_good(backend: &MockBackend) -> Vec<String> {
        let calls = backend.deleted.lock().unwrap();
        calls.iter().flat_map(|(list, _)| ids(list)).collect()
    }

    fn ids(list: &[IdTupleGenerated]) -> Vec<String> {
        list.iter().map(|id| id.element_id.to_string()).collect()
    }

    /// Thunderbird marks the original of a mail that it moves to Local Folders
    /// or to another account as it does for Shift+Delete, and its copy can hold
    /// less than Tuta does.
    #[tokio::test(start_paused = true)]
    async fn a_mail_marked_by_thunderbird_stays_in_trash() {
        let backend = Arc::new(MockBackend::new());
        let mut s = inbox_and_trash(backend.clone()).await;
        s.handle_command(r#"a ID ("name" "Thunderbird" "version" "162.0")"#)
            .await;
        s.handle_command("b SELECT INBOX").await;
        s.handle_command(r"c UID STORE 1:2 +FLAGS (\Seen \Deleted)")
            .await;
        s.handle_command("d UID EXPUNGE 2").await;
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        assert_eq!(ids(&backend.trashed.lock().unwrap()), ["m1", "m2"]);
        assert!(deleted_for_good(&backend).is_empty());
    }

    #[tokio::test]
    async fn a_marked_mail_goes_to_trash_once() {
        let backend = Arc::new(MockBackend::new());
        let mut s = inbox_and_trash(backend.clone()).await;
        let trashed = || ids(&backend.trashed.lock().unwrap());
        s.handle_command("a SELECT INBOX").await;
        let r = s
            .handle_command(r"b UID STORE 1 +FLAGS (\Seen \Deleted)")
            .await;
        assert!(r[0].contains(r"\Deleted"), "{r:?}");
        assert_eq!(trashed(), ["m1"]);
        s.handle_command(r"c UID STORE 1:2 +FLAGS.SILENT (\Deleted)")
            .await;
        assert_eq!(trashed(), ["m1", "m2"]);
        // Taking the mark back later does not bring the mail back.
        let r = s
            .handle_command(r"d UID STORE 2 -FLAGS.SILENT (\Deleted)")
            .await;
        assert_eq!(r, ["d OK UID STORE completed\r\n"]);
        assert_eq!(
            s.handle_command("e EXPUNGE").await,
            ["* 1 EXPUNGE\r\n", "e OK EXPUNGE completed\r\n"]
        );
        assert_eq!(trashed(), ["m1", "m2"]);
        assert!(backend.deleted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_mail_that_cannot_go_to_trash_is_not_marked() {
        let backend = Arc::new(MockBackend::new());
        let mut s = inbox_and_trash(backend.clone()).await;
        s.handle_command("a SELECT INBOX").await;
        *backend.fail_expunge.lock().unwrap() = true;
        let r = s.handle_command(r"b UID STORE 1 +FLAGS (\Deleted)").await;
        assert_eq!(r, ["b NO UID STORE failed\r\n"]);
        assert_eq!(
            s.handle_command("c UID FETCH 1 FLAGS").await[0],
            "* 1 FETCH (UID 1 FLAGS (\\Seen))\r\n"
        );
        *backend.fail_expunge.lock().unwrap() = false;
        s.handle_command("d EXPUNGE").await;
        assert!(backend.trashed.lock().unwrap().is_empty());
        s.handle_command(r"e UID STORE 1 +FLAGS (\Deleted)").await;
        assert_eq!(ids(&backend.trashed.lock().unwrap()), ["m1"]);
    }

    /// Tuta's event can come before the client expunges the mail it marked.
    #[tokio::test]
    async fn an_expunge_after_the_event_still_answers_for_the_mail() {
        let dir = std::env::temp_dir().join(format!("tb_expunge_{}", rand::random::<u64>()));
        let inbox = inbox_folder();
        let backend = Arc::new(MockBackend::with_mails(vec![
            make_mail("m2", "two", false),
            make_mail("m1", "one", false),
        ]));
        let local = open_cache(&dir);
        let mut s = inbox_and_trash(backend.clone()).await;
        s.local_store = Some(local.clone());
        crate::sync::sync_folder(&s.store, &local, &*backend, &inbox)
            .await
            .unwrap();
        s.handle_command("a SELECT INBOX").await;
        s.handle_command(r"b UID STORE 1 +FLAGS (\Deleted)").await;
        assert_eq!(ids(&backend.trashed.lock().unwrap()), ["m1"]);
        *backend.mails.lock().unwrap() = vec![make_mail("m2", "two", false)];
        crate::sync::sync_folder(&s.store, &local, &*backend, &inbox)
            .await
            .unwrap();
        assert_eq!(
            s.handle_command("c EXPUNGE").await,
            ["* 1 EXPUNGE\r\n", "c OK EXPUNGE completed\r\n"]
        );
        assert_eq!(ids(&backend.trashed.lock().unwrap()), ["m1"]);
        assert_eq!(s.handle_command("d EXPUNGE").await.len(), 1);
        drop((s, local));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A mark read back from disk does not say whether Tuta moved the mail.
    #[tokio::test]
    async fn an_expunge_asks_for_trash_again_after_a_restart() {
        let backend = Arc::new(MockBackend::new());
        let mut s = inbox_and_trash(backend.clone()).await;
        let marks = s.store.imap_deletions("inbox", None).await.unwrap();
        marks.uids.lock().unwrap().insert(1);
        s.handle_command("a SELECT INBOX").await;
        s.handle_command("b EXPUNGE").await;
        assert_eq!(ids(&backend.trashed.lock().unwrap()), ["m1"]);
    }

    #[tokio::test]
    async fn store_replacement_cancels_a_permanent_delete() {
        let backend = Arc::new(MockBackend::new());
        let mut s = inbox_and_trash(backend.clone()).await;
        s.store
            .set_folder("trash", vec![stored_mail("m", 7, false)])
            .await;
        s.handle_command("a SELECT Trash").await;
        s.handle_command(r"b UID STORE 7 +FLAGS.SILENT (\Deleted)")
            .await;
        s.handle_command("c UID STORE 7 FLAGS.SILENT ()").await;
        let reply = s.handle_command("d UID EXPUNGE 7").await;
        assert!(backend.deleted.lock().unwrap().is_empty());
        assert_eq!(reply, ["d OK UID EXPUNGE completed\r\n"]);
        assert_eq!(
            s.handle_command("e UID FETCH 7 FLAGS").await[0],
            "* 1 FETCH (UID 7 FLAGS ())\r\n"
        );
    }

    #[tokio::test]
    async fn failed_label_replacement_still_cancels_a_permanent_delete() {
        let backend = Arc::new(MockBackend::new());
        let mut session = inbox_and_trash(backend.clone()).await;
        let work = label("a", "Work");
        let mut mail = stored_mail("m", 7, false);
        mail.mail.sets.push(work.id.clone());
        session.store.set_labels(vec![work]).await;
        session.store.set_folder("trash", vec![mail]).await;
        session.handle_command("a SELECT Trash").await;
        session
            .handle_command(r"b UID STORE 7 +FLAGS.SILENT (\Deleted)")
            .await;

        *backend.fail_labels.lock().unwrap() = true;
        assert_eq!(
            session.handle_command(r"c UID STORE 7 FLAGS (\Seen)").await,
            ["c NO Could not apply labels\r\n"]
        );
        assert_eq!(
            session.handle_command("d UID EXPUNGE 7").await,
            ["d OK UID EXPUNGE completed\r\n"]
        );
        assert!(backend.deleted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn store_flags_reports_changes_unless_silent() {
        let backend = Arc::new(MockBackend::new());
        let mut s = inbox_and_trash(backend).await;
        s.handle_command("a SELECT INBOX").await;
        let r = s
            .handle_command(r"b UID STORE 2 +Flags (\Seen \Deleted)")
            .await;
        assert_eq!(
            r,
            [
                "* 2 FETCH (UID 2 FLAGS (\\Seen \\Deleted))\r\n",
                "b OK UID STORE completed\r\n"
            ]
        );
        let r = s.handle_command(r"c STORE 2 FLAGS (\Seen)").await;
        assert_eq!(
            r,
            ["* 2 FETCH (FLAGS (\\Seen))\r\n", "c OK STORE completed\r\n"]
        );
        let r = s
            .handle_command(r"d UID STORE 2 -FLAGS.SILENT (\Seen)")
            .await;
        assert_eq!(r, ["d OK UID STORE completed\r\n"]);
        assert_eq!(
            s.handle_command("e UID FETCH 2 FLAGS").await[0],
            "* 2 FETCH (UID 2 FLAGS ())\r\n"
        );
    }

    #[tokio::test]
    async fn store_flags_failed_seen_update_does_not_arm_a_deletion() {
        let backend = Arc::new(MockBackend::new());
        let mut s = three_in_trash(backend.clone()).await;
        s.handle_command("a SELECT Trash").await;
        s.handle_command(r"b UID STORE 1 +FLAGS.SILENT (\Deleted)")
            .await;
        *backend.fail_seen.lock().unwrap() = true;
        // Replacing the flags still cancels the mark.
        let r = s.handle_command(r"c UID STORE 1 FLAGS (\Seen)").await;
        assert_eq!(r.last().unwrap(), "c OK UID STORE completed\r\n");
        let r = s
            .handle_command(r"d UID STORE 2 +FLAGS (\Seen \Deleted)")
            .await;
        assert_eq!(r, ["d NO UID STORE failed\r\n"]);
        s.handle_command("e EXPUNGE").await;
        assert!(backend.deleted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn store_seen_refused_by_tuta_answers_ok_with_the_unchanged_flags() {
        let backend = Arc::new(MockBackend::new());
        let mut s = inbox_and_trash(backend.clone()).await;
        s.handle_command("a SELECT INBOX").await;
        s.handle_command(r"b UID STORE 1 -FLAGS (\Seen)").await;
        *backend.fail_seen.lock().unwrap() = true;
        assert_eq!(
            s.handle_command(r"c UID STORE 1 +FLAGS (\Seen)").await,
            [
                "* 1 FETCH (UID 1 FLAGS ())\r\n",
                "c OK UID STORE completed\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn fetch_marks_a_tuta_draft_for_uid_expunge() {
        let backend = Arc::new(MockBackend::new());
        let mut s = inbox_and_trash(backend.clone()).await;
        let mut draft = stored_mail("d", 3, true);
        draft.mail.state = 0;
        s.store.set_folder_list(vec![drafts_folder()]).await;
        s.store.set_folder("drafts", vec![draft]).await;
        s.handle_command("a SELECT Drafts").await;
        assert!(s.handle_command("b UID FETCH 3 FLAGS").await[0].contains(r"\Draft"));
        assert_eq!(
            s.handle_command("b1 UID SEARCH DRAFT").await[0],
            "* SEARCH 3\r\n"
        );
        assert_eq!(
            s.handle_command("b2 UID SEARCH UNDRAFT").await[0].trim(),
            "* SEARCH"
        );
        let r = s
            .handle_command(r"c UID STORE 3 +Flags (\Seen \Deleted)")
            .await;
        assert!(r[0].contains(r"\Draft"));
        s.handle_command("d UID EXPUNGE 3").await;
        assert_eq!(ids(&backend.trashed.lock().unwrap()), ["d"]);
        assert!(backend.deleted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_draft_in_trash_has_no_draft_flag() {
        let mut s = three_in_trash(Arc::new(MockBackend::new())).await;
        let mut mails = s.store.get_folder("trash").await;
        mails[0].mail.state = 0;
        s.store.set_folder("trash", mails).await;
        s.handle_command("a SELECT Trash").await;
        for command in ["UID FETCH 1 FLAGS", r"UID STORE 1 +FLAGS (\Deleted)"] {
            let r = s.handle_command(&format!("b {command}")).await;
            assert!(
                r[0].contains("FLAGS (") && !r[0].contains(r"\Draft"),
                "{r:?}"
            );
        }
        assert_eq!(
            s.handle_command("c UID SEARCH DRAFT").await[0].trim(),
            "* SEARCH"
        );
    }

    #[tokio::test]
    async fn expunge_rechecks_marks_across_connections_and_reselection() {
        let backend = Arc::new(MockBackend::new());
        let mut a = three_in_trash(backend.clone()).await;
        let mut b = ImapSession::new(a.store.clone(), backend.clone(), None, None);
        b.handle_command("a LOGIN u p").await;
        a.handle_command("a SELECT Trash").await;
        b.handle_command("b SELECT Trash").await;
        a.handle_command(r"c UID STORE 1:2 +FLAGS.SILENT (\Deleted)")
            .await;
        assert_eq!(
            b.handle_command("d UID SEARCH DELETED").await[0],
            "* SEARCH 1 2\r\n"
        );
        a.handle_command("e UNSELECT").await;
        a.handle_command("f SELECT Trash").await;
        assert!(a.handle_command("g UID FETCH 1 FLAGS").await[0].contains(r"\Deleted"));
        b.handle_command(r"h UID STORE 1 -FLAGS.SILENT (\Deleted)")
            .await;
        let (expunge, close) =
            tokio::join!(a.handle_command("i EXPUNGE"), b.handle_command("j CLOSE"));
        assert!(expunge.last().unwrap().starts_with("i OK"));
        assert!(close.last().unwrap().starts_with("j OK"));
        assert_eq!(deleted_for_good(&backend), ["m2"]);
    }

    #[tokio::test]
    async fn deleted_mark_does_not_survive_a_move_out_of_trash() {
        let backend = Arc::new(MockBackend::new());
        let mut a = inbox_and_trash(backend.clone()).await;
        a.store
            .set_folder("trash", vec![stored_mail("m", 7, false)])
            .await;
        let mut b = signed_in(&a.store).await;
        a.handle_command("a SELECT Trash").await;
        b.handle_command("b SELECT Trash").await;
        a.handle_command(r"c UID STORE 7 +FLAGS.SILENT (\Deleted)")
            .await;
        let moved = b.handle_command("d UID MOVE 7 INBOX").await;
        assert!(moved.last().unwrap().starts_with("d OK"));
        a.handle_command("e CLOSE").await;
        assert!(backend.deleted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn deleted_mark_survives_restart_and_a_failed_close() {
        let dir = std::env::temp_dir().join(format!("tb-deleted-{}", rand::random::<u64>()));
        let backend = Arc::new(MockBackend::with_mails(vec![make_mail(
            "m", "subject", true,
        )]));
        for step in 0..3 {
            let local = open_cache(&dir);
            let store = MailStore::new();
            store.set_folder_list(vec![trash_folder()]).await;
            crate::sync::load_cached_folder(&store, &local, &trash_folder())
                .await
                .unwrap();
            crate::sync::sync_folder(&store, &local, &*backend, &trash_folder())
                .await
                .unwrap();
            let mut s = ImapSession::new(store, backend.clone(), None, Some(local.clone()));
            s.handle_command("a LOGIN u p").await;
            s.handle_command("b SELECT Trash").await;
            if step == 0 {
                s.handle_command(r"c UID STORE 1 +FLAGS.SILENT (\Deleted)")
                    .await;
                s.handle_command("d LOGOUT").await;
            } else {
                assert!(s.handle_command("c UID FETCH 1 FLAGS").await[0].contains(r"\Deleted"));
                *backend.fail_expunge.lock().unwrap() = step == 1;
                s.handle_command("d CLOSE").await;
            }
            assert_eq!(local.deleted_uids("trash").unwrap().contains(&1), step < 2);
        }
        assert_eq!(deleted_for_good(&backend), ["m"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn expunge_rechecks_a_mail_moved_by_another_client() {
        let dir = std::env::temp_dir().join(format!("tb-moved-{}", rand::random::<u64>()));
        let local = open_cache(&dir);
        let backend = Arc::new(MockBackend::with_mails(vec![make_mail(
            "m", "subject", true,
        )]));
        let store = MailStore::new();
        store.set_folder_list(vec![trash_folder()]).await;
        crate::sync::sync_folder(&store, &local, &*backend, &trash_folder())
            .await
            .unwrap();
        let mut s = ImapSession::new(store, backend.clone(), None, Some(local.clone()));
        s.handle_command("a LOGIN u p").await;
        s.handle_command("b SELECT Trash").await;
        s.handle_command(r"c UID STORE 1 +FLAGS.SILENT (\Deleted)")
            .await;
        assert!(local.deleted_uids("trash").unwrap().contains(&1));
        // The event reached disk while this selection still shows the old UID.
        let mut m = local.load_folder_metadata("trash").unwrap().remove(0);
        m.folder_id = "archive".into();
        local.upsert_mail_metadata(&m).unwrap();
        assert_eq!(
            s.handle_command("d EXPUNGE").await,
            ["d OK EXPUNGE completed\r\n"]
        );
        assert!(backend.deleted.lock().unwrap().is_empty());
        assert!(s
            .handle_command(r"e UID STORE 1 +FLAGS.SILENT (\Deleted)")
            .await[0]
            .starts_with("e NO"));
        drop(s);
        drop(local);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn malformed_store_cannot_mark_mail_for_expunge() {
        let backend = Arc::new(MockBackend::new());
        let mut s = inbox_and_trash(backend.clone()).await;
        s.handle_command("a SELECT INBOX").await;
        for args in [
            r"1: +FLAGS (\Deleted)",
            r"1 XFLAGS (\Deleted)",
            r"1 +FLAGS (\Deleted",
        ] {
            assert!(s.handle_command(&format!("b UID STORE {args}")).await[0].starts_with("b BAD"));
        }
        s.handle_command("c EXPUNGE").await;
        assert!(backend.trashed.lock().unwrap().is_empty());
    }

    /// Convey deletes as Geary does: UID COPY to Trash, flag \Deleted, UID
    /// EXPUNGE (#135), in lower case as its log shows. The copy changes
    /// nothing; the flag sends the mail to Trash, once.
    #[tokio::test]
    async fn convey_delete_sends_the_mail_to_trash_once() {
        let backend = Arc::new(MockBackend::new());
        let mut session = inbox_and_trash(backend.clone()).await;
        session.handle_command("b SELECT INBOX").await;

        let r = session.handle_command("a014 uid copy 2 Trash").await;
        assert_eq!(r, vec!["a014 OK UID COPY completed\r\n"]);
        assert!(backend.moved.lock().unwrap().is_empty());
        assert_eq!(session.mails.len(), 3);

        let r = session
            .handle_command("a015 uid store 2 +FLAGS.SILENT (\\Deleted)")
            .await;
        assert_eq!(r, vec!["a015 OK UID STORE completed\r\n"]);
        assert_eq!(ids(&backend.trashed.lock().unwrap()), vec!["m2"]);
        let r = session.handle_command("a016 uid expunge 2").await;
        assert_eq!(
            r,
            vec!["* 2 EXPUNGE\r\n", "a016 OK UID EXPUNGE completed\r\n"]
        );
        assert_eq!(ids(&backend.trashed.lock().unwrap()), vec!["m2"]);
        assert!(backend.deleted.lock().unwrap().is_empty());
        assert!(backend.moved.lock().unwrap().is_empty());
    }

    /// COPY stays refused by sequence number, to another folder, and from
    /// Trash or Spam, where the expunge that follows would delete for good.
    #[tokio::test]
    async fn copy_is_refused_unless_it_is_a_delete() {
        let backend = Arc::new(MockBackend::new());
        let mut session = inbox_and_trash(backend.clone()).await;
        session.handle_command("a SELECT INBOX").await;
        let r = session.handle_command("b COPY 1 Trash").await;
        assert!(r[0].starts_with("b NO [CANNOT]"), "{r:?}");
        let r = session.handle_command("c UID COPY 1 Spam").await;
        assert!(r[0].starts_with("c NO [CANNOT]"), "{r:?}");
        let r = session.handle_command("d UID COPY 1 Nowhere").await;
        assert!(r[0].starts_with("d NO [CANNOT]"), "{r:?}");
        let r = session.handle_command("e UID COPY 3: Trash").await;
        assert!(r[0].starts_with("e BAD"), "{r:?}");
        for bin in ["Trash", "Spam"] {
            session.handle_command(&format!("f SELECT {bin}")).await;
            let r = session.handle_command("g UID COPY 1 Trash").await;
            assert!(r[0].starts_with("g NO [CANNOT]"), "{bin}: {r:?}");
        }
        assert!(backend.moved.lock().unwrap().is_empty());
    }

    /// After EXAMINE the mailbox is read-only: EXAMINE reports [READ-ONLY],
    /// and STORE, MOVE, EXPUNGE, UID EXPUNGE, and UID COPY to Trash are refused.
    #[tokio::test]
    async fn an_examined_mailbox_expunges_nothing() {
        let backend = Arc::new(MockBackend::new());
        let mut session = inbox_and_trash(backend.clone()).await;
        let r = session.handle_command("a EXAMINE INBOX").await;
        assert!(
            r.iter().any(|l| l.contains("[PERMANENTFLAGS ()]")),
            "got {r:?}"
        );
        assert_eq!(r.last().unwrap(), "a OK [READ-ONLY] EXAMINE completed\r\n");

        let r = session
            .handle_command("b UID STORE 2 +FLAGS (\\Deleted)")
            .await;
        assert_eq!(r, vec!["b NO Mailbox is read-only\r\n"]);
        let r = session.handle_command("b2 UID MOVE 2 Trash").await;
        assert_eq!(r, vec!["b2 NO Mailbox is read-only\r\n"]);
        let r = session.handle_command("c UID EXPUNGE 2").await;
        assert_eq!(r, vec!["c NO Mailbox is read-only\r\n"]);
        let r = session.handle_command("d EXPUNGE").await;
        assert_eq!(r, vec!["d NO Mailbox is read-only\r\n"]);
        let r = session.handle_command("e UID COPY 2 Trash").await;
        assert!(r[0].starts_with("e NO [CANNOT]"), "{r:?}");
        assert!(backend.deleted.lock().unwrap().is_empty());
        assert!(backend.trashed.lock().unwrap().is_empty());
        assert!(backend.moved.lock().unwrap().is_empty());
        assert_eq!(session.mails.len(), 3);
    }

    /// A malformed UID set is refused whole, before anything is removed.
    #[tokio::test]
    async fn a_malformed_uid_set_expunges_nothing() {
        let backend = Arc::new(MockBackend::new());
        let mut session = inbox_and_trash(backend.clone()).await;
        let mails = session.store.get_folder("inbox").await;
        session.store.set_folder("trash", mails).await;
        session.handle_command("a SELECT Trash").await;
        session
            .handle_command("b UID STORE 1:3 +FLAGS (\\Deleted)")
            .await;
        for set in ["3:", ":3", "0", "0:2", "1,,2", "x", "1:x", "+1", "1 2"] {
            let r = session
                .handle_command(&format!("c UID EXPUNGE {set}"))
                .await;
            assert!(r[0].starts_with("c BAD"), "{set}: {r:?}");
        }
        assert!(backend.deleted.lock().unwrap().is_empty());
        assert_eq!(session.mails.len(), 3);
        let r = session.handle_command("d UID EXPUNGE 2,3:*").await;
        assert_eq!(r.last().unwrap(), "d OK UID EXPUNGE completed\r\n");
        assert_eq!(ids(&backend.deleted.lock().unwrap()[0].0), vec!["m2", "m3"]);
    }

    /// UID EXPUNGE removes only the flagged mails it names; the other flagged
    /// one stays, flagged, for a later EXPUNGE.
    #[tokio::test]
    async fn uid_expunge_removes_only_the_flagged_mails_it_names() {
        let backend = Arc::new(MockBackend::new());
        let mut session = three_in_trash(backend.clone()).await;
        session.handle_command("b SELECT Trash").await;
        session
            .handle_command("c UID STORE 1,3 +FLAGS (\\Deleted)")
            .await;

        let r = session.handle_command("a015 UID EXPUNGE 2:3").await;
        assert_eq!(
            r,
            vec!["* 3 EXPUNGE\r\n", "a015 OK UID EXPUNGE completed\r\n"]
        );
        assert_eq!(deleted_for_good(&backend), vec!["m3"]);

        let r = session.handle_command("d EXPUNGE").await;
        assert_eq!(r, vec!["* 1 EXPUNGE\r\n", "d OK EXPUNGE completed\r\n"]);

        let r = session.handle_command("e UID EXPUNGE").await;
        assert!(r[0].starts_with("e BAD"), "{r:?}");
        // Named but not flagged: stays.
        let r = session.handle_command("f UID EXPUNGE 1:*").await;
        assert_eq!(r, vec!["f OK UID EXPUNGE completed\r\n"]);
        assert_eq!(session.mails.len(), 1);
    }

    /// In Trash, UID EXPUNGE deletes for good, and a failure removes nothing.
    #[tokio::test]
    async fn uid_expunge_in_trash_deletes_permanently_or_not_at_all() {
        let backend = Arc::new(MockBackend::new());
        let mut session = inbox_and_trash(backend.clone()).await;
        session.handle_command("b SELECT INBOX").await;
        session.handle_command("c UID MOVE 1:3 Trash").await;
        let store = session.store.clone();
        let moved: Vec<StoredMail> = (1..=3)
            .map(|uid| StoredMail {
                mail: make_mail(&format!("m{uid}"), "s", false),
                body_loaded: false,
                uid,
                attachments_pending: false,
            })
            .collect();
        store.set_folder("trash", moved).await;
        session.handle_command("d SELECT Trash").await;
        session
            .handle_command("e UID STORE 2 +FLAGS (\\Deleted)")
            .await;

        *backend.fail_expunge.lock().unwrap() = true;
        let r = session.handle_command("f UID EXPUNGE 2").await;
        assert_eq!(r, vec!["f NO UID EXPUNGE failed\r\n"]);
        assert_eq!(session.mails.len(), 3);

        *backend.fail_expunge.lock().unwrap() = false;
        let r = session.handle_command("g UID EXPUNGE 2").await;
        assert_eq!(r, vec!["* 2 EXPUNGE\r\n", "g OK UID EXPUNGE completed\r\n"]);
        let deleted = backend.deleted.lock().unwrap();
        assert_eq!(
            (ids(&deleted[0].0), deleted[0].1.as_str()),
            (vec!["m2".to_string()], "trash")
        );
    }

    /// CLOSE removes the flagged mails without a word (RFC 3501 6.4.2), but
    /// not after EXAMINE, and is refused when no mailbox is selected.
    #[tokio::test]
    async fn close_removes_flagged_mails_unless_examined() {
        let backend = Arc::new(MockBackend::new());
        let mut session = three_in_trash(backend.clone()).await;
        let r = session.handle_command("a CLOSE").await;
        assert!(r[0].starts_with("a NO"), "{r:?}");
        assert_eq!(session.state, State::Authenticated);

        session.handle_command("b SELECT Trash").await;
        session.handle_command(r"c STORE 2 +FLAGS (\Deleted)").await;
        session.handle_command("c2 EXAMINE Trash").await;
        let r = session.handle_command("d CLOSE").await;
        assert_eq!(r, vec!["d OK CLOSE completed\r\n"]);
        assert!(backend.deleted.lock().unwrap().is_empty());

        // A failed removal still leaves the mailbox, and removes nothing.
        session.handle_command("e SELECT Trash").await;
        *backend.fail_expunge.lock().unwrap() = true;
        let r = session.handle_command("g CLOSE").await;
        assert_eq!(r, vec!["g OK CLOSE completed\r\n"]);
        assert_eq!(session.state, State::Authenticated);
        assert!(backend.deleted.lock().unwrap().is_empty());

        *backend.fail_expunge.lock().unwrap() = false;
        session.handle_command("h SELECT Trash").await;
        let r = session.handle_command("j CLOSE").await;
        assert_eq!(r, vec!["j OK CLOSE completed\r\n"]);
        assert_eq!(deleted_for_good(&backend), vec!["m2"]);
        assert_eq!(session.state, State::Authenticated);
    }

    /// CLOSE before authentication must not advance the session state.
    #[tokio::test]
    async fn close_before_login_does_not_authenticate() {
        let store = MailStore::new();
        let backend = Arc::new(MockBackend::new());
        let mut session = ImapSession::new(store, backend, Some("secret".into()), None);
        let r = session.handle_command("a CLOSE").await;
        assert!(r[0].starts_with("a NO"), "{r:?}");
        assert_eq!(session.state, State::NotAuthenticated);
    }

    /// Wide UID ranges like `1:4294967295` match in linear time over the
    /// mailbox instead of iterating up to u32::MAX.
    #[tokio::test]
    async fn wide_uid_range_resolves_without_hanging() {
        let backend = Arc::new(MockBackend::new());
        let mut session = inbox_and_trash(backend.clone()).await;
        session.handle_command("a SELECT INBOX").await;
        session
            .handle_command("b UID STORE 2 +FLAGS (\\Deleted)")
            .await;
        let r = session.handle_command("c UID EXPUNGE 1:4294967295").await;
        assert_eq!(r, vec!["* 2 EXPUNGE\r\n", "c OK UID EXPUNGE completed\r\n"]);
        assert_eq!(ids(&backend.trashed.lock().unwrap()), vec!["m2"]);
    }

    /// UNSELECT leaves the mailbox and keeps the flagged mails.
    #[tokio::test]
    async fn unselect_leaves_without_removing_anything() {
        let backend = Arc::new(MockBackend::new());
        let mut session = three_in_trash(backend.clone()).await;
        let r = session.handle_command("a CAPABILITY").await;
        assert!(r[0].contains(" UNSELECT "), "{r:?}");
        let r = session.handle_command("b UNSELECT").await;
        assert!(r[0].starts_with("b NO"), "{r:?}");

        session.handle_command("c SELECT Trash").await;
        session.handle_command("d STORE 1 +FLAGS (\\Deleted)").await;
        let r = session.handle_command("e UNSELECT").await;
        assert_eq!(r, vec!["e OK UNSELECT completed\r\n"]);
        assert_eq!(session.state, State::Authenticated);
        assert!(backend.deleted.lock().unwrap().is_empty());
    }
}
