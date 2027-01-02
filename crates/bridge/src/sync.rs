use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use log::{debug, info, warn};
use tokio::sync::{watch, RwLock};
use tutasdk::entities::generated::tutanota::{Mail, MailDetails, TutanotaFile};
use tutasdk::IdTupleGenerated;

use crate::mail::{extract_body_text, header_message_id, mail_to_rfc2822, strip_html};
use crate::store::{
    LocalStore, MailMetadata, FTS_BACKFILL_MARKER, FULL_METADATA_MARKER, SYNC_PROGRESS,
};
use crate::tuta::{FolderInfo, LabelInfo, Listing, MailBackend};

const INTER_REQUEST_DELAY: Duration = Duration::from_millis(150);
const INTER_FOLDER_DELAY: Duration = Duration::from_millis(300);
const MAX_RETRIES: u32 = 3;
/// How long a mail whose on-demand body fetch just failed is skipped before the
/// bridge will try the API again for it. Stops a client from re-triggering a
/// fetch for the same message on every redraw while the server is throttling.
const BODY_FETCH_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct StoredMail {
    pub mail: Mail,
    /// True when the real body is available locally (in the [`BodyCache`] or
    /// as a persisted `.eml.enc`). The body content itself is NOT stored here:
    /// keeping every rendered body (attachments inlined) in the metadata store
    /// grew the process by the size of the mailbox. Bodies live in the bounded
    /// [`crate::body_cache::BodyCache`], backed by the on-disk cache.
    pub body_loaded: bool,
    /// Stable IMAP UID within the folder, persisted across restarts.
    pub uid: u32,
    /// True while the mail's body has been rendered without its attachment
    /// parts because the server returned them with unresolved encryption
    /// metadata (a fresh-mail race). The `prefetch_loop` keeps retrying
    /// just the attachment load until it succeeds — at which point the
    /// `.eml` is rewritten as a proper `multipart/mixed`.
    pub attachments_pending: bool,
}

/// One folder as IMAP sees it: its mails and the UID the next one will get.
/// Both sit behind the same lock, so `UIDNEXT` is never announced ahead of
/// the mails that justify it.
#[derive(Default)]
struct FolderState {
    mails: Vec<StoredMail>,
    /// Loaded on first SELECT. Connections selecting this folder share marks.
    deletions: Option<Arc<ImapDeletions>>,
    /// Never lowered: deleting the highest-UID mail leaves it where it was.
    uid_next: u32,
}

#[derive(Default)]
pub(crate) struct ImapDeletions {
    pub(crate) uids: Mutex<HashSet<u32>>,
    /// Marked mails that Tuta already moved to Trash. They stay listed here
    /// until its event arrives. UIDs are never reused.
    pub(crate) trashed: Mutex<HashSet<u32>>,
    // Serialize a purge with STORE and MOVE in this mailbox. Fetches and
    // the event bus never wait for the remote operation.
    pub(crate) writer: tokio::sync::Mutex<()>,
}

impl FolderState {
    /// Raise `uid_next` to at least `floor` and above every mail held.
    fn raise_uid_next(&mut self, floor: u32) {
        let past_mails = self
            .mails
            .iter()
            .map(|m| m.uid)
            .max()
            .map_or(1, |uid| uid.saturating_add(1));
        self.uid_next = self.uid_next.max(floor).max(past_mails);
    }
}

pub struct MailStore {
    /// folder id → mails in that folder and its next UID.
    folders: RwLock<HashMap<String, FolderState>>,
    /// `UIDVALIDITY` of every mailbox, from the disk cache (see
    /// [`LocalStore::uid_validity`]).
    uid_validity: std::sync::atomic::AtomicU32,
    /// The folder list (system + custom), for IMAP enumeration.
    folder_list: RwLock<Vec<FolderInfo>>,
    labels: RwLock<Vec<LabelInfo>>,
    /// Keep two IMAP sessions from computing replacements from the same old labels.
    pub(crate) label_writer: tokio::sync::Mutex<()>,
    /// Bumped on list-membership changes (mail added/removed, folder list).
    /// IMAP sessions and the prefetch loop wake on this one.
    generation: watch::Sender<u64>,
    /// Bumped on body-only updates (details/rfc2822 stored). Only the GUI
    /// stats watcher subscribes: waking every idle IMAP session for each of
    /// thousands of arriving bodies made each one deep-clone the folder per
    /// body (the CPU/memory storm).
    details_generation: watch::Sender<u64>,
    gen_counter: std::sync::atomic::AtomicU64,
    /// element_id -> instant until which an on-demand body fetch is skipped,
    /// armed after a fetch failure. Shared across IMAP connections.
    body_fetch_cooldown: Mutex<HashMap<String, Instant>>,
    /// Bounded LRU of rendered bodies (see [`crate::body_cache`]).
    bodies: crate::body_cache::BodyCache,
    /// Set by the syncer once the folder list and the cached mails are here.
    loaded: watch::Sender<bool>,
}

impl MailStore {
    pub fn new() -> Arc<Self> {
        let (tx, _) = watch::channel(0u64);
        let (details_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            folders: RwLock::new(HashMap::new()),
            uid_validity: std::sync::atomic::AtomicU32::new(1),
            folder_list: RwLock::new(Vec::new()),
            labels: RwLock::new(Vec::new()),
            label_writer: tokio::sync::Mutex::new(()),
            generation: tx,
            details_generation: details_tx,
            gen_counter: std::sync::atomic::AtomicU64::new(0),
            body_fetch_cooldown: Mutex::new(HashMap::new()),
            bodies: crate::body_cache::BodyCache::new(),
            loaded: watch::channel(false).0,
        })
    }

    pub(crate) fn set_loaded(&self) {
        self.loaded.send_replace(true);
    }

    /// Wait until the folder list and the cached mails are in memory. Before
    /// that, the account looks empty.
    pub(crate) async fn loaded(&self) {
        let _ = self.loaded.subscribe().wait_for(|loaded| *loaded).await;
    }

    /// The bounded body cache. Wire the disk fallback once at startup with
    /// [`crate::body_cache::BodyCache::set_local_store`].
    pub fn bodies(&self) -> &crate::body_cache::BodyCache {
        &self.bodies
    }

    /// True if a recent on-demand body fetch for `element_id` failed and its
    /// cooldown has not yet elapsed. Expired entries are dropped lazily.
    pub(crate) fn body_fetch_on_cooldown(&self, element_id: &str) -> bool {
        let mut map = crate::util::lock_recover(&self.body_fetch_cooldown);
        match map.get(element_id) {
            Some(&until) if until > Instant::now() => true,
            Some(_) => {
                map.remove(element_id);
                false
            }
            None => false,
        }
    }

    /// Arm a cooldown after a failed on-demand body fetch so the bridge does not
    /// immediately re-hit a throttled or erroring server for the same mail.
    pub(crate) fn mark_body_fetch_failed(&self, element_id: &str) {
        let mut map = crate::util::lock_recover(&self.body_fetch_cooldown);
        let now = Instant::now();
        // Drop elapsed entries so the map stays bounded by the number of mails
        // currently cooling down, not every mail that has ever failed.
        map.retain(|_, until| *until > now);
        map.insert(element_id.to_string(), now + BODY_FETCH_COOLDOWN);
    }

    /// The `UIDVALIDITY` IMAP sessions announce. 1 until the disk cache says
    /// otherwise.
    pub fn uid_validity(&self) -> u32 {
        self.uid_validity.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Set once at startup, before any IMAP client is served.
    pub fn set_uid_validity(&self, uid_validity: u32) {
        self.uid_validity
            .store(uid_validity, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// Watch body-only updates (a mail's details/rfc2822 landed). Cheap,
    /// high-frequency during prefetch; meant for stats display, not for
    /// anything that re-reads folder contents.
    pub fn subscribe_details(&self) -> watch::Receiver<u64> {
        self.details_generation.subscribe()
    }

    pub async fn total_mail_count(&self) -> usize {
        self.folders
            .read()
            .await
            .values()
            .map(|f| f.mails.len())
            .sum()
    }

    pub async fn folder_count(&self, folder_id: &str) -> usize {
        self.folders
            .read()
            .await
            .get(folder_id)
            .map(|f| f.mails.len())
            .unwrap_or(0)
    }

    pub(crate) async fn imap_deletions(
        &self,
        folder_id: &str,
        local: Option<&LocalStore>,
    ) -> Result<Arc<ImapDeletions>, crate::store::StoreError> {
        if let Some(flags) = self
            .folders
            .read()
            .await
            .get(folder_id)
            .and_then(|f| f.deletions.clone())
        {
            return Ok(flags);
        }
        // Read the cache without locking every folder. A concurrent SELECT
        // may have installed the shared marks while we were reading.
        let uids = local
            .map(|db| db.deleted_uids(folder_id))
            .transpose()?
            .unwrap_or_default();
        let mut folders = self.folders.write().await;
        let folder = folders.entry(folder_id.to_owned()).or_default();
        let flags = folder.deletions.get_or_insert_with(|| {
            Arc::new(ImapDeletions {
                uids: Mutex::new(uids),
                ..Default::default()
            })
        });
        Ok(flags.clone())
    }

    pub async fn get_folder(&self, folder_id: &str) -> Vec<StoredMail> {
        self.folders
            .read()
            .await
            .get(folder_id)
            .map(|f| f.mails.clone())
            .unwrap_or_default()
    }

    /// A folder's mails and its `UIDNEXT`, read together.
    pub async fn folder_with_uid_next(&self, folder_id: &str) -> (Vec<StoredMail>, u32) {
        match self.folders.read().await.get(folder_id) {
            Some(f) => (f.mails.clone(), f.uid_next.max(1)),
            None => (Vec::new(), 1),
        }
    }

    /// The current version of one mail in one folder, without cloning the
    /// folder. `None` when it is no longer there (moved, sent or deleted).
    pub async fn mail_in_folder(&self, folder_id: &str, element_id: &str) -> Option<StoredMail> {
        self.folders.read().await.get(folder_id).and_then(|f| {
            f.mails
                .iter()
                .find(|m| {
                    m.mail
                        ._id
                        .as_ref()
                        .is_some_and(|id| id.element_id.to_string() == element_id)
                })
                .cloned()
        })
    }

    /// A mail's rendered body (LRU hit, or re-read from the encrypted disk
    /// cache). `None` when the body was never fetched.
    pub async fn get_body(
        &self,
        element_id: &str,
    ) -> Option<std::sync::Arc<crate::body_cache::BodyEntry>> {
        self.bodies.get(element_id).await
    }

    /// The current folder list (system + custom).
    pub async fn list_folders(&self) -> Vec<FolderInfo> {
        self.folder_list.read().await.clone()
    }

    pub(crate) async fn labels(&self) -> Vec<LabelInfo> {
        self.labels.read().await.clone()
    }

    pub(crate) async fn set_labels(&self, labels: Vec<LabelInfo>) {
        *self.labels.write().await = labels;
    }

    pub(crate) fn generation(&self) -> u64 {
        *self.generation.borrow()
    }

    pub(crate) async fn mail_sets_in_folder(
        &self,
        folder_id: &str,
    ) -> HashMap<u32, Vec<IdTupleGenerated>> {
        self.folders
            .read()
            .await
            .get(folder_id)
            .into_iter()
            .flat_map(|folder| &folder.mails)
            .map(|mail| (mail.uid, mail.mail.sets.clone()))
            .collect()
    }

    pub(crate) async fn update_mail_labels(
        &self,
        mails: &[IdTupleGenerated],
        added: &[IdTupleGenerated],
        removed: &[IdTupleGenerated],
    ) {
        let ids: HashSet<_> = mails
            .iter()
            .map(|id| (id.list_id.as_str(), id.element_id.as_str()))
            .collect();
        let mut folders = self.folders.write().await;
        for mail in folders.values_mut().flat_map(|folder| &mut folder.mails) {
            if !mail
                .mail
                ._id
                .as_ref()
                .is_some_and(|id| ids.contains(&(id.list_id.as_str(), id.element_id.as_str())))
            {
                continue;
            }
            mail.mail.sets.retain(|id| !removed.contains(id));
            for id in added {
                if !mail.mail.sets.contains(id) {
                    mail.mail.sets.push(id.clone());
                }
            }
        }
        drop(folders);
        self.bump_generation();
    }

    /// Look up a folder by its IMAP path (case-insensitive for INBOX).
    pub async fn folder_by_imap_path(&self, path: &str) -> Option<FolderInfo> {
        let list = self.folder_list.read().await;
        list.iter()
            .find(|f| f.imap_path == path || f.imap_path.eq_ignore_ascii_case(path))
            .cloned()
    }

    pub(crate) async fn set_folder_list(&self, folders: Vec<FolderInfo>) {
        *self.folder_list.write().await = folders;
        self.bump_generation();
    }

    /// Replace a folder's mails. Its `UIDNEXT` rises with them and keeps
    /// whatever it had already reached.
    pub(crate) async fn set_folder(&self, folder_id: &str, mails: Vec<StoredMail>) {
        self.set_folder_with_uid_next(folder_id, mails, 1).await;
    }

    /// Replace a folder's mails and raise its `UIDNEXT` to at least
    /// `uid_next`, the counter the disk cache allocates from. That counter is
    /// what remembers a UID once its mail is gone.
    pub(crate) async fn set_folder_with_uid_next(
        &self,
        folder_id: &str,
        mails: Vec<StoredMail>,
        uid_next: u32,
    ) {
        let mut folders = self.folders.write().await;
        let folder = folders.entry(folder_id.to_string()).or_default();
        folder.mails = mails;
        folder.raise_uid_next(uid_next);
        drop(folders);
        self.bump_generation();
    }

    /// Raise a folder's `UIDNEXT` to at least `uid_next` without touching its
    /// mails, so a folder that is listed but not loaded yet already announces
    /// the right value.
    pub(crate) async fn raise_uid_next(&self, folder_id: &str, uid_next: u32) {
        self.folders
            .write()
            .await
            .entry(folder_id.to_string())
            .or_default()
            .raise_uid_next(uid_next);
    }

    /// Refresh an existing mail's metadata in every folder that holds it
    /// (body/details preserved). No-op if the mail is not cached.
    pub async fn refresh_mail_in_place(&self, mail: &Mail) {
        let Some(eid) = mail._id.as_ref().map(|id| id.element_id.to_string()) else {
            return;
        };
        let mut folders = self.folders.write().await;
        let mut changed = false;
        for folder in folders.values_mut() {
            if let Some(m) = folder.mails.iter_mut().find(|m| {
                m.mail
                    ._id
                    .as_ref()
                    .map(|id| id.element_id.to_string())
                    .as_deref()
                    == Some(&eid)
            }) {
                m.mail = mail.clone();
                changed = true;
            }
        }
        drop(folders);
        if changed {
            self.bump_generation();
        }
    }

    /// Find a mail by element id across all folders. Returns the source
    /// folder id and a clone of the [`StoredMail`] entry — letting the
    /// event handler reuse the already-decrypted Mail/details when the
    /// same mail just hopped between two cached folders, no REST round-trip.
    pub async fn find_mail_anywhere(&self, element_id: &str) -> Option<(String, StoredMail)> {
        let folders = self.folders.read().await;
        for (fid, folder) in folders.iter() {
            for m in &folder.mails {
                if m.mail
                    ._id
                    .as_ref()
                    .map(|id| id.element_id.to_string())
                    .as_deref()
                    == Some(element_id)
                {
                    return Some((fid.clone(), m.clone()));
                }
            }
        }
        None
    }

    /// `true` if any folder still references this mail. Used after a
    /// per-folder removal to decide whether the cached `.eml` can go.
    pub async fn is_mail_anywhere(&self, element_id: &str) -> bool {
        let folders = self.folders.read().await;
        folders.values().any(|folder| {
            folder.mails.iter().any(|m| {
                m.mail
                    ._id
                    .as_ref()
                    .map(|id| id.element_id.to_string())
                    .as_deref()
                    == Some(element_id)
            })
        })
    }

    /// Remove a single mail from one specific folder. Returns `true` if a
    /// row was actually removed (the mail might already be gone from this
    /// folder if we are reprocessing an event).
    pub async fn remove_mail_from_folder(&self, folder_id: &str, element_id: &str) -> bool {
        let mut folders = self.folders.write().await;
        let Some(folder) = folders.get_mut(folder_id) else {
            return false;
        };
        let mails = &mut folder.mails;
        let before = mails.len();
        mails.retain(|m| {
            m.mail
                ._id
                .as_ref()
                .map(|id| id.element_id.to_string())
                .as_deref()
                != Some(element_id)
        });
        let changed = mails.len() != before;
        drop(folders);
        if changed {
            self.bump_generation();
        }
        changed
    }

    /// Insert or replace a mail in `folder_id`. Replace-by-element-id keeps
    /// the operation idempotent — re-applying the same event leaves the
    /// store unchanged.
    pub async fn upsert_mail_in_folder(&self, folder_id: &str, mail: StoredMail) {
        let Some(eid) = mail.mail._id.as_ref().map(|id| id.element_id.to_string()) else {
            return;
        };
        let mut folders = self.folders.write().await;
        let folder = folders.entry(folder_id.to_string()).or_default();
        let entries = &mut folder.mails;
        if let Some(slot) = entries.iter_mut().find(|m| {
            m.mail
                ._id
                .as_ref()
                .map(|id| id.element_id.to_string())
                .as_deref()
                == Some(&eid)
        }) {
            *slot = mail;
        } else {
            entries.push(mail);
        }
        folder.raise_uid_next(1);
        drop(folders);
        self.bump_generation();
    }

    /// Drop in-memory state for folders that are no longer on the server.
    /// Returns the ids that were removed so the caller can clean up the
    /// LocalStore + .eml files for them.
    pub async fn prune_unknown_folders(
        &self,
        known: &std::collections::HashSet<String>,
    ) -> Vec<String> {
        let mut removed = Vec::new();
        let mut folders = self.folders.write().await;
        folders.retain(|fid, _| {
            if known.contains(fid) {
                true
            } else {
                removed.push(fid.clone());
                false
            }
        });
        drop(folders);
        if !removed.is_empty() {
            self.bump_generation();
        }
        removed
    }

    /// Drop a mail from every folder it appears in (handles DELETE events).
    pub async fn remove_mail_everywhere(&self, element_id: &str) {
        let mut folders = self.folders.write().await;
        let mut changed = false;
        for folder in folders.values_mut() {
            let mails = &mut folder.mails;
            let before = mails.len();
            mails.retain(|m| {
                m.mail
                    ._id
                    .as_ref()
                    .map(|id| id.element_id.to_string())
                    .as_deref()
                    != Some(element_id)
            });
            if mails.len() != before {
                changed = true;
            }
        }
        drop(folders);
        if changed {
            self.bump_generation();
        }
    }

    pub(crate) async fn update_complete_mail(
        &self,
        folder_id: &str,
        element_id: &str,
        details: Option<MailDetails>,
        rfc2822: String,
    ) {
        let mut folders = self.folders.write().await;
        if let Some(folder) = folders.get_mut(folder_id) {
            if let Some(m) = folder.mails.iter_mut().find(|m| {
                m.mail
                    ._id
                    .as_ref()
                    .map(|id| id.element_id.to_string())
                    .as_deref()
                    == Some(element_id)
            }) {
                m.body_loaded = true;
                m.attachments_pending = false;
            }
        }
        drop(folders);
        self.bodies.insert(
            element_id,
            crate::body_cache::BodyEntry { details, rfc2822 },
        );
        self.bump_details_generation();
    }

    fn bump_generation(&self) {
        let gen = self
            .gen_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        self.generation.send_replace(gen);
    }

    /// Signal a body-only update. Deliberately NOT the list generation: a body
    /// landing changes no EXISTS/EXPUNGE, so waking every idle IMAP session
    /// (which each deep-clone the folder to diff it) per arriving body is pure
    /// waste, at thousands of bodies per sync.
    fn bump_details_generation(&self) {
        let gen = self
            .gen_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        self.details_generation.send_replace(gen);
    }
}

pub async fn run_syncer(
    store: Arc<MailStore>,
    local_store: Arc<LocalStore>,
    backend: Arc<dyn MailBackend>,
    sync_limit: usize,
    startup_done: watch::Sender<bool>,
    shutdown: watch::Receiver<bool>,
) {
    info!(
        "Mail syncer started (body prefetch depth={})",
        if sync_limit == 0 {
            "all".to_string()
        } else {
            sync_limit.to_string()
        }
    );

    // Give the body cache its disk fallback: an evicted (or not-yet-loaded)
    // body is re-read from the encrypted `.eml.enc` on first use.
    store.bodies().set_local_store(local_store.clone());

    // Fetch the folder list first; everything is keyed off it. Ask until Tuta
    // gives it: without folders there is no mailbox to serve.
    let mut delay = Duration::ZERO;
    let (folders, folders_complete) = loop {
        let error = match backend.mail_sets_for_sync().await {
            Ok((listing, labels)) if !listing.items.is_empty() => {
                store.set_labels(labels).await;
                break (listing.items, listing.complete);
            }
            Ok(_) => "no folder in it".to_string(),
            Err(e) => e,
        };
        delay = backoff(delay);
        warn!("Could not load folder list, retrying in {delay:?}: {error}");
        tokio::time::sleep(delay).await;
    };
    publish_folder_list(&store, &local_store, folders.clone()).await;

    // Phase 0: load cached mails from the local store into memory.
    for folder in &folders {
        match load_cached_folder(&store, &local_store, folder).await {
            Ok(count) if count > 0 => {
                info!("Loaded {} cached mails for {}", count, folder.imap_path);
            }
            Ok(_) => {}
            Err(e) => warn!("Failed to load cache for {}: {}", folder.imap_path, e),
        }
    }
    // Mail clients can be served. They do not wait for the full sync below,
    // which can take many minutes.
    store.set_loaded();

    // We run a one-shot full **metadata** sync (the whole mail list of every
    // folder) when either:
    //   * there's no cached event-bus state (fresh install / cache wiped), or
    //   * we've never completed a full-metadata sync before — the marker
    //     below. This second case migrates existing installs that were synced
    //     under the old `sync_limit`-truncated model up to a complete mailbox.
    // After it runs once, the event bus keeps the list current; we don't
    // re-list every launch (the metadata is persisted + loaded in Phase 0).
    let needs_bootstrap = match local_store.load_event_bus_state() {
        Ok(s) => s.is_empty(),
        Err(e) => {
            warn!("Could not read event_bus_state ({e}); assuming bootstrap needed");
            true
        }
    };
    // Older versions stamped "1" even if a rebuild left orphaned files or
    // Message-IDs. Confirm any gaps against Tuta before removing anything.
    const CLEAN: &str = "2";
    let full_metadata_done = match local_store.get_meta(FULL_METADATA_MARKER).as_deref() {
        Some(CLEAN) => true,
        Some("1") if !needs_bootstrap && !folders.is_empty() => {
            let ls = local_store.clone();
            match tokio::task::spawn_blocking(move || ls.has_orphans()).await {
                Ok(Ok(false)) => {
                    if let Err(e) = local_store.set_meta(FULL_METADATA_MARKER, CLEAN) {
                        warn!("Could not record cache check: {e}");
                    }
                    true
                }
                Ok(Ok(true)) => false,
                _ => {
                    warn!("Could not check the cache for orphaned mail, retrying next start");
                    true
                }
            }
        }
        _ => false,
    };
    let do_full_sync = (needs_bootstrap || !full_metadata_done) && !folders.is_empty();

    if do_full_sync {
        // Retry incomplete folders first. A persistent gap must not force a
        // download of every healthy folder on each restart. Never reuse this
        // progress as proof of deletion: recheck all folders before pruning.
        let mut completed: HashSet<String> = if needs_bootstrap {
            HashSet::new()
        } else {
            local_store
                .get_meta(SYNC_PROGRESS)
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        };
        let (pending, verified): (Vec<_>, Vec<_>) =
            folders.iter().partition(|f| !completed.contains(&f.id));
        // Even a previously completed sync must retry if interrupted now.
        if let Err(e) = local_store.begin_full_sync() {
            warn!("Could not clear the full-metadata marker: {e}");
        }
        if needs_bootstrap {
            info!("Bootstrap sync (no cached event-bus state)");
        } else {
            info!("One-time full-metadata sync (completing the mailbox view)");
        }
        let mut all_ok = folders_complete;
        let mut live = HashSet::new();
        for folder in pending.into_iter().chain(verified) {
            if *shutdown.borrow() {
                return;
            }
            if !all_ok && completed.contains(&folder.id) {
                continue;
            }
            match sync_folder_metadata(&store, &local_store, &*backend, folder).await {
                Ok(listing) if listing.complete => {
                    completed.insert(folder.id.clone());
                    live.extend(listing.items);
                }
                Ok(_) => {
                    completed.remove(&folder.id);
                    all_ok = false;
                }
                Err(e) => {
                    warn!("Full-metadata sync failed for {}: {}", folder.imap_path, e);
                    completed.remove(&folder.id);
                    all_ok = false;
                }
            }
            tokio::time::sleep(INTER_FOLDER_DELAY).await;
        }
        // Only set the marker if every folder synced, so a transient failure
        // gets retried on the next launch rather than silently leaving the
        // mailbox incomplete.
        if !all_ok {
            warn!("Partial mailbox listing, keeping unlisted cached mail");
            if let Err(e) = local_store.set_meta(
                SYNC_PROGRESS,
                &serde_json::to_string(&completed).unwrap_or_default(),
            ) {
                warn!("Could not record folder progress: {e}");
            }
        } else if !*shutdown.borrow() {
            let ls = local_store.clone();
            match tokio::task::spawn_blocking(move || {
                ls.prune_unlisted(&live)?;
                ls.set_meta(FULL_METADATA_MARKER, CLEAN)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!("Could not finish cache cleanup: {e}"),
                Err(e) => warn!("Cache cleanup task failed: {e}"),
            }
        }
    } else {
        debug!("Skipping full-metadata sync — already complete, event bus reconciles");
    }

    // Both steps above replace whole folders in memory (and the full sync
    // prunes the disk cache to what the server listed). The event handler
    // holds its events until now, or a mail it applied in between would be
    // overwritten. Nothing below replaces a folder.
    let _ = startup_done.send(true);

    // Repair gaps in older indexes and rebuild a dropped index from disk.
    if local_store.get_meta(FTS_BACKFILL_MARKER).is_none() && !folders.is_empty() {
        info!("Backfilling full-text body index from cached messages…");
        let ls = local_store.clone();
        let known = match tokio::task::spawn_blocking(move || ls.indexed_body_ids()).await {
            Ok(Ok(ids)) => Arc::new(ids),
            _ => {
                warn!("Could not list indexed bodies, checking all cached messages");
                Arc::default()
            }
        };
        let mut indexed = 0usize;
        let mut all_ok = true;
        for folder in &folders {
            if *shutdown.borrow() {
                return;
            }
            // Same reasoning as `load_cached_folder`: reading and decrypting
            // every cached body is CPU-bound work that must not run on an async
            // worker, or it starves the network accept loops. Index one folder
            // per blocking task; the shutdown check stays on the async side
            // between folders.
            let ls = local_store.clone();
            let fid = folder.id.clone();
            let fpath = folder.imap_path.clone();
            let known = known.clone();
            let (folder_indexed, folder_ok) =
                tokio::task::spawn_blocking(move || -> (usize, bool) {
                    let mut indexed = 0usize;
                    let mut ok = true;
                    match ls.load_folder_metadata(&fid) {
                        Ok(metas) => {
                            // Every row, not only those flagged `has_details`:
                            // the flag is reset by a rebuild and by a move,
                            // the file on disk is what says a body is there.
                            let mut unflagged = Vec::new();
                            for meta in &metas {
                                if known.contains(&meta.element_id) {
                                    continue;
                                }
                                match ls.read_eml(&meta.element_id) {
                                    Ok(Some(rfc)) => {
                                        if !meta.has_details {
                                            unflagged.push(meta.element_id.as_str());
                                        }
                                        let text = extract_body_text(&rfc);
                                        if let Err(e) = ls.index_body(&meta.element_id, &text) {
                                            warn!(
                                                "FTS backfill failed for {}: {e}",
                                                meta.element_id
                                            );
                                            ok = false;
                                        } else {
                                            indexed += 1;
                                        }
                                    }
                                    Ok(None) => {}
                                    // A file that does not decrypt will not
                                    // next time either: skip it, or the
                                    // backfill would start over at every launch.
                                    Err(e @ crate::store::StoreError::Crypto(_)) => {
                                        warn!(
                                            "FTS backfill: unreadable body {}: {e}",
                                            meta.element_id
                                        );
                                    }
                                    Err(e) => {
                                        warn!(
                                            "FTS backfill read failed for {}: {e}",
                                            meta.element_id
                                        );
                                        ok = false;
                                    }
                                }
                            }
                            // Put the flag back in one go. Left to the next
                            // cache load, it is repaired one write per mail
                            // before the folder shows up.
                            if let Err(e) = ls.mark_has_details_batch(&unflagged) {
                                warn!("FTS backfill: could not flag bodies of {fpath}: {e}");
                            }
                        }
                        Err(e) => {
                            warn!("FTS backfill: no metadata for {fpath}: {e}");
                            ok = false;
                        }
                    }
                    (indexed, ok)
                })
                .await
                .unwrap_or_else(|e| {
                    warn!("FTS backfill task failed: {e}");
                    (0, false)
                });
            indexed += folder_indexed;
            if !folder_ok {
                all_ok = false;
            }
        }
        // Only mark done if nothing errored, so a partial run retries next boot.
        // And only once every folder is listed: a body is found through its
        // mail's row, so a folder that could not be listed has had none of
        // its bodies indexed yet.
        let mail_list_complete = local_store.get_meta(FULL_METADATA_MARKER).is_some();
        if all_ok && mail_list_complete {
            if let Err(e) = local_store.set_meta(FTS_BACKFILL_MARKER, "1") {
                warn!("Could not persist FTS backfill marker: {e}");
            }
        }
        info!("Full-text body index backfill complete ({indexed} messages)");
    }

    // Same one-time shape as the block above, for the Message-ID index.
    backfill_message_ids(&store, &local_store, &*backend, sync_limit, &shutdown).await;

    // From here on the syncer only owns the slow body prefetch (capped at
    // `sync_limit` — the body-prefetch depth). Folder / new-mail refresh is
    // driven by the event bus + `event_handler`.
    prefetch_loop(
        &store,
        &local_store,
        &*backend,
        sync_limit,
        shutdown.clone(),
    )
    .await;
    info!("Mail syncer shutting down");
}

/// Marker for the one-time Message-ID backfill (see `backfill_message_ids`).
const MESSAGE_ID_BACKFILL_MARKER: &str = "message_ids_backfilled_v1";

/// Record the `Message-ID` of mail that was already cached before the index
/// existed.
///
/// `prefetch_details` indexes every mail it fetches, but it skips anything
/// already complete on disk — so on an existing install the index starts
/// empty and stays empty, and a reply to any mail the user already has cannot
/// be threaded. The id is not recoverable locally: the cached `.eml` carries
/// the id this bridge mints for IMAP, not the one the sender set. Only
/// `MailDetails.headers` holds the original, so this pass re-fetches details
/// for the cached mails it has not resolved yet.
///
/// Runs once, inline, after the startup sync has already opened the IMAP and
/// SMTP listeners. It costs one request per unresolved mail, bounded by the
/// same body-prefetch window the rest of the syncer uses, and it only delays
/// body prefetch, never mail delivery.
pub(crate) async fn backfill_message_ids(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    body_prefetch_limit: usize,
    shutdown: &watch::Receiver<bool>,
) {
    if local_store.get_meta(MESSAGE_ID_BACKFILL_MARKER).is_some() {
        return;
    }
    let known = local_store.indexed_element_ids();
    let (mut found, mut fetched, mut all_ok) = (0usize, 0usize, true);
    info!("Backfilling the Message-ID index from cached messages\u{2026}");
    for folder in store.list_folders().await {
        if *shutdown.borrow() {
            return;
        }
        // The same newest-first window the body prefetch covers.
        let batch = prefetch_window(store.get_folder(&folder.id).await, body_prefetch_limit);
        for stored in &batch {
            if *shutdown.borrow() {
                return;
            }
            let mail = &stored.mail;
            let Some(id) = &mail._id else { continue };
            let eid = id.element_id.to_string();
            // Only mail cached complete: prefetch indexes the rest when it
            // downloads them, so fetching them here would fetch them twice.
            let cached = stored.body_loaded || local_store.has_eml(&eid);
            if !cached || known.contains(&eid) {
                continue;
            }
            tokio::time::sleep(INTER_REQUEST_DELAY).await;
            fetched += 1;
            let details = match retry(|| backend.load_mail_details(mail)).await {
                Ok(Some(details)) => details,
                // A mail with no details is normal — `prefetch_details`
                // caches those too. There is no header block to read, so
                // skip it without holding the marker back.
                Ok(None) => continue,
                // A failed fetch is different: retry it on the next start.
                Err(_) => {
                    all_ok = false;
                    continue;
                }
            };
            // Mail this account sent has no stored header block, so `None` is
            // an ordinary outcome here. It must not hold the marker back, or
            // the pass would repeat in full on every start.
            let Some(message_id) = header_message_id(&details) else {
                continue;
            };
            if let Err(error) = local_store.remember_message_id(&message_id, &eid) {
                warn!("Message-ID backfill could not record {eid}: {error}");
                all_ok = false;
            } else {
                found += 1;
            }
        }
    }
    // Only mark done if nothing errored, so a partial run retries next boot.
    if all_ok {
        if let Err(error) = local_store.set_meta(MESSAGE_ID_BACKFILL_MARKER, "1") {
            warn!("Could not persist Message-ID backfill marker: {error}");
        }
    }
    info!(
        "Message-ID backfill complete ({found} recorded from {fetched} fetched, {} indexed in all)",
        local_store.message_id_count()
    );
}

/// Event-driven background prefetch. Wakes whenever the `MailStore`'s
/// generation counter changes (a new mail arrived, a sync finished, …) and
/// catches up any folder that still has bodies missing. When the store is
/// quiet — every Mail has its `.eml` cached, no folder mutations in flight —
/// the loop sleeps indefinitely on the watch channel; no timer-driven
/// polling.
async fn prefetch_loop(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    body_prefetch_limit: usize,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut store_watch = store.subscribe();
    // Retry state survives store updates, but not a restart. Unknown or
    // transient failures back off to one hour; contract failures start there.
    let mut attachment_retry_history: HashMap<String, AttachmentRetry> = HashMap::new();
    loop {
        if *shutdown.borrow() {
            return;
        }
        for folder in store.list_folders().await {
            if *shutdown.borrow() {
                return;
            }
            prefetch_details(
                store,
                local_store,
                backend,
                &folder,
                body_prefetch_limit,
                &mut attachment_retry_history,
            )
            .await;
        }

        // If any attachment retry is still in flight (throttle is set) we
        // must wake up after the throttle window even if nothing else
        // touches the store — otherwise the retry loop relies on another
        // mail arriving to be re-triggered.
        let next_tick = next_attachment_retry(&attachment_retry_history, Instant::now());
        tokio::select! {
            _ = store_watch.changed() => {}
            _ = shutdown.changed() => return,
            _ = async {
                match next_tick {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
}

const ATTACHMENT_RETRY_MIN: Duration = Duration::from_secs(60);
const ATTACHMENT_RETRY_MAX: Duration = Duration::from_secs(3600);

pub(crate) struct AttachmentRetry {
    failures: u32,
    next_attempt: Instant,
}

impl AttachmentRetry {
    fn after_failure(previous: Option<&Self>, retryable: bool, now: Instant) -> Self {
        let failures = previous.map_or(1, |previous| previous.failures.saturating_add(1));
        let delay = if retryable {
            (ATTACHMENT_RETRY_MIN * (1 << failures.saturating_sub(1).min(6)))
                .min(ATTACHMENT_RETRY_MAX)
        } else {
            ATTACHMENT_RETRY_MAX
        };
        Self {
            failures,
            next_attempt: now + delay,
        }
    }
}

fn next_attachment_retry(
    history: &HashMap<String, AttachmentRetry>,
    now: Instant,
) -> Option<Duration> {
    history
        .values()
        .filter_map(|retry| retry.next_attempt.checked_duration_since(now))
        .filter(|delay| !delay.is_zero())
        .min()
}

pub(crate) async fn load_cached_folder(
    store: &MailStore,
    local_store: &Arc<LocalStore>,
    folder: &FolderInfo,
) -> Result<usize, String> {
    // Decoding a cached folder means deserializing every metadata row and, for
    // each mail, reading and decrypting its `.eml.enc` body (AES-CBC + an
    // HMAC-SHA256 verification). For a large folder that is seconds of pure CPU
    // with no `.await` in between. Run inline on a tokio worker it would keep
    // that worker (and the IO driver it owns) busy for the whole loop, which
    // stalls the IMAP/SMTP accept loops until the folder finishes loading. So
    // do the decode on the blocking pool and only touch the async store once
    // the `Vec` is built.
    let ls = local_store.clone();
    let folder_id = folder.id.clone();
    type Loaded = (Vec<StoredMail>, u32);
    let loaded = tokio::task::spawn_blocking(move || -> Result<Loaded, String> {
        let metas = ls
            .load_folder_metadata(&folder_id)
            .map_err(|e| format!("{e}"))?;
        let uid_next = persisted_uid_next(&ls, &folder_id);

        let mut stored_mails = Vec::with_capacity(metas.len());
        for meta in &metas {
            let mail: Mail = serde_json::from_str(&meta.mail_json)
                .map_err(|e| format!("Bad cached mail {}: {e}", meta.element_id))?;

            // The `.eml` file on disk is the source of truth for "body
            // available" and may exist even when the metadata row says
            // otherwise (a schema migration drops the `mails` table but keeps
            // the encrypted `.eml.enc` files, so `has_details` is reset to 0 on
            // first boot after the migration). Self-heal the row when we find
            // an orphaned body. The body content itself is NOT loaded here:
            // decrypting every cached body at boot pinned the whole mailbox in
            // memory; bodies are pulled into the bounded cache on first use.
            let body_loaded = ls.has_eml(&meta.element_id);
            if body_loaded && !meta.has_details {
                if let Err(e) = ls.mark_has_details(&meta.element_id) {
                    warn!("Failed to heal has_details for {}: {e}", meta.element_id);
                }
            }

            stored_mails.push(StoredMail {
                mail,
                body_loaded,
                uid: meta.uid as u32,
                attachments_pending: false,
            });
        }
        Ok((stored_mails, uid_next))
    })
    .await
    .map_err(|e| format!("cache load task failed: {e}"))??;

    let (stored_mails, uid_next) = loaded;
    let count = stored_mails.len();
    store
        .set_folder_with_uid_next(&folder.id, stored_mails, uid_next)
        .await;
    Ok(count)
}

/// Make `folders` the list IMAP clients see. Each folder's `UIDNEXT` is taken
/// from the disk cache first: a client may ask for a folder's status before
/// its mails are loaded, or after their load failed.
pub(crate) async fn publish_folder_list(
    store: &MailStore,
    local_store: &LocalStore,
    folders: Vec<FolderInfo>,
) {
    for folder in &folders {
        let uid_next = persisted_uid_next(local_store, &folder.id);
        store.raise_uid_next(&folder.id, uid_next).await;
    }
    store.set_folder_list(folders).await;
}

/// The folder's UID counter on disk, for `UIDNEXT`. A failed read falls back
/// to 1: the folder's own mails then set the floor.
fn persisted_uid_next(local_store: &LocalStore, folder_id: &str) -> u32 {
    local_store.folder_next_uid(folder_id).unwrap_or_else(|e| {
        warn!("Failed to read the UID counter of folder {folder_id}: {e}");
        1
    })
}

/// Sync a folder's full mail-list **metadata** (subject / sender / date /
/// flags) — every message, not a `sync_limit`-capped slice. This is what
/// makes the whole mailbox visible over IMAP; message *bodies* are fetched
/// separately and lazily (see [`prefetch_details`] + on-demand FETCH).
async fn sync_folder_metadata(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    folder: &FolderInfo,
) -> Result<Listing<String>, String> {
    let Listing {
        items: new_mails,
        complete,
        unreadable,
    } = retry(|| backend.mails_for_sync(folder)).await?;

    let existing = store.get_folder(&folder.id).await;
    let mut existing_map: HashMap<String, StoredMail> = existing
        .into_iter()
        .filter_map(|m| {
            let eid = m.mail._id.as_ref()?.element_id.to_string();
            Some((eid, m))
        })
        .collect();

    // Allocate stable UIDs for mails we haven't seen before. `new_mails` is
    // newest-first; reverse the new ones so the oldest gets the lowest UID.
    let new_element_ids: Vec<String> = new_mails
        .iter()
        .rev()
        .filter_map(|m| m._id.as_ref().map(|id| id.element_id.to_string()))
        .filter(|eid| !existing_map.contains_key(eid))
        .collect();
    let new_uids = if new_element_ids.is_empty() {
        std::collections::HashMap::new()
    } else {
        let refs: Vec<&str> = new_element_ids.iter().map(|s| s.as_str()).collect();
        local_store
            .allocate_folder_uids(&folder.id, &refs)
            .map_err(|e| e.to_string())?
    };

    let mut updated = Vec::with_capacity(new_mails.len());
    let mut metas_to_upsert = Vec::with_capacity(new_mails.len());

    for mail in &new_mails {
        let elem_id = mail._id.as_ref().map(|id| id.element_id.to_string());
        let uid = elem_id
            .as_ref()
            .and_then(|id| {
                existing_map
                    .get(id)
                    .map(|m| m.uid)
                    .or_else(|| new_uids.get(id).copied())
            })
            .unwrap_or(0);

        if let Some(existing) = elem_id.as_ref().and_then(|id| existing_map.get(id)) {
            updated.push(StoredMail {
                mail: mail.clone(),
                body_loaded: existing.body_loaded,
                uid,
                attachments_pending: existing.attachments_pending,
            });
        } else {
            // New mail, body not fetched yet — the IMAP layer fetches it on
            // demand the first time a client opens it.
            updated.push(StoredMail {
                mail: mail.clone(),
                body_loaded: false,
                uid,
                attachments_pending: false,
            });
        }

        metas_to_upsert.push(mail_to_metadata(mail, &folder.id, uid));
    }

    local_store
        .upsert_mail_metadata_batch(&metas_to_upsert)
        .map_err(|e| e.to_string())?;
    if !complete {
        for meta in &metas_to_upsert {
            existing_map.remove(&meta.element_id);
        }
        updated.extend(existing_map.into_values());
        updated.sort_by_key(|m| m.uid);
    }
    store.set_folder(&folder.id, updated).await;
    Ok(Listing {
        items: metas_to_upsert.into_iter().map(|m| m.element_id).collect(),
        complete,
        unreadable,
    })
}

/// Event-bus fallback refreshes just one folder. Startup defers pruning
/// until it knows whether another folder contains a moved mail.
/// The cursor may only advance past a complete listing.
pub(crate) async fn sync_folder(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    folder: &FolderInfo,
) -> Result<Listing<String>, String> {
    let listing = sync_folder_metadata(store, local_store, backend, folder).await?;
    if !listing.complete {
        warn!("Partial folder refresh, keeping unlisted cached mail");
        return Ok(listing);
    }
    let current_ids: Vec<_> = listing.items.iter().map(String::as_str).collect();
    match local_store.delete_mails_not_in(&folder.id, &current_ids) {
        Ok(deleted) => {
            for eid in &deleted {
                if let Err(e) = local_store.delete_eml(eid) {
                    warn!("Failed to delete cached eml {}: {}", eid, e);
                }
                if let Err(e) = local_store.unindex_body(eid) {
                    warn!("Failed to unindex body {}: {}", eid, e);
                }
            }
            if !deleted.is_empty() {
                debug!(
                    "Removed {} deleted mails from {} cache",
                    deleted.len(),
                    folder.imap_path
                );
            }
        }
        Err(e) => warn!(
            "Failed to clean up deleted mails for {}: {}",
            folder.imap_path, e
        ),
    }

    Ok(listing)
}

/// The mails `prefetch_details` covers: the newest `limit` of a folder, or all
/// of them when `limit` is 0.
///
/// Sorted here rather than trusting the folder's order: a folder is loaded
/// newest first, but mail that arrives later is appended by
/// `upsert_mail_in_folder`, so in a folder larger than the window new mail
/// would stay outside it until the bridge restarts, its body neither cached
/// nor indexed for search.
fn prefetch_window(mut mails: Vec<StoredMail>, limit: usize) -> Vec<StoredMail> {
    mails.sort_by_key(|m| std::cmp::Reverse(m.mail.receivedDate.as_millis()));
    if limit != 0 {
        mails.truncate(limit);
    }
    mails
}

/// Remember a received mail's Message-ID, so a later reply to it can be
/// threaded (see `MessageIdIndex`). Called wherever details arrive: body
/// prefetch, on-demand IMAP FETCH and the event handler.
pub(crate) fn index_message_id(local_store: &LocalStore, element_id: &str, details: &MailDetails) {
    if let Some(message_id) = header_message_id(details) {
        if let Err(error) = local_store.remember_message_id(&message_id, element_id) {
            warn!("Failed to index message id for {element_id}: {error}");
        }
    }
}

/// All three sources of complete messages must index the body immediately.
/// Once the file exists, prefetch skips it. Use the original text so we
/// never need to decode the MIME envelope or scan attachment data.
pub(crate) fn persist_body(
    local_store: &LocalStore,
    eid: &str,
    rfc: &str,
    details: Option<&MailDetails>,
) {
    if let Err(error) = local_store.write_eml(eid, rfc) {
        warn!("Failed to persist complete message: {error}");
    } else if let Err(error) = local_store.mark_has_details(eid) {
        warn!("Failed to mark complete message: {error}");
    }
    if let Some(details) = details {
        let html = details
            .body
            .compressedText
            .as_deref()
            .or(details.body.text.as_deref())
            .unwrap_or("");
        if let Err(error) = local_store.index_body(eid, &strip_html(html)) {
            warn!("Failed to index complete message: {error}");
        }
    }
}

pub(crate) async fn prefetch_details(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    folder: &FolderInfo,
    body_prefetch_limit: usize,
    attachment_retry_history: &mut HashMap<String, AttachmentRetry>,
) {
    let window = prefetch_window(store.get_folder(&folder.id).await, body_prefetch_limit);
    for stored in &window {
        let mail = &stored.mail;
        let Some(id) = &mail._id else { continue };
        let eid = id.element_id.to_string();
        if stored.body_loaded || local_store.has_eml(&eid) {
            attachment_retry_history.remove(&eid);
            continue;
        }
        if attachment_retry_history
            .get(&eid)
            .is_some_and(|last| Instant::now() < last.next_attempt)
        {
            continue;
        }
        tokio::time::sleep(INTER_REQUEST_DELAY).await;
        // Re-read the mail before each attempt: the window is a snapshot, and
        // a draft sent meanwhile has moved to Sent with its details replaced,
        // so its stale draft reference would only answer Not Found.
        let loaded = retry(|| async {
            match store.mail_in_folder(&folder.id, &eid).await {
                Some(current) => backend
                    .load_mail_details(&current.mail)
                    .await
                    .map(|details| Some((current.mail, details))),
                None => Ok(None),
            }
        })
        .await;
        let (mail, details) = match loaded {
            Ok(Some(loaded)) => loaded,
            // It left this folder; its new folder's pass renders it.
            Ok(None) => continue,
            Err(_) => {
                warn!("Failed to prefetch message details");
                let retry = AttachmentRetry::after_failure(
                    attachment_retry_history.get(&eid),
                    true,
                    Instant::now(),
                );
                attachment_retry_history.insert(eid, retry);
                continue;
            }
        };
        let mail = &mail;
        let attachments = match backend.load_attachments(mail).await {
            Ok(attachments) => attachments,
            Err(error) => {
                let retry = AttachmentRetry::after_failure(
                    attachment_retry_history.get(&eid),
                    is_transient_attachment_error(&error),
                    Instant::now(),
                );
                attachment_retry_history.insert(eid, retry);
                warn!("Message remains unavailable: {error}");
                continue;
            }
        };
        let refs: Vec<(&TutanotaFile, &[u8])> =
            attachments.iter().map(|(f, d)| (f, d.as_slice())).collect();
        let rfc = mail_to_rfc2822(mail, details.as_ref(), &refs);
        // Only complete messages become final cache entries, including mails without a body reference.
        persist_body(local_store, &eid, &rfc, details.as_ref());
        if let Some(details) = &details {
            index_message_id(local_store, &eid, details);
        }
        store
            .update_complete_mail(&folder.id, &eid, details, rfc)
            .await;
        attachment_retry_history.remove(&eid);
    }
}

fn is_transient_attachment_error(error: &tutabridge_tuta::mail::AttachmentError) -> bool {
    use tutabridge_tuta::mail::AttachmentError;
    use tutasdk::{rest_error::HttpError, ApiCallError};
    match error {
        AttachmentError::Contract(_) => false,
        AttachmentError::Indeterminate(_) => true,
        AttachmentError::Transport(ApiCallError::RestClient { .. }) => true,
        AttachmentError::Transport(ApiCallError::ServerResponseError { source }) => matches!(
            source,
            HttpError::ConnectionError
                | HttpError::RequestTimeoutError
                | HttpError::TooManyRequestsError { .. }
                | HttpError::InternalServerError
                | HttpError::BadGatewayError
                | HttpError::ServiceUnavailableError { .. }
        ),
        AttachmentError::Transport(ApiCallError::InternalSdkError { .. }) => true,
    }
}

async fn retry<F, Fut, T>(mut f: F) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let mut delay = Duration::from_secs(1);
    for attempt in 0..=MAX_RETRIES {
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) if attempt < MAX_RETRIES => {
                warn!(
                    "Attempt {} failed: {}, retrying in {:?}",
                    attempt + 1,
                    e,
                    delay
                );
                tokio::time::sleep(delay).await;
                delay = backoff(delay);
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

pub(crate) fn mail_to_metadata(mail: &Mail, folder_id: &str, uid: u32) -> MailMetadata {
    let (list_id, element_id) = mail
        ._id
        .as_ref()
        .map(|id| (id.list_id.to_string(), id.element_id.to_string()))
        .unwrap_or_default();

    let mail_json = serde_json::to_string(mail).unwrap_or_default();

    MailMetadata {
        list_id,
        element_id,
        folder_id: folder_id.to_string(),
        subject: mail.subject.clone(),
        sender_name: mail.sender.name.clone(),
        sender_address: mail.sender.address.clone(),
        received_date_ms: mail.receivedDate.as_millis() as i64,
        unread: mail.unread,
        has_details: false,
        uid: uid as i64,
        mail_json,
    }
}

fn backoff(current: Duration) -> Duration {
    let next = if current.is_zero() {
        Duration::from_secs(1)
    } else {
        current * 2
    };
    next.min(Duration::from_secs(120))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tutasdk::date::DateTime;
    use tutasdk::entities::generated::tutanota::MailAddress;
    use tutasdk::{GeneratedId, IdTupleGenerated};

    fn id(s: &str) -> GeneratedId {
        GeneratedId(s.to_string())
    }

    /// Minimal `Mail` fixture for `MailStore` tests. Only the `_id` and a
    /// couple of metadata fields are read by the helpers under test; the rest
    /// is filled with defaults.
    fn make_mail(list: &str, element: &str, subject: &str, unread: bool) -> Mail {
        Mail {
            _id: Some(IdTupleGenerated::new(id(list), id(element))),
            _permissions: id("perm"),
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
            conversationEntry: IdTupleGenerated::new(id("conv_list"), id("conv_elem")),
            firstRecipient: None,
            mailDetails: None,
            mailDetailsDraft: None,
            bucketKey: None,
            sets: vec![],
            clientSpamClassifierResult: None,
            _errors: Default::default(),
        }
    }

    fn stored(mail: Mail, uid: u32) -> StoredMail {
        StoredMail {
            mail,
            body_loaded: false,
            uid,
            attachments_pending: false,
        }
    }

    #[tokio::test]
    async fn body_updates_wake_details_watchers_not_list_watchers() {
        use tutasdk::entities::generated::tutanota::{Body, Recipients};
        let details = MailDetails {
            _id: None,
            sentDate: DateTime::from_millis(0),
            authStatus: 0,
            replyTos: vec![],
            recipients: Recipients {
                _id: None,
                toRecipients: vec![],
                ccRecipients: vec![],
                bccRecipients: vec![],
            },
            headers: None,
            body: Body {
                _id: None,
                text: Some("hi".into()),
                compressedText: None,
                _errors: Default::default(),
            },
        };

        let store = MailStore::new();
        store
            .set_folder("f", vec![stored(make_mail("l", "e1", "s", false), 1)])
            .await;
        let mut list_watch = store.subscribe();
        let mut details_watch = store.subscribe_details();
        list_watch.borrow_and_update();
        details_watch.borrow_and_update();

        // A body landing must signal stats watchers without waking the list
        // watchers every idle IMAP session sleeps on (the clone storm).
        store
            .update_complete_mail("f", "e1", Some(details), "body".into())
            .await;
        assert!(
            !list_watch.has_changed().unwrap(),
            "body-only update must not wake list watchers"
        );
        assert!(
            details_watch.has_changed().unwrap(),
            "body-only update must wake details watchers"
        );

        // A membership change still wakes the list watchers.
        store
            .set_folder("f", vec![stored(make_mail("l", "e2", "s2", true), 2)])
            .await;
        assert!(list_watch.has_changed().unwrap());
    }

    #[test]
    fn attachment_retry_backoff_is_bounded_and_ignores_expired_deadlines() {
        let now = Instant::now();
        let mut previous = None;
        for expected in [60, 120, 240, 480, 960, 1920, 3600, 3600] {
            let retry = AttachmentRetry::after_failure(previous.as_ref(), true, now);
            assert_eq!(
                retry.next_attempt.duration_since(now),
                Duration::from_secs(expected)
            );
            previous = Some(retry);
        }
        let permanent = AttachmentRetry::after_failure(None, false, now);
        assert_eq!(
            permanent.next_attempt.duration_since(now),
            ATTACHMENT_RETRY_MAX
        );
        let mut history = HashMap::from([("failed".into(), permanent)]);
        assert_eq!(
            next_attachment_retry(&history, now),
            Some(ATTACHMENT_RETRY_MAX)
        );
        assert_eq!(
            next_attachment_retry(&history, now + ATTACHMENT_RETRY_MAX),
            None
        );
        history.insert(
            "recoverable".into(),
            AttachmentRetry::after_failure(None, true, now),
        );
        assert_eq!(
            next_attachment_retry(&history, now),
            Some(ATTACHMENT_RETRY_MIN)
        );
    }

    #[test]
    fn body_fetch_cooldown_blocks_then_expires() {
        let store = MailStore::new();
        assert!(!store.body_fetch_on_cooldown("mail-a"));
        store.mark_body_fetch_failed("mail-a");
        assert!(store.body_fetch_on_cooldown("mail-a"));
        // A different mail is unaffected.
        assert!(!store.body_fetch_on_cooldown("mail-b"));
        // An elapsed entry is treated as expired and dropped lazily.
        crate::util::lock_recover(&store.body_fetch_cooldown).insert(
            "mail-a".to_string(),
            Instant::now() - Duration::from_secs(1),
        );
        assert!(!store.body_fetch_on_cooldown("mail-a"));
    }

    #[tokio::test]
    async fn refresh_mail_in_place_updates_metadata_in_every_folder() {
        let store = MailStore::new();
        // Same mail referenced in two folders (Tuta's model allows this via
        // MailSet membership). Both rows must be updated when the entity
        // changes — e.g. an "unread" toggle from the webmail.
        let m_a = make_mail("L1", "M1", "Hello", true);
        let m_b = m_a.clone();
        store.set_folder("folderA", vec![stored(m_a, 7)]).await;
        store.set_folder("folderB", vec![stored(m_b, 12)]).await;

        let mut updated = make_mail("L1", "M1", "Hello [updated]", false);
        // also tweak subject to verify the whole entity is swapped in.
        updated.subject = "Hello [updated]".into();
        store.refresh_mail_in_place(&updated).await;

        let a = store.get_folder("folderA").await;
        let b = store.get_folder("folderB").await;
        assert_eq!(a[0].mail.subject, "Hello [updated]");
        assert!(!a[0].mail.unread);
        assert_eq!(
            a[0].uid, 7,
            "UID is per-folder state, must survive a refresh"
        );
        assert_eq!(b[0].mail.subject, "Hello [updated]");
        assert_eq!(b[0].uid, 12);
    }

    #[tokio::test]
    async fn refresh_mail_in_place_no_match_is_noop() {
        let store = MailStore::new();
        store
            .set_folder("folderA", vec![stored(make_mail("L1", "M1", "S", true), 1)])
            .await;
        let stranger = make_mail("L1", "OTHER", "X", false);
        store.refresh_mail_in_place(&stranger).await;
        let a = store.get_folder("folderA").await;
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].mail.subject, "S"); // unchanged
    }

    #[tokio::test]
    async fn remove_mail_everywhere_drops_from_all_folders() {
        let store = MailStore::new();
        store
            .set_folder(
                "folderA",
                vec![
                    stored(make_mail("L1", "keep", "k", true), 1),
                    stored(make_mail("L1", "gone", "g", true), 2),
                ],
            )
            .await;
        store
            .set_folder(
                "folderB",
                vec![stored(make_mail("L1", "gone", "g", true), 5)],
            )
            .await;
        store.remove_mail_everywhere("gone").await;

        let a = store.get_folder("folderA").await;
        let b = store.get_folder("folderB").await;
        assert_eq!(a.len(), 1);
        assert_eq!(
            a[0].mail._id.as_ref().unwrap().element_id.to_string(),
            "keep"
        );
        assert!(b.is_empty());
    }

    #[tokio::test]
    async fn remove_mail_everywhere_unknown_id_is_noop() {
        let store = MailStore::new();
        store
            .set_folder("folderA", vec![stored(make_mail("L1", "M1", "s", true), 1)])
            .await;
        store.remove_mail_everywhere("unknown").await;
        assert_eq!(store.get_folder("folderA").await.len(), 1);
    }

    #[tokio::test]
    async fn find_mail_anywhere_returns_first_match() {
        let store = MailStore::new();
        store
            .set_folder("A", vec![stored(make_mail("L1", "shared", "x", true), 7)])
            .await;
        store
            .set_folder("B", vec![stored(make_mail("L1", "shared", "x", true), 11)])
            .await;
        let found = store.find_mail_anywhere("shared").await.expect("must find");
        assert!(found.0 == "A" || found.0 == "B");
        assert_eq!(
            found.1.mail._id.as_ref().unwrap().element_id.to_string(),
            "shared"
        );
        assert!(store.find_mail_anywhere("missing").await.is_none());
    }

    #[tokio::test]
    async fn is_mail_anywhere_reflects_presence() {
        let store = MailStore::new();
        store
            .set_folder("A", vec![stored(make_mail("L1", "e1", "s", true), 1)])
            .await;
        assert!(store.is_mail_anywhere("e1").await);
        assert!(!store.is_mail_anywhere("e2").await);
    }

    #[tokio::test]
    async fn remove_mail_from_folder_only_touches_that_folder() {
        let store = MailStore::new();
        store
            .set_folder(
                "A",
                vec![
                    stored(make_mail("L1", "k", "keep", true), 1),
                    stored(make_mail("L1", "g", "gone", true), 2),
                ],
            )
            .await;
        store
            .set_folder("B", vec![stored(make_mail("L1", "g", "gone", true), 5)])
            .await;

        let removed = store.remove_mail_from_folder("A", "g").await;
        assert!(removed);
        assert_eq!(store.get_folder("A").await.len(), 1);
        // B still has the mail — `remove_mail_from_folder` is scoped.
        assert_eq!(store.get_folder("B").await.len(), 1);
        // Idempotent: re-removing the same mail from A is a no-op.
        assert!(!store.remove_mail_from_folder("A", "g").await);
    }

    #[tokio::test]
    async fn upsert_mail_in_folder_replaces_existing_by_element_id() {
        let store = MailStore::new();
        store
            .set_folder("A", vec![stored(make_mail("L1", "e1", "old", true), 4)])
            .await;
        store
            .upsert_mail_in_folder("A", stored(make_mail("L1", "e1", "new", false), 4))
            .await;
        let mails = store.get_folder("A").await;
        // Same element_id → replaced in place, no duplicate.
        assert_eq!(mails.len(), 1);
        assert_eq!(mails[0].mail.subject, "new");
        assert!(!mails[0].mail.unread);
    }

    #[tokio::test]
    async fn upsert_mail_in_folder_appends_when_new() {
        let store = MailStore::new();
        store
            .set_folder("A", vec![stored(make_mail("L1", "e1", "one", true), 1)])
            .await;
        store
            .upsert_mail_in_folder("A", stored(make_mail("L1", "e2", "two", true), 2))
            .await;
        assert_eq!(store.get_folder("A").await.len(), 2);
    }

    fn received_at(element: &str, received_ms: u64, uid: u32) -> StoredMail {
        let mut mail = make_mail("L1", element, element, true);
        mail.receivedDate = DateTime::from_millis(received_ms);
        stored(mail, uid)
    }

    fn element_ids(mails: &[StoredMail]) -> Vec<String> {
        mails
            .iter()
            .map(|m| m.mail._id.as_ref().unwrap().element_id.to_string())
            .collect()
    }

    #[tokio::test]
    async fn prefetch_window_covers_mail_that_arrives_after_the_load() {
        let store = MailStore::new();
        // Loaded newest first, as at startup.
        store
            .set_folder(
                "A",
                vec![
                    received_at("e3", 3_000, 3),
                    received_at("e2", 2_000, 2),
                    received_at("e1", 1_000, 1),
                ],
            )
            .await;
        // Newer than everything, and appended.
        store
            .upsert_mail_in_folder("A", received_at("e4", 4_000, 4))
            .await;

        let window = prefetch_window(store.get_folder("A").await, 2);
        assert_eq!(element_ids(&window), ["e4", "e3"]);
    }

    #[test]
    fn prefetch_window_without_a_limit_keeps_every_mail() {
        let folder = vec![
            received_at("e2", 2_000, 2),
            received_at("e1", 1_000, 1),
            received_at("e3", 3_000, 3),
        ];
        let window = prefetch_window(folder, 0);
        assert_eq!(element_ids(&window), ["e3", "e2", "e1"]);
    }

    #[tokio::test]
    async fn prune_unknown_folders_drops_disappeared_ones() {
        let store = MailStore::new();
        store
            .set_folder("keep", vec![stored(make_mail("L1", "M1", "k", true), 1)])
            .await;
        store
            .set_folder("gone", vec![stored(make_mail("L1", "M2", "g", true), 2)])
            .await;
        let known: std::collections::HashSet<String> = ["keep".to_string()].into_iter().collect();
        let removed = store.prune_unknown_folders(&known).await;
        assert_eq!(removed, vec!["gone".to_string()]);
        assert_eq!(store.get_folder("keep").await.len(), 1);
        assert!(store.get_folder("gone").await.is_empty());
    }

    #[tokio::test]
    async fn uid_next_is_one_until_a_folder_holds_something() {
        let store = MailStore::new();
        assert_eq!(store.folder_with_uid_next("unknown").await.1, 1);
        store.set_folder("A", vec![]).await;
        assert_eq!(store.folder_with_uid_next("A").await.1, 1);
        // A mail whose UID could not be allocated carries 0.
        store
            .set_folder("A", vec![stored(make_mail("L1", "e0", "s", true), 0)])
            .await;
        assert_eq!(store.folder_with_uid_next("A").await.1, 1);
    }

    #[tokio::test]
    async fn uid_next_follows_arrivals_and_never_goes_back() {
        let store = MailStore::new();
        store
            .set_folder(
                "A",
                vec![
                    stored(make_mail("L1", "e1", "one", true), 1),
                    stored(make_mail("L1", "e7", "seven", true), 7),
                ],
            )
            .await;
        assert_eq!(store.folder_with_uid_next("A").await.1, 8);

        store
            .upsert_mail_in_folder("A", stored(make_mail("L1", "e9", "nine", true), 9))
            .await;
        let (mails, uid_next) = store.folder_with_uid_next("A").await;
        assert_eq!((mails.len(), uid_next), (3, 10));

        // The highest-UID mail leaves, by each of the three ways out.
        assert!(store.remove_mail_from_folder("A", "e9").await);
        assert_eq!(store.folder_with_uid_next("A").await.1, 10);
        store.remove_mail_everywhere("e7").await;
        assert_eq!(store.folder_with_uid_next("A").await.1, 10);
        store.set_folder("A", vec![]).await;
        assert_eq!(store.folder_with_uid_next("A").await.1, 10);

        // Other folders keep their own count.
        store
            .upsert_mail_in_folder("B", stored(make_mail("L1", "b1", "b", true), 1))
            .await;
        assert_eq!(store.folder_with_uid_next("B").await.1, 2);
    }

    #[tokio::test]
    async fn a_listed_folder_announces_its_disk_counter_before_it_is_loaded() {
        use crypto_primitives::{aes::Aes256Key, key::GenericAesKey};
        let dir = std::env::temp_dir().join(format!("tb_listed_{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[5; 32]).unwrap());
        let local = LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap();
        local
            .allocate_folder_uids("A", &["e1", "e2", "e3"])
            .unwrap();
        let folder = |id: &str| FolderInfo {
            id: id.to_string(),
            list_id: "folders".to_string(),
            entries_list_id: format!("{id}_entries"),
            kind: tutabridge_tuta::folder_system::MailSetKind::Custom,
            imap_path: id.to_string(),
            special_use: None,
        };

        let store = MailStore::new();
        publish_folder_list(&store, &local, vec![folder("A"), folder("B")]).await;
        // Listed, mails not loaded yet (or their load failed).
        let (mails, uid_next) = store.folder_with_uid_next("A").await;
        assert_eq!((mails.len(), uid_next), (0, 4));
        assert_eq!(store.folder_with_uid_next("B").await.1, 1);
        assert_eq!(store.list_folders().await.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uid_next_takes_the_disk_counter_over_the_mails_held() {
        let store = MailStore::new();
        let mails = vec![stored(make_mail("L1", "e1", "one", true), 1)];
        // UIDs 2 and 3 were handed out, then their mails deleted.
        store.set_folder_with_uid_next("A", mails.clone(), 4).await;
        assert_eq!(store.folder_with_uid_next("A").await.1, 4);
        // A counter behind the mails never wins.
        store.set_folder_with_uid_next("B", mails, 1).await;
        assert_eq!(store.folder_with_uid_next("B").await.1, 2);
        let top = vec![stored(make_mail("L1", "max", "max", true), u32::MAX)];
        store.set_folder_with_uid_next("C", top, 1).await;
        assert_eq!(store.folder_with_uid_next("C").await.1, u32::MAX);
    }
}
