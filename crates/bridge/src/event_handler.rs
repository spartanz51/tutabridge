//! Realtime event-bus handler.
//!
//! Consumes [`EventBusMessage`] batches emitted by the SDK's WebSocket
//! `EventBusClient` and applies them to `MailStore` (in-memory) and
//! `LocalStore` (encrypted SQLite + `.eml` files).
//!
//! The hot path — `MailSetEntry` CREATE/DELETE — is handled **without**
//! re-listing the affected folder over REST: a `MailSetEntry`'s element id
//! is a Tuta-defined encoding of `(receivedDate, mail_element_id)`, so we
//! recover the mail id directly via `tutabridge_tuta::mail_set_entry_id::deconstruct`
//! and either move the already-decrypted Mail between folders in memory
//! (when it's a MOVE between two cached folders) or ask the backend for
//! the single Mail (`load_mail`) when it is a brand-new arrival. The full
//! `sync_folder` only runs as a safety-net fallback (decode failure,
//! unknown folder, `load_mail` error).
//!
//! Hold a group's cursor while retrying failed reads. After several hours,
//! schedule a full sync on restart and keep retrying without holding the cursor.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use log::{debug, info, warn};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tutabridge_tuta::event_bus::{
    EntityUpdateBatch, EntityUpdateEvent, EventBusMessage, Operation,
};
use tutabridge_tuta::folder_system::MailSetKind;
use tutabridge_tuta::mail_set_entry_id;
use tutasdk::CustomId;

use crate::store::LocalStore;
use crate::sync::{sync_folder, MailStore, StoredMail};
use crate::tuta::{FolderInfo, MailBackend};

/// Application tag for Tuta's mail-side entities.
const TUTANOTA_APP: &str = "tutanota";
/// `Mail` entity (see `tuta-sdk/.../entities/generated/tutanota.rs`,
/// `impl Entity for Mail`).
const MAIL_TYPE_ID: i64 = 97;
/// `MailSetEntry` entity — placement of a mail inside a folder/MailSet.
const MAIL_SET_ENTRY_TYPE_ID: i64 = 1450;
/// `MailSet` entity — a folder or label, created, renamed or deleted by
/// mutating MailSet entries.
const MAIL_SET_TYPE_ID: i64 = 429;

const FIRST_RETRY: Duration = Duration::from_secs(5);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(15 * 60);
// Eight doubling delays (5s through 640s), then eleven at 15 min: just over 3h.
const MAX_RETRIES: usize = 19;
const BACKGROUND_RETRY: Duration = Duration::from_secs(30 * 60);

// Keep only the reads we need. Reapplying old inline events could undo a
// newer move, deletion or flag change that arrived during backoff.
#[derive(Default)]
struct Repairs {
    refresh_list: bool,
    /// Folders to list again. When unreadable mails are all that is missing
    /// from one, they are named: it is worth a listing once one can be read.
    folders: HashMap<String, HashSet<(String, String)>>,
    mails: HashSet<(String, String)>,
}

struct PendingReplay {
    through: String,
    repairs: Repairs,
    attempts: usize,
    retry_at: Instant,
}

impl PendingReplay {
    fn new(through: String, repairs: Repairs) -> Self {
        Self {
            through,
            repairs,
            attempts: 0,
            retry_at: Instant::now() + FIRST_RETRY,
        }
    }
}

#[derive(Default)]
struct Recovery {
    pending: HashMap<String, PendingReplay>,
    // Once the cursor is released these are just current-state reads. Coalesce
    // them across the account without delaying work already scheduled.
    background: Repairs,
    background_at: Option<Instant>,
}

impl Recovery {
    fn defer(&mut self, repairs: Repairs) {
        self.background.refresh_list |= repairs.refresh_list;
        for (entries, unreadable) in repairs.folders {
            let known = self.background.folders.entry(entries);
            known.and_modify(HashSet::clear).or_insert(unreadable);
        }
        self.background.mails.extend(repairs.mails);
        self.background_at
            .get_or_insert_with(|| Instant::now() + BACKGROUND_RETRY);
    }

    async fn wait_for_background(&self) {
        match self.background_at {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    }
}

async fn next_retry(pending: &HashMap<String, PendingReplay>) -> String {
    let Some((group, replay)) = pending.iter().min_by_key(|(_, p)| p.retry_at) else {
        return std::future::pending().await;
    };
    tokio::time::sleep_until(replay.retry_at).await;
    group.clone()
}

// Each argument is a separate channel or shared handle the bridge owns.
#[allow(clippy::too_many_arguments)]
pub async fn run_event_handler(
    store: Arc<MailStore>,
    local_store: Arc<LocalStore>,
    backend: Arc<dyn MailBackend>,
    last_batch_ids: Arc<Mutex<HashMap<String, String>>>,
    mut rx: mpsc::Receiver<EventBusMessage>,
    mut startup_done: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
    activity: Option<crate::activity::Activity>,
) {
    info!("Event handler started");
    // Hold events until the syncer has loaded the cache (and run its full
    // sync, when it does one). Those replace whole folders in memory, so an
    // event applied meanwhile, typically the catch-up of what happened while
    // the bridge was off, would be silently overwritten. Events wait in the
    // channel; the batch cursor only advances once they are applied. A
    // syncer that ended without signalling (dropped sender) releases them.
    tokio::select! {
        biased;
        _ = shutdown.changed() => {
            info!("Event handler shutting down");
            return;
        }
        _ = startup_done.wait_for(|done| *done) => {}
    }
    let mut recovery = Recovery::default();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            group = next_retry(&recovery.pending) => {
                retry_group(
                    &store, &local_store, &*backend, &last_batch_ids, &mut recovery, &group,
                ).await;
            }
            _ = recovery.wait_for_background() => {
                recovery.background.retry(&store, &local_store, &*backend).await;
                if recovery.background.is_empty() {
                    info!("Background event recovery complete");
                    recovery.background_at = None;
                } else {
                    recovery.background_at = Some(Instant::now() + BACKGROUND_RETRY);
                }
            }
            msg = rx.recv() => {
                let Some(msg) = msg else { break };
                let new_mail = process(
                    &store, &local_store, &*backend, &last_batch_ids, &mut recovery, msg,
                ).await;
                if let Some(activity) = &activity {
                    for folder in new_mail {
                        activity.emit(crate::activity::ActivityEvent::NewMail { folder });
                    }
                }
            }
        }
    }
    info!("Event handler shutting down");
}

async fn process(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    last_batch_ids: &Mutex<HashMap<String, String>>,
    recovery: &mut Recovery,
    msg: EventBusMessage,
) -> Vec<String> {
    let batch = match msg {
        EventBusMessage::EntityUpdate(b) => b,
        EventBusMessage::InitialSyncDone => {
            info!("Event bus initial sync done");
            return Vec::new();
        }
        // Counter / leader / op-status / phishing / work-estimate / unknown:
        // nothing to do at this layer.
        _ => return Vec::new(),
    };

    // A reconnect can have queued duplicates before a local repair finished.
    // Tuta batch IDs are fixed-width, sortable base64ext GeneratedIds.
    let pending_replays = &mut recovery.pending;
    let mut pending = pending_replays.get_mut(&batch.group_id);
    let has_cursor = {
        let ids = crate::util::lock_recover(last_batch_ids);
        let cursor = ids.get(&batch.group_id);
        let latest = pending.as_ref().map(|p| &p.through).or(cursor);
        if latest.is_some_and(|id| id >= &batch.batch_id) {
            return Vec::new();
        }
        cursor.is_some()
    };

    // Coalesce failures without postponing the first retry. A later healthy
    // batch can still update the store while the group's cursor is held.
    let mut repairs = Repairs::default();
    let work = pending.as_mut().map_or(&mut repairs, |p| &mut p.repairs);
    let new_mail = apply_batch(
        store,
        local_store,
        backend,
        &batch,
        work,
        &mut recovery.background,
    )
    .await;
    if recovery.background.is_empty() {
        recovery.background_at = None;
    }
    if work.is_empty() {
        advance_cursor(
            local_store,
            last_batch_ids,
            pending_replays,
            batch.group_id,
            batch.batch_id,
        );
    } else if let Some(replay) = pending {
        replay.through = batch.batch_id;
    } else {
        if !has_cursor {
            // A restart before our first retry cannot replay this group.
            if let Err(e) = local_store.begin_full_sync() {
                warn!("Could not schedule full sync for the first incomplete batch: {e}");
            }
        }
        warn!(
            "Incomplete event batch {} for group {}, retrying reads in {:?}",
            batch.batch_id, batch.group_id, FIRST_RETRY
        );
        pending_replays.insert(batch.group_id, PendingReplay::new(batch.batch_id, repairs));
    }
    new_mail
}

async fn retry_group(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    last_batch_ids: &Mutex<HashMap<String, String>>,
    recovery: &mut Recovery,
    group: &str,
) {
    let replay = recovery
        .pending
        .get_mut(group)
        .expect("retry selected from pending groups");
    if !replay.repairs.is_empty() && replay.attempts < MAX_RETRIES {
        replay.attempts += 1;
        replay.repairs.retry(store, local_store, backend).await;
    }
    if !replay.repairs.is_empty() {
        if replay.attempts < MAX_RETRIES {
            let delay = (FIRST_RETRY * (1 << replay.attempts)).min(MAX_RETRY_DELAY);
            warn!("Event recovery still incomplete for group {group}, retrying in {delay:?}");
            replay.retry_at = Instant::now() + delay;
            return;
        }
        // Never skip an unresolved batch without a durable recovery path.
        if let Err(e) = local_store.begin_full_sync() {
            warn!("Could not schedule full sync for group {group}, retaining cursor: {e}");
            replay.retry_at = Instant::now() + MAX_RETRY_DELAY;
            return;
        }
        warn!(
            "Group {group} still incomplete after {} retries. Advancing through batch {}. \
             Retrying remaining reads every {BACKGROUND_RETRY:?}. Full sync scheduled on restart.",
            replay.attempts, replay.through
        );
    } else if replay.attempts > 0 {
        info!(
            "Event recovery succeeded for group {group} on retry {}",
            replay.attempts
        );
    }
    let through = replay.through.clone();
    if !replay.repairs.is_empty() {
        let remaining = std::mem::take(&mut replay.repairs);
        recovery.defer(remaining);
    }
    advance_cursor(
        local_store,
        last_batch_ids,
        &mut recovery.pending,
        group.to_owned(),
        through,
    );
}

fn advance_cursor(
    local_store: &LocalStore,
    last_batch_ids: &Mutex<HashMap<String, String>>,
    pending: &mut HashMap<String, PendingReplay>,
    group: String,
    batch: String,
) {
    if let Err(e) = local_store.set_event_bus_batch_id(&group, &batch) {
        // Retry only the checkpoint, including after a poisoned batch.
        warn!("Failed to persist event cursor for group {group}, will retry: {e}");
        pending.insert(group, PendingReplay::new(batch, Repairs::default()));
        return;
    }
    pending.remove(&group);
    crate::util::lock_recover(last_batch_ids).insert(group, batch);
}

/// Bucketed view of the mail-relevant entity updates inside a batch. Pure;
/// no I/O. Splitting `MailSetEntry` events into creates and deletes (and
/// peeling Mail CREATEs out of the generic `mail_events` bucket) lets us
/// process them in the right order:
///
/// 1. Mail CREATEs pre-decrypt to a pending pool with their `MailDetails`
///    blob inline.
/// 2. MailSetEntry CREATEs consume the pool — no REST call on a brand-new
///    mail when its payload was inline.
/// 3. MailSetEntry DELETEs run after the CREATEs so a MOVE can clone from
///    the source folder before it is wiped.
/// 4. Mail UPDATEs / DELETEs apply last.
#[cfg_attr(test, derive(Debug))]
#[derive(Default)]
struct Bucketed<'a> {
    mail_set_entry_creates: Vec<&'a EntityUpdateEvent>,
    mail_set_entry_deletes: Vec<&'a EntityUpdateEvent>,
    /// Mail CREATEs — kept separate so we can pre-decrypt Mail + blob
    /// inline before the matching MailSetEntry CREATE asks for the mail.
    mail_creates: Vec<&'a EntityUpdateEvent>,
    /// Mail UPDATE / DELETE events.
    mail_events: Vec<&'a EntityUpdateEvent>,
    /// A `MailSet` entity event arrived — the folder list itself changed
    /// (custom folder created / renamed / deleted). Triggers a refresh of
    /// `store.list_folders()` and a prune of folders no longer on the server.
    folder_list_dirty: bool,
}

fn bucket_updates(updates: &[EntityUpdateEvent]) -> Bucketed<'_> {
    let mut out = Bucketed::default();
    for ev in updates {
        if ev.application != TUTANOTA_APP {
            continue;
        }
        match ev.type_id {
            MAIL_SET_ENTRY_TYPE_ID => match ev.operation {
                Operation::Create => out.mail_set_entry_creates.push(ev),
                Operation::Delete => out.mail_set_entry_deletes.push(ev),
                // The Tuta model treats `MailSetEntry` as immutable — only
                // CREATE / DELETE happen. Ignore other operations defensively.
                _ => {}
            },
            MAIL_TYPE_ID => match ev.operation {
                Operation::Create => out.mail_creates.push(ev),
                Operation::Update | Operation::Delete => out.mail_events.push(ev),
                Operation::Other(_) => {}
            },
            MAIL_SET_TYPE_ID => out.folder_list_dirty = true,
            _ => {}
        }
    }
    out
}

/// A Mail+details pair recovered by inline-decrypting a Mail CREATE event
/// before the matching MailSetEntry CREATE runs. `details` is only set
/// when the server also bundled `event.blob_instance` (it's `None` on
/// drafts and on legacy events).
struct PendingMail {
    mail: tutasdk::entities::generated::tutanota::Mail,
    details: Option<tutasdk::entities::generated::tutanota::MailDetails>,
}

async fn apply_batch(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    batch: &EntityUpdateBatch,
    repairs: &mut Repairs,
    background: &mut Repairs,
) -> Vec<String> {
    let Bucketed {
        mail_set_entry_creates,
        mail_set_entry_deletes,
        mail_creates,
        mail_events,
        folder_list_dirty,
    } = bucket_updates(&batch.updates);

    // Keep an already deferred read on its slow schedule. A different failure
    // in the same group still gets its own normal retries.
    let listing = if background.refresh_list {
        &mut *background
    } else {
        &mut *repairs
    };
    // Refresh the list before applying entries that reference a new folder.
    if folder_list_dirty {
        listing.refresh_list = !refresh_folder_list(store, local_store, backend).await;
    }

    // Snapshot the folder list once; the delta path matches events to
    // folders by `entries_list_id`.
    let folders = store.list_folders().await;
    // A syncer that ended early can release the handler with no folders.
    // In that case even an inbox arrival would look like an unsupported folder.
    if folders.is_empty()
        && (!mail_set_entry_creates.is_empty() || !mail_set_entry_deletes.is_empty())
    {
        listing.refresh_list = true;
    }
    let folder_by_entries: HashMap<&str, &FolderInfo> = folders
        .iter()
        .map(|f| (f.entries_list_id.as_str(), f))
        .collect();

    // Folders we could not handle precisely — fall back to a full
    // `sync_folder` at the end.
    let mut fallback_folders: HashSet<String> = HashSet::new();

    // Pre-decrypt every Mail CREATE in this batch so its `event.instance`
    // (and `event.blob_instance`, when present) gives us the Mail and its
    // `MailDetails` without any REST call. The matching MailSetEntry CREATE
    // below consumes from this pool; what's left is dropped at scope end.
    let mut pending: HashMap<String, PendingMail> =
        predecrypt_mail_creates(backend, &mail_creates).await;

    // 1) MailSetEntry CREATEs first. Doing creates *before* the matching
    // deletes lets a MOVE clone the already-decrypted Mail straight from
    // the source folder (still present in the cache at this point) — no
    // REST round-trip.
    // Folders that received a new mail, for the live view.
    let mut new_mail = Vec::new();
    for ev in &mail_set_entry_creates {
        let arrived = apply_mail_set_entry_create(
            store,
            local_store,
            backend,
            &folder_by_entries,
            &mut fallback_folders,
            &mut pending,
            ev,
        )
        .await;
        new_mail.extend(arrived);
    }

    // 2) MailSetEntry DELETEs. Per Tuta's wire model these arrive paired
    // with the CREATEs (a MOVE = DELETE source + CREATE target in the same
    // batch); a lone DELETE means a trash / hard-delete.
    for ev in &mail_set_entry_deletes {
        if listing.refresh_list && !folder_by_entries.contains_key(ev.instance_list_id.as_str()) {
            listing
                .folders
                .entry(ev.instance_list_id.clone())
                .or_default();
        }
        apply_mail_set_entry_delete(store, local_store, &folder_by_entries, ev).await;
    }

    // 3) Mail-entity events — UPDATE (read/unread, subject, …) and DELETE.
    // CREATE on a Mail entity is paired with a MailSetEntry CREATE which
    // the loop above already handled.
    for ev in mail_events {
        if let Err(e) = apply_mail_event(store, local_store, backend, ev).await {
            warn!("Event bus: load_mail({}) failed: {e}", ev.instance_id);
            let key = (ev.instance_list_id.clone(), ev.instance_id.clone());
            if !background.mails.contains(&key) {
                repairs.mails.insert(key);
            }
        } else if !repairs.mails.is_empty() || !background.mails.is_empty() {
            let key = (ev.instance_list_id.clone(), ev.instance_id.clone());
            repairs.mails.remove(&key);
            background.mails.remove(&key);
        }
    }

    // 4) Safety net: for every folder we couldn't precisely apply (decode
    // failure, unknown folder, REST error during `load_mail`), re-run the
    // classic full sync so the user never silently misses a mail.
    for entries_list_id in fallback_folders {
        let Some(folder) = folder_by_entries.get(entries_list_id.as_str()).copied() else {
            if repairs.refresh_list {
                repairs.folders.entry(entries_list_id).or_default();
            } else if background.refresh_list {
                background.folders.entry(entries_list_id).or_default();
            }
            continue;
        };
        debug!(
            "Event bus: fallback full sync for {} (batch {})",
            folder.imap_path, batch.batch_id
        );
        let known = match repairs.folders.get_mut(&entries_list_id) {
            Some(unreadable) => Some(unreadable),
            None => background.folders.get_mut(&entries_list_id),
        };
        if let Some(unreadable) = known {
            // Another mail is missing now, only a listing can bring it.
            unreadable.clear();
        } else if let Some(missing) = refresh_folder(store, local_store, backend, folder).await {
            repairs.folders.insert(entries_list_id, missing);
        }
    }
    new_mail
}

/// `None` once the folder is complete, else its unreadable mails if they are
/// all that is missing.
async fn refresh_folder(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    folder: &FolderInfo,
) -> Option<HashSet<(String, String)>> {
    match sync_folder(store, local_store, backend, folder).await {
        Ok(listing) => (!listing.complete).then_some(listing.unreadable),
        Err(e) => {
            warn!(
                "Event bus fallback sync failed for {}: {e}",
                folder.imap_path
            );
            Some(HashSet::new())
        }
    }
}

/// Whether one of these mails can be read now, or is gone.
async fn any_settled(backend: &dyn MailBackend, mails: &HashSet<(String, String)>) -> bool {
    for (list, id) in mails {
        if backend.load_mail(list, id).await.is_ok() {
            return true;
        }
    }
    false
}

impl Repairs {
    fn is_empty(&self) -> bool {
        !self.refresh_list && self.folders.is_empty() && self.mails.is_empty()
    }

    async fn retry(
        &mut self,
        store: &MailStore,
        local_store: &LocalStore,
        backend: &dyn MailBackend,
    ) {
        if self.refresh_list {
            self.refresh_list = !refresh_folder_list(store, local_store, backend).await;
        }
        if !self.folders.is_empty() {
            let folders = store.list_folders().await;
            for (entries, unreadable) in std::mem::take(&mut self.folders) {
                let missing = match folders.iter().find(|f| f.entries_list_id == entries) {
                    Some(_)
                        if !unreadable.is_empty() && !any_settled(backend, &unreadable).await =>
                    {
                        Some(unreadable)
                    }
                    Some(folder) => refresh_folder(store, local_store, backend, folder).await,
                    // A complete listing confirms a removed or unsupported folder.
                    None => self.refresh_list.then(HashSet::new),
                };
                if let Some(missing) = missing {
                    self.folders.insert(entries, missing);
                }
            }
        }
        for (list, id) in std::mem::take(&mut self.mails) {
            match backend.load_mail(&list, &id).await {
                Ok(mail) => apply_mail_update(store, local_store, &id, mail).await,
                Err(e) => {
                    warn!("Event bus: retrying load_mail failed: {e}");
                    self.mails.insert((list, id));
                }
            }
        }
    }
}

async fn refresh_folder_list(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
) -> bool {
    match backend.mail_sets_for_sync().await {
        Ok((listing, labels)) => {
            store.set_labels(labels).await;
            let mut folders = listing.items;
            let known: HashSet<String> = folders.iter().map(|f| f.id.clone()).collect();
            if !listing.complete || folders.is_empty() {
                folders.extend(
                    store
                        .list_folders()
                        .await
                        .into_iter()
                        .filter(|f| !known.contains(&f.id)),
                );
                crate::sync::publish_folder_list(store, local_store, folders).await;
                return false;
            }
            crate::sync::publish_folder_list(store, local_store, folders).await;
            let removed = store.prune_unknown_folders(&known).await;
            for fid in &removed {
                debug!("Event bus: folder {} removed", fid);
                match local_store.delete_folder_mails(fid) {
                    Ok(ids) => {
                        for eid in &ids {
                            if let Err(e) = local_store.delete_eml(eid) {
                                warn!("Failed to delete cached eml {}: {}", eid, e);
                            }
                        }
                    }
                    Err(e) => warn!("Failed to delete folder cache {}: {}", fid, e),
                }
            }
            true
        }
        Err(e) => {
            warn!("MailSet event: folder list refresh failed: {e}");
            false
        }
    }
}

async fn apply_mail_set_entry_create(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    folder_by_entries: &HashMap<&str, &FolderInfo>,
    fallback_folders: &mut HashSet<String>,
    pending: &mut HashMap<String, PendingMail>,
    ev: &EntityUpdateEvent,
) -> Option<String> {
    let custom = CustomId(ev.instance_id.clone());
    let mail_eid = match mail_set_entry_id::deconstruct(&custom) {
        Ok((_date, mail_id)) => mail_id.0,
        Err(e) => {
            warn!(
                "MailSetEntry CREATE id {:?} could not be decoded: {e} — falling back to full sync",
                ev.instance_id
            );
            fallback_folders.insert(ev.instance_list_id.clone());
            return None;
        }
    };
    let Some(target_folder) = folder_by_entries.get(ev.instance_list_id.as_str()).copied() else {
        // Folder unknown — typically a newly created custom folder whose
        // `MailSet` event we have not yet processed. Falling back ensures
        // we discover it via `list_folders` on the next batch.
        fallback_folders.insert(ev.instance_list_id.clone());
        return None;
    };

    // HIT path: the mail already lives in another cached folder (typical
    // MOVE between two known folders). Clone the StoredMail into the
    // target, allocate a fresh UID and persist.
    if let Some((source_folder, mut stored)) = store.find_mail_anywhere(&mail_eid).await {
        debug!(
            "Event bus: cloning mail {} from {} → {} (no REST)",
            mail_eid, source_folder, target_folder.imap_path
        );
        assign_uid_and_upsert(store, local_store, target_folder, &mail_eid, &mut stored).await;
        return None;
    }

    // HIT-FROM-BATCH path: a matching Mail CREATE rode in the same batch
    // and we already inline-decrypted it (and possibly its MailDetails blob)
    // into `pending`. Use that directly — no REST, and if we got the blob
    // too the body is already RFC2822-rendered and written to disk so the
    // prefetch loop has nothing left to do for this mail.
    if let Some(PendingMail { mail, details }) = pending.remove(&mail_eid) {
        debug!(
            "Event bus: applying inline Mail CREATE {} → {} (no REST{})",
            mail_eid,
            target_folder.imap_path,
            if details.is_some() {
                ", body inline too"
            } else {
                ""
            },
        );
        if let Some(details) = &details {
            crate::sync::index_message_id(local_store, &mail_eid, details);
        }
        // Render the inline body to an RFC 2822 envelope only when the mail
        // has zero attachments — those need a separate blob download per
        // File that the event-bus handler cannot do synchronously. Mails
        // with attachments stay at `has_details=0` so the prefetch loop
        // picks them up and emits a proper `multipart/mixed` envelope.
        let has_attachments = !mail.attachments.is_empty();
        let rfc2822 = details.as_ref().and_then(|d| {
            if has_attachments {
                None
            } else {
                Some(crate::mail::mail_to_rfc2822(&mail, Some(d), &[]))
            }
        });
        let mut stored = StoredMail {
            mail,
            body_loaded: rfc2822.is_some(),
            uid: 0,
            attachments_pending: false,
        };
        // Persist the body straight away so the IMAP layer can serve FETCH
        // BODY[] without a placeholder, and the prefetch loop skips it. The
        // in-memory copy goes into the bounded body cache.
        if let Some(eml) = rfc2822 {
            crate::sync::persist_body(local_store, &mail_eid, &eml, details.as_ref());
            store.bodies().insert(
                &mail_eid,
                crate::body_cache::BodyEntry {
                    details,
                    rfc2822: eml,
                },
            );
        }
        assign_uid_and_upsert(store, local_store, target_folder, &mail_eid, &mut stored).await;
        return arrived_in(target_folder);
    }

    // MISS path: never seen this mail. The MailSetEntry payload is
    // inline in `event.instance`; decrypting it gives us the referenced
    // Mail's full `(list_id, element_id)` directly, so we can ask the
    // backend for just that one mail. No global mail-list-id cache, no
    // `sync_folder` fallback needed in the typical case.
    let mail_id_tuple = resolve_mail_set_entry(backend, ev).await;
    let Some(mail_tuple) = mail_id_tuple else {
        // Inline decode failed AND we have no cached mail to clone — the
        // folder will be brought up-to-date by the safety-net sync below.
        fallback_folders.insert(ev.instance_list_id.clone());
        return None;
    };
    let list_id = mail_tuple.list_id.to_string();
    let elem_id = mail_tuple.element_id.to_string();
    match backend.load_mail(&list_id, &elem_id).await {
        Ok(Some(mail)) => {
            debug!(
                "Event bus: targeted load_mail({}, {}) → {} (1 REST call)",
                list_id, elem_id, target_folder.imap_path
            );
            let mut stored = StoredMail {
                mail,
                body_loaded: false,
                uid: 0,
                attachments_pending: false,
            };
            assign_uid_and_upsert(store, local_store, target_folder, &elem_id, &mut stored).await;
            arrived_in(target_folder)
        }
        Ok(None) => {
            debug!("MailSetEntry CREATE: mail {} not found on server", elem_id);
            None
        }
        Err(e) => {
            warn!(
                "MailSetEntry CREATE: load_mail({}, {}) failed: {e} — falling back",
                list_id, elem_id
            );
            fallback_folders.insert(ev.instance_list_id.clone());
            None
        }
    }
}

/// The folder to announce a mail in, for the live view: not Sent or Drafts,
/// where the user's own mail lands.
fn arrived_in(folder: &FolderInfo) -> Option<String> {
    match folder.kind {
        MailSetKind::Sent | MailSetKind::Draft => None,
        _ => Some(folder.imap_path.clone()),
    }
}

/// Try to discover the Mail referenced by a `MailSetEntry` CREATE event
/// without a REST round-trip. Preferred path: decrypt `event.instance`
/// inline (the entry carries `mail: IdTupleGenerated`). Falls back to the
/// in-memory cache by entry-id-derived mail id — if neither works, the
/// caller queues a fallback `sync_folder`.
async fn resolve_mail_set_entry(
    backend: &dyn MailBackend,
    ev: &EntityUpdateEvent,
) -> Option<tutasdk::IdTupleGenerated> {
    if let Some(json) = ev.instance.as_deref() {
        match backend.decrypt_inline_mail_set_entry(json).await {
            Ok(Some(entry)) => return Some(entry.mail),
            Ok(None) => debug!("MailSetEntry inline: session key unresolved"),
            Err(e) => warn!("MailSetEntry inline decrypt failed: {e}"),
        }
    }
    None
}

async fn apply_mail_set_entry_delete(
    store: &MailStore,
    local_store: &LocalStore,
    folder_by_entries: &HashMap<&str, &FolderInfo>,
    ev: &EntityUpdateEvent,
) {
    let custom = CustomId(ev.instance_id.clone());
    let mail_eid = match mail_set_entry_id::deconstruct(&custom) {
        Ok((_date, mail_id)) => mail_id.0,
        Err(e) => {
            // We cannot identify *which* mail left the folder without the
            // decoded id; an upstream MailSetEntry CREATE may have queued a
            // fallback already, otherwise the next periodic interaction
            // (re-select, FETCH) will reconcile.
            warn!(
                "MailSetEntry DELETE id {:?} could not be decoded: {e}",
                ev.instance_id
            );
            return;
        }
    };
    let Some(source_folder) = folder_by_entries.get(ev.instance_list_id.as_str()).copied() else {
        return;
    };
    let removed = store
        .remove_mail_from_folder(&source_folder.id, &mail_eid)
        .await;
    if removed {
        debug!(
            "Event bus: removed mail {} from {} (no REST)",
            mail_eid, source_folder.imap_path
        );
    }
    // Drop the on-disk row + `.eml` only if no folder still holds the
    // mail. Multi-folder placement (rare with the current Tuta model) and
    // MOVE-within-batch (the matching CREATE ran first, so the target
    // folder still has it) are both preserved by this check.
    if !store.is_mail_anywhere(&mail_eid).await {
        if let Err(e) = local_store.delete_mail(&mail_eid) {
            warn!("Failed to delete cached mail {}: {}", mail_eid, e);
        }
    }
}

async fn apply_mail_event(
    store: &MailStore,
    local_store: &LocalStore,
    backend: &dyn MailBackend,
    ev: &EntityUpdateEvent,
) -> Result<(), String> {
    match ev.operation {
        Operation::Delete => {
            if let Err(e) = local_store.delete_mail(&ev.instance_id) {
                warn!("Failed to delete cached mail {}: {}", ev.instance_id, e);
            }
            store.remove_mail_everywhere(&ev.instance_id).await;
        }
        Operation::Update => {
            // Prefer the inline-decrypt path: the encrypted Mail is already
            // in `event.instance`, no REST round-trip needed. Fall back to
            // `load_mail` if the payload is absent or its session key is in a
            // transient unresolvable state (e.g. post-reply attachment keys).
            let mail = resolve_mail(backend, ev).await?;
            apply_mail_update(store, local_store, &ev.instance_id, mail).await;
        }
        Operation::Create | Operation::Other(_) => {}
    }
    Ok(())
}

async fn apply_mail_update(
    store: &MailStore,
    local_store: &LocalStore,
    id: &str,
    mail: Option<tutasdk::entities::generated::tutanota::Mail>,
) {
    let Some(mail) = mail else {
        // Only a confirmed 404 means the mail disappeared.
        let _ = local_store.delete_mail(id);
        store.remove_mail_everywhere(id).await;
        return;
    };
    store.refresh_mail_in_place(&mail).await;
    let mail_json = serde_json::to_string(&mail).unwrap_or_default();
    if let Err(e) = local_store.refresh_mail_fields(
        id,
        &mail.subject,
        &mail.sender.name,
        &mail.sender.address,
        mail.unread,
        &mail_json,
    ) {
        debug!("Could not refresh metadata for {id}: {e}");
    }
}

/// Pre-decrypt every Mail CREATE event in a batch into a `(eid -> Mail + details)`
/// pool, ready to be consumed by the matching MailSetEntry CREATE. Each
/// event has its Mail in `event.instance` and (when the server bundles it)
/// the MailDetails blob in `event.blob_instance`. Failure on any single
/// event leaves the pool entry absent — the MailSetEntry handler then
/// falls back to `load_mail`, so nothing is silently lost.
async fn predecrypt_mail_creates(
    backend: &dyn MailBackend,
    events: &[&EntityUpdateEvent],
) -> HashMap<String, PendingMail> {
    let mut out: HashMap<String, PendingMail> = HashMap::with_capacity(events.len());
    for ev in events {
        let Some(json) = ev.instance.as_deref() else {
            continue;
        };
        let mail = match backend.decrypt_inline_mail(json).await {
            Ok(Some(m)) => m,
            Ok(None) => continue, // session key transient — caller will REST-fallback
            Err(e) => {
                warn!(
                    "predecrypt Mail CREATE {}: decrypt_inline_mail failed: {e}",
                    ev.instance_id
                );
                continue;
            }
        };
        let details = match ev.blob_instance.as_deref() {
            Some(blob_json) => match backend.decrypt_inline_mail_details_blob(blob_json).await {
                Ok(opt) => opt,
                Err(e) => {
                    warn!(
						"predecrypt Mail CREATE {}: blob decrypt failed: {e} — keeping mail without body",
						ev.instance_id
					);
                    None
                }
            },
            None => None,
        };
        out.insert(ev.instance_id.clone(), PendingMail { mail, details });
    }
    out
}

/// Decrypt-inline first, REST-fallback second. Centralises the policy so
/// every event-bus consumer takes the same fast path when the payload is
/// already inline, and the same safety-net otherwise.
async fn resolve_mail(
    backend: &dyn MailBackend,
    ev: &EntityUpdateEvent,
) -> Result<Option<tutasdk::entities::generated::tutanota::Mail>, String> {
    if let Some(json) = ev.instance.as_deref() {
        match backend.decrypt_inline_mail(json).await {
            Ok(Some(mail)) => {
                debug!(
                    "Event bus: decrypted Mail {} inline (no REST)",
                    ev.instance_id
                );
                return Ok(Some(mail));
            }
            Ok(None) => {
                debug!(
                    "Event bus: Mail {} session key unresolvable, falling back to load_mail",
                    ev.instance_id
                );
            }
            Err(e) => {
                warn!(
                    "Event bus: decrypt_inline_mail({}) failed: {e} — falling back",
                    ev.instance_id
                );
            }
        }
    }
    backend
        .load_mail(&ev.instance_list_id, &ev.instance_id)
        .await
}

/// Allocate a fresh UID in `target_folder`, stamp it on `stored`, then
/// upsert both `MailStore` and the `LocalStore` metadata row in one step.
/// A mail the folder already holds keeps its UID: an event applied twice
/// (replayed batch, mail already listed by a sync) must not renumber it.
pub(crate) async fn assign_uid_and_upsert(
    store: &MailStore,
    local_store: &LocalStore,
    target_folder: &FolderInfo,
    mail_eid: &str,
    stored: &mut StoredMail,
) {
    let held = store
        .mail_in_folder(&target_folder.id, mail_eid)
        .await
        .map(|m| m.uid)
        .filter(|&uid| uid != 0);
    let uid = match held {
        Some(uid) => uid,
        None => match local_store.allocate_folder_uids(&target_folder.id, &[mail_eid]) {
            Ok(map) => map.get(mail_eid).copied().unwrap_or(0),
            Err(e) => {
                warn!(
                    "Failed to allocate UID for {} in {}: {e}",
                    mail_eid, target_folder.imap_path
                );
                0
            }
        },
    };
    stored.uid = uid;

    let meta = crate::sync::mail_to_metadata(&stored.mail, &target_folder.id, uid);
    if let Err(e) = local_store.upsert_mail_metadata(&meta) {
        warn!(
            "Failed to persist {} in {}: {e}",
            mail_eid, target_folder.id
        );
    }

    store
        .upsert_mail_in_folder(&target_folder.id, stored.clone())
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn ev(
        app: &str,
        type_id: i64,
        list: &str,
        elem: &str,
        op: Operation,
    ) -> EntityUpdateEvent {
        EntityUpdateEvent {
            application: app.to_string(),
            type_id,
            instance_list_id: list.to_string(),
            instance_id: elem.to_string(),
            operation: op,
            instance: None,
            blob_instance: None,
        }
    }

    #[test]
    fn bucket_empty_batch() {
        let out = bucket_updates(&[]);
        assert!(out.mail_set_entry_creates.is_empty());
        assert!(out.mail_set_entry_deletes.is_empty());
        assert!(out.mail_events.is_empty());
        assert!(!out.folder_list_dirty);
    }

    #[test]
    fn bucket_ignores_other_applications() {
        let updates = vec![ev("sys", 97, "L", "E", Operation::Create)];
        let out = bucket_updates(&updates);
        assert!(out.mail_set_entry_creates.is_empty());
        assert!(out.mail_set_entry_deletes.is_empty());
        assert!(out.mail_events.is_empty());
    }

    #[test]
    fn bucket_ignores_unknown_type_ids_in_tutanota() {
        // Unrelated tutanota entities (attachments, contacts, …) pass through.
        let updates = vec![ev("tutanota", 999, "L", "E", Operation::Update)];
        let out = bucket_updates(&updates);
        assert!(out.mail_set_entry_creates.is_empty());
        assert!(out.mail_set_entry_deletes.is_empty());
        assert!(out.mail_events.is_empty());
    }

    #[test]
    fn bucket_splits_mail_set_entry_creates_and_deletes() {
        let updates = vec![
            ev(
                "tutanota",
                MAIL_SET_ENTRY_TYPE_ID,
                "inbox_entries",
                "e1",
                Operation::Create,
            ),
            ev(
                "tutanota",
                MAIL_SET_ENTRY_TYPE_ID,
                "source_entries",
                "e2",
                Operation::Delete,
            ),
            ev(
                "tutanota",
                MAIL_SET_ENTRY_TYPE_ID,
                "sent_entries",
                "e3",
                Operation::Create,
            ),
        ];
        let out = bucket_updates(&updates);
        assert_eq!(out.mail_set_entry_creates.len(), 2);
        assert_eq!(out.mail_set_entry_deletes.len(), 1);
        // Order within each bucket is preserved (Tuta guarantees batch order).
        assert_eq!(out.mail_set_entry_creates[0].instance_id, "e1");
        assert_eq!(out.mail_set_entry_creates[1].instance_id, "e3");
        assert_eq!(out.mail_set_entry_deletes[0].instance_id, "e2");
    }

    #[test]
    fn bucket_ignores_mail_set_entry_update_operations() {
        // MailSetEntry is immutable per Tuta's model; UPDATE shouldn't
        // happen, but if one ever sneaks through we ignore it rather than
        // crash.
        let updates = vec![ev(
            "tutanota",
            MAIL_SET_ENTRY_TYPE_ID,
            "inbox_entries",
            "e1",
            Operation::Update,
        )];
        let out = bucket_updates(&updates);
        assert!(out.mail_set_entry_creates.is_empty());
        assert!(out.mail_set_entry_deletes.is_empty());
    }

    #[test]
    fn bucket_collects_mail_events_in_order() {
        let updates = vec![
            ev("tutanota", MAIL_TYPE_ID, "mailL", "m1", Operation::Update),
            ev(
                "tutanota",
                MAIL_TYPE_ID,
                "mailL",
                "m1",
                Operation::Other(99),
            ),
            ev("tutanota", MAIL_TYPE_ID, "mailL", "m2", Operation::Delete),
        ];
        let out = bucket_updates(&updates);
        assert_eq!(out.mail_events.len(), 2);
        assert!(out.mail_creates.is_empty(), "no CREATE here");
        assert_eq!(out.mail_events[0].instance_id, "m1");
        assert_eq!(out.mail_events[1].operation, Operation::Delete);
    }

    #[test]
    fn bucket_routes_mail_create_to_its_own_bucket() {
        // Mail CREATEs are split out of `mail_events` so the inline pool
        // can pre-decrypt them before MailSetEntry CREATEs consume them.
        let updates = vec![
            ev("tutanota", MAIL_TYPE_ID, "mailL", "newM", Operation::Create),
            ev(
                "tutanota",
                MAIL_TYPE_ID,
                "mailL",
                "readM",
                Operation::Update,
            ),
        ];
        let out = bucket_updates(&updates);
        assert_eq!(out.mail_creates.len(), 1);
        assert_eq!(out.mail_creates[0].instance_id, "newM");
        assert_eq!(out.mail_events.len(), 1);
        assert_eq!(out.mail_events[0].instance_id, "readM");
    }

    #[test]
    fn bucket_marks_folder_list_dirty_on_mail_set_event() {
        let updates = vec![
            ev(
                "tutanota",
                MAIL_SET_TYPE_ID,
                "folderL",
                "f1",
                Operation::Create,
            ),
            ev(
                "tutanota",
                MAIL_SET_TYPE_ID,
                "folderL",
                "f2",
                Operation::Delete,
            ),
        ];
        let out = bucket_updates(&updates);
        assert!(out.folder_list_dirty);
        assert!(out.mail_set_entry_creates.is_empty());
        assert!(out.mail_set_entry_deletes.is_empty());
        assert!(out.mail_events.is_empty());
    }

    #[test]
    fn bucket_mixed_batch() {
        let updates = vec![
            ev(
                "tutanota",
                MAIL_SET_ENTRY_TYPE_ID,
                "inbox_entries",
                "e1",
                Operation::Create,
            ),
            ev("tutanota", MAIL_TYPE_ID, "mailL", "m1", Operation::Update),
            ev("sys", 42, "X", "Y", Operation::Create), // ignored
        ];
        let out = bucket_updates(&updates);
        assert_eq!(out.mail_set_entry_creates.len(), 1);
        assert_eq!(out.mail_events.len(), 1);
        assert!(!out.folder_list_dirty);
    }
}

/// The syncer and the event handler running together at startup, as the bridge
/// runs them: the catch-up events must survive the cache load.
#[cfg(test)]
pub(crate) mod startup_tests {
    use super::*;
    use crate::mail::parser::ParsedMessage;
    use crate::sync::{mail_to_metadata, run_syncer};
    use crate::tuta::{LabelInfo, Listing};
    use crypto_primitives::aes::Aes256Key;
    use crypto_primitives::key::GenericAesKey;
    use crypto_primitives::randomizer_facade::RandomizerFacade;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    use tutabridge_tuta::folder_system::MailSetKind;
    use tutasdk::date::DateTime;
    use tutasdk::entities::generated::tutanota::{
        Mail, MailAddress, MailDetails, MailSetEntry, TutanotaFile,
    };
    use tutasdk::{GeneratedId, IdTupleGenerated};

    const FOLDER: &str = "inbox";
    /// Enough cached mails for the load to take a while, like a real inbox.
    const CACHED: usize = 20_000;
    /// Sorts first in the load and has a body file but `has_details = 0`, so
    /// the load heals its row right after reading the disk: the test's cue
    /// that the disk snapshot is taken.
    const MARKER: &str = "marker00";

    fn id(s: &str) -> GeneratedId {
        GeneratedId(s.to_string())
    }

    pub(crate) fn mail(element: &str, received_ms: u64) -> Mail {
        Mail {
            _id: Some(IdTupleGenerated::new(id("list1"), id(element))),
            _permissions: id("perm"),
            _format: 0,
            _ownerEncSessionKey: None,
            subject: format!("Subject {element}"),
            receivedDate: DateTime::from_millis(received_ms),
            state: 2,
            unread: true,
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

    fn folder() -> FolderInfo {
        FolderInfo {
            id: FOLDER.to_string(),
            list_id: "folders".to_string(),
            entries_list_id: "entries".to_string(),
            kind: MailSetKind::Inbox,
            imap_path: "INBOX".to_string(),
            special_use: None,
        }
    }

    /// Tuta, unreachable except for the folder list, and for the folder's
    /// mail list when `listed` is set.
    #[derive(Default)]
    struct OfflineBackend {
        listed: Option<Vec<Mail>>,
        archive: Option<Vec<Mail>>,
        broken_folder: bool,
        empty_folders: bool,
        /// How many times the folder list fails before it is given.
        failed_folder_lists: std::sync::atomic::AtomicUsize,
        mail_not_found: bool,
        partial_reads: usize,
        labels: Vec<LabelInfo>,
        inbox_reads: Arc<std::sync::atomic::AtomicUsize>,
        /// While true, the last mail of `listed` cannot be decrypted.
        locked: Arc<std::sync::atomic::AtomicBool>,
        mail_reads: Arc<std::sync::atomic::AtomicUsize>,
        /// How many times a body was asked for.
        details_asked: std::sync::atomic::AtomicUsize,
    }
    #[async_trait::async_trait]
    impl MailBackend for OfflineBackend {
        async fn mail_sets_for_sync(
            &self,
        ) -> Result<(Listing<FolderInfo>, Vec<LabelInfo>), String> {
            Ok((self.folders_for_sync().await?, self.labels.clone()))
        }

        async fn mails_for_sync(&self, f: &FolderInfo) -> Result<Listing<Mail>, String> {
            let mails = self.load_mail_ids_for_folder(f, 0).await?;
            let mut listing = Listing::mails(mails);
            if self.locked.load(Ordering::Relaxed) {
                let id = listing.items.pop().unwrap()._id.unwrap();
                listing.complete = false;
                listing.unreadable =
                    HashSet::from([(id.list_id.to_string(), id.element_id.to_string())]);
            }
            Ok(listing)
        }

        async fn load_mail_ids_for_folder(
            &self,
            f: &FolderInfo,
            _l: usize,
        ) -> Result<Vec<Mail>, String> {
            if f.id == "archive" {
                return self.archive.clone().ok_or_else(|| "offline".into());
            }
            let read = self
                .inbox_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if read < self.partial_reads {
                let mut invalid = mail("bad", 1);
                invalid._id = None;
                return Ok(vec![invalid]);
            }
            self.listed.clone().ok_or_else(|| "offline".into())
        }
        async fn load_mail(&self, _l: &str, _e: &str) -> Result<Option<Mail>, String> {
            self.mail_reads.fetch_add(1, Ordering::Relaxed);
            if self.mail_not_found {
                Ok(None)
            } else {
                Err("offline".into())
            }
        }
        async fn decrypt_inline_mail(&self, _j: &str) -> Result<Option<Mail>, String> {
            Err("offline".into())
        }
        async fn decrypt_inline_mail_set_entry(
            &self,
            _j: &str,
        ) -> Result<Option<MailSetEntry>, String> {
            Err("offline".into())
        }
        async fn decrypt_inline_mail_details_blob(
            &self,
            _j: &str,
        ) -> Result<Option<MailDetails>, String> {
            Err("offline".into())
        }
        async fn load_mail_details(&self, _m: &Mail) -> Result<Option<MailDetails>, String> {
            self.details_asked
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err("offline".into())
        }
        async fn load_attachments(
            &self,
            _m: &Mail,
        ) -> Result<Vec<(TutanotaFile, Vec<u8>)>, tutabridge_tuta::mail::AttachmentError> {
            Err(tutabridge_tuta::mail::AttachmentError::Transport(
                tutasdk::ApiCallError::RestClient {
                    source: tutasdk::bindings::rest_client::RestClientError::NetworkError,
                },
            ))
        }
        async fn list_folders(&self) -> Result<Vec<FolderInfo>, String> {
            let failures = &self.failed_folder_lists;
            let left = failures.load(std::sync::atomic::Ordering::Relaxed);
            if left > 0 {
                failures.store(left - 1, std::sync::atomic::Ordering::Relaxed);
                return Err("offline".into());
            }
            if self.empty_folders {
                return Ok(vec![]);
            }
            let mut folders = vec![folder()];
            if self.broken_folder {
                folders.push(FolderInfo {
                    id: String::new(),
                    ..folder()
                });
                folders.push(FolderInfo {
                    id: "broken".into(),
                    imap_path: String::new(),
                    entries_list_id: "bad_entries".into(),
                    ..folder()
                });
            }
            if self.archive.is_some() {
                folders.push(FolderInfo {
                    id: "archive".into(),
                    imap_path: "Archive".into(),
                    entries_list_id: "archive_entries".into(),
                    ..folder()
                });
            }
            Ok(folders)
        }
        async fn set_unread_status(
            &self,
            _ids: Vec<IdTupleGenerated>,
            _u: bool,
        ) -> Result<(), String> {
            Err("offline".into())
        }
        async fn trash_mails(&self, _ids: Vec<IdTupleGenerated>) -> Result<(), String> {
            Err("offline".into())
        }
        async fn delete_mails(
            &self,
            _ids: Vec<IdTupleGenerated>,
            _folder: &FolderInfo,
        ) -> Result<(), String> {
            Err("offline".into())
        }
        async fn move_mails(
            &self,
            _ids: Vec<IdTupleGenerated>,
            _t: &FolderInfo,
        ) -> Result<(), String> {
            Err("offline".into())
        }
        async fn send_mail(&self, _m: &ParsedMessage) -> Result<(), String> {
            Err("offline".into())
        }
    }

    /// The disk cache of a bridge that already ran: CACHED mails, a known
    /// event-bus cursor and a completed full sync, so startup is a cache load
    /// followed by the event bus catch-up.
    fn cache_of_a_previous_run() -> Arc<LocalStore> {
        let randomizer = RandomizerFacade::from_core(rand_core::OsRng);
        let key = GenericAesKey::Aes256(Aes256Key::generate(&randomizer));
        let dir = std::env::temp_dir().join(format!("tb_startup_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let ls = LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap();
        let mut metas: Vec<_> = (0..CACHED)
            .map(|i| {
                let m = mail(&format!("m{i:07}"), 1_000_000 + i as u64);
                mail_to_metadata(&m, FOLDER, i as u32 + 1)
            })
            .collect();
        metas.push(mail_to_metadata(
            &mail(MARKER, 9_000_000_000),
            FOLDER,
            CACHED as u32 + 1,
        ));
        ls.upsert_mail_metadata_batch(&metas).unwrap();
        ls.write_eml(MARKER, "Subject: marker\r\n\r\nbody").unwrap();
        ls.set_event_bus_batch_id("group", "batch0").unwrap();
        ls.set_meta(crate::store::FULL_METADATA_MARKER, "1")
            .unwrap();
        ls.set_meta(crate::store::FTS_BACKFILL_MARKER, "1").unwrap();
        Arc::new(ls)
    }

    fn disk_snapshot_taken(ls: &LocalStore) -> bool {
        ls.load_folder_metadata(FOLDER)
            .unwrap()
            .iter()
            .any(|m| m.element_id == MARKER && m.has_details)
    }

    fn delete_batch(element_id: &str) -> EventBusMessage {
        EventBusMessage::EntityUpdate(EntityUpdateBatch {
            batch_id: "batch1".to_string(),
            group_id: "group".to_string(),
            updates: vec![EntityUpdateEvent {
                application: TUTANOTA_APP.to_string(),
                type_id: MAIL_TYPE_ID,
                instance_list_id: "list1".to_string(),
                instance_id: element_id.to_string(),
                operation: Operation::Delete,
                instance: None,
                blob_instance: None,
            }],
        })
    }

    async fn in_memory(store: &MailStore, element_id: &str) -> bool {
        store
            .get_folder(FOLDER)
            .await
            .iter()
            .any(|m| m.mail._id.as_ref().unwrap().element_id.0 == element_id)
    }

    fn batch(group: &str, id: &str, updates: Vec<EntityUpdateEvent>) -> EventBusMessage {
        EventBusMessage::EntityUpdate(EntityUpdateBatch {
            group_id: group.into(),
            batch_id: id.into(),
            updates,
        })
    }

    fn arrival() -> EventBusMessage {
        // A valid MailSetEntry without an inline payload needs a folder sync.
        let event = tests::ev(
            TUTANOTA_APP,
            MAIL_SET_ENTRY_TYPE_ID,
            "entries",
            "V7ifKQAAAAAAAAAAAQ",
            Operation::Create,
        );
        batch("group", "b1", vec![event])
    }

    fn retry_store() -> (std::path::PathBuf, LocalStore) {
        let dir = std::env::temp_dir().join(format!("tb_retry_{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
        let ls = LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap();
        (dir, ls)
    }

    async fn check_folder_retries(partial_reads: usize, delays: &[u64]) {
        use crate::store::{FULL_METADATA_MARKER, SYNC_PROGRESS};
        let (dir, ls) = retry_store();
        let ls = Arc::new(ls);
        ls.set_meta(FULL_METADATA_MARKER, "2").unwrap();
        ls.set_meta(SYNC_PROGRESS, "[]").unwrap();
        ls.set_event_bus_batch_id("group", "b0").unwrap();
        let ids = Arc::new(Mutex::new(ls.load_event_bus_state().unwrap()));
        let store = MailStore::new();
        store.set_folder_list(vec![folder()]).await;
        let backend = Arc::new(OfflineBackend {
            partial_reads,
            listed: Some(vec![mail("-----------0", 1)]),
            ..Default::default()
        });
        let (tx, rx) = mpsc::channel(64);
        let (_startup, ready) = watch::channel(true);
        let (_stop, shutdown) = watch::channel(false);
        let handler = tokio::spawn(run_event_handler(
            store.clone(),
            ls.clone(),
            backend.clone(),
            ids.clone(),
            rx,
            ready,
            shutdown,
            None,
        ));
        tx.send(arrival()).await.unwrap();
        tx.send(batch("group", "b2", vec![])).await.unwrap();
        tx.send(batch("other", "b1", vec![])).await.unwrap();

        // No reconnect or further message wakes the handler during backoff.
        for (i, &delay) in delays.iter().enumerate() {
            tokio::time::sleep(Duration::from_secs(delay - 1)).await;
            assert_eq!(backend.inbox_reads.load(Ordering::Relaxed), i + 1);
            let disk = ls.load_event_bus_state().unwrap();
            assert_eq!(disk["group"], "b0");
            assert_eq!(disk["other"], "b1");
            assert_eq!(*ids.lock().unwrap(), disk);
            assert!(ls.get_meta(FULL_METADATA_MARKER).is_some());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let last_retry = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let recovered = partial_reads <= delays.len();
        assert_eq!(in_memory(&store, "-----------0").await, recovered);
        assert_eq!(ls.get_meta(FULL_METADATA_MARKER).is_some(), recovered);
        assert_eq!(ls.get_meta(SYNC_PROGRESS).is_some(), recovered);
        assert_eq!(ls.load_event_bus_state().unwrap()["group"], "b2");
        assert_eq!(ids.lock().unwrap()["group"], "b2");

        // A reconnect may already have queued a duplicate before the repair.
        tx.send(arrival()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert_eq!(
            backend.inbox_reads.load(Ordering::Relaxed),
            1 + delays.len()
        );
        assert_eq!(ids.lock().unwrap()["group"], "b2");
        tx.send(batch("group", "b3", vec![])).await.unwrap();
        if !recovered {
            // The first slow retry fails. The second restores the mail with
            // no reconnect, restart or new batch, then the timer stops.
            let reads = 1 + delays.len();
            for (minutes, before, after) in [(30, 0, 1), (60, 1, 2), (90, 2, 2)] {
                let due = last_retry + Duration::from_secs(minutes * 60);
                tokio::time::sleep_until(due - Duration::from_secs(1)).await;
                assert_eq!(backend.inbox_reads.load(Ordering::Relaxed), reads + before);
                assert_eq!(ls.load_event_bus_state().unwrap()["group"], "b3");
                assert_eq!(ids.lock().unwrap()["group"], "b3");
                tokio::time::sleep_until(due + Duration::from_secs(1)).await;
                assert_eq!(in_memory(&store, "-----------0").await, minutes >= 60);
                assert_eq!(backend.inbox_reads.load(Ordering::Relaxed), reads + after);
            }
        }
        drop(tx);
        handler.await.unwrap();
        assert_eq!(ls.load_event_bus_state().unwrap()["group"], "b3");
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn partial_folder_recovers_without_reconnecting() {
        check_folder_retries(1, &[5]).await;
    }

    #[tokio::test(start_paused = true)]
    async fn several_minutes_offline_do_not_trigger_a_full_sync() {
        check_folder_retries(6, &[5, 10, 20, 40, 80, 160]).await;
    }

    #[tokio::test(start_paused = true)]
    async fn poisoned_batch_releases_cursor_and_keeps_retrying() {
        let mut delays = vec![5, 10, 20, 40, 80, 160, 320, 640];
        delays.extend([900; 11]);
        check_folder_retries(delays.len() + 2, &delays).await;
    }

    #[tokio::test]
    async fn a_folder_that_two_groups_wait_for_is_listed_again() {
        let mail = HashSet::from([("list1".to_string(), "locked".to_string())]);
        for both in [[mail.clone(), HashSet::new()], [HashSet::new(), mail]] {
            let mut recovery = Recovery::default();
            for unreadable in both {
                recovery.defer(Repairs {
                    folders: HashMap::from([("entries".into(), unreadable)]),
                    ..Default::default()
                });
            }
            assert!(recovery.background.folders["entries"].is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_folder_is_not_listed_again_and_again_for_an_unreadable_mail() {
        let (dir, ls) = retry_store();
        let store = MailStore::new();
        store.set_folder_list(vec![folder()]).await;
        ls.set_event_bus_batch_id("group", "b0").unwrap();
        let ids = Mutex::new(ls.load_event_bus_state().unwrap());
        let mut backend = OfflineBackend {
            listed: Some(vec![mail("good", 2), mail("locked", 1)]),
            ..Default::default()
        };
        backend.locked.store(true, Ordering::Relaxed);
        let reads = |b: &OfflineBackend| {
            (
                b.inbox_reads.load(Ordering::Relaxed),
                b.mail_reads.load(Ordering::Relaxed),
            )
        };
        let mut recovery = Recovery::default();
        process(&store, &ls, &backend, &ids, &mut recovery, arrival()).await;
        for _ in 0..MAX_RETRIES {
            retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        }
        assert!(in_memory(&store, "good").await);
        assert_eq!(reads(&backend), (1, MAX_RETRIES));
        assert_eq!(ids.lock().unwrap()["group"], "b1");
        recovery.background.retry(&store, &ls, &backend).await;
        assert_eq!(reads(&backend), (1, MAX_RETRIES + 1));

        // Another mail of this folder could not be loaded: list it again.
        let EventBusMessage::EntityUpdate(mut next) = arrival() else {
            unreachable!()
        };
        next.batch_id = "b2".into();
        let next = EventBusMessage::EntityUpdate(next);
        process(&store, &ls, &backend, &ids, &mut recovery, next).await;
        recovery.background.retry(&store, &ls, &backend).await;
        assert_eq!(reads(&backend), (2, MAX_RETRIES + 1));
        assert!(!recovery.background.is_empty());

        // An official client has shared its key, or the mail is gone.
        backend.locked.store(false, Ordering::Relaxed);
        backend.mail_not_found = true;
        recovery.background.retry(&store, &ls, &backend).await;
        assert!(in_memory(&store, "locked").await);
        assert!(recovery.background.is_empty());
        assert_eq!(reads(&backend), (3, MAX_RETRIES + 2));
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_reads_do_not_hold_the_cursor_or_delay_a_new_failure() {
        let (dir, ls) = retry_store();
        let store = MailStore::new();
        store.set_folder_list(vec![folder()]).await;
        ls.set_event_bus_batch_id("group", "b0").unwrap();
        let ids = Mutex::new(ls.load_event_bus_state().unwrap());
        let mut backend = OfflineBackend::default();
        let mut recovery = Recovery::default();
        recovery.defer(Repairs {
            folders: HashMap::from([("entries".into(), HashSet::new())]),
            ..Default::default()
        });
        let due = recovery.background_at;
        tokio::time::advance(Duration::from_secs(60)).await;
        recovery.defer(Repairs {
            mails: HashSet::from([("list1".into(), "old".into())]),
            ..Default::default()
        });
        let update = |batch_id, id, op| {
            let event = tests::ev(TUTANOTA_APP, MAIL_TYPE_ID, "list1", id, op);
            batch("group", batch_id, vec![event])
        };
        process(&store, &ls, &backend, &ids, &mut recovery, arrival()).await;
        let old = update("b2", "old", Operation::Update);
        process(&store, &ls, &backend, &ids, &mut recovery, old).await;
        assert_eq!(backend.inbox_reads.load(Ordering::Relaxed), 0);
        assert_eq!(ids.lock().unwrap()["group"], "b2");

        let new = update("b3", "new", Operation::Update);
        process(&store, &ls, &backend, &ids, &mut recovery, new).await;
        assert_eq!(ls.load_event_bus_state().unwrap()["group"], "b2");
        assert_eq!(
            recovery.pending["group"].retry_at,
            tokio::time::Instant::now() + FIRST_RETRY
        );
        backend.mail_not_found = true;
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert_eq!(ls.load_event_bus_state().unwrap()["group"], "b3");
        assert_eq!(recovery.background_at, due);
        assert_eq!(recovery.background.mails.len(), 1);
        let deleted = update("b4", "old", Operation::Delete);
        process(&store, &ls, &backend, &ids, &mut recovery, deleted).await;
        assert!(recovery.background.mails.is_empty());
        assert!(recovery.background.folders.contains_key("entries"));
        assert_eq!(ids.lock().unwrap()["group"], "b4");
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn recovery_waits_for_all_failed_reads_in_a_group() {
        let (dir, ls) = retry_store();
        let store = MailStore::new();
        ls.set_event_bus_batch_id("group", "b0").unwrap();
        let ids = Mutex::new(ls.load_event_bus_state().unwrap());
        let mut recovery = Recovery::default();
        let mut backend = OfflineBackend {
            empty_folders: true,
            listed: Some(vec![mail("-----------0", 1)]),
            ..Default::default()
        };
        process(&store, &ls, &backend, &ids, &mut recovery, arrival()).await;
        let event = tests::ev(
            TUTANOTA_APP,
            MAIL_TYPE_ID,
            "list1",
            "other",
            Operation::Update,
        );
        let update = batch("group", "b2", vec![event]);
        process(&store, &ls, &backend, &ids, &mut recovery, update).await;
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert!(recovery.pending["group"].repairs.refresh_list);
        backend.empty_folders = false;
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert!(in_memory(&store, "-----------0").await);
        assert_eq!(ls.load_event_bus_state().unwrap()["group"], "b0");
        backend.mail_not_found = true;
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert!(recovery.pending.is_empty());
        assert_eq!(ids.lock().unwrap()["group"], "b2");
        assert_eq!(backend.inbox_reads.load(Ordering::Relaxed), 1);
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn poisoned_batch_needs_a_durable_resync_before_advancing() {
        let (dir, ls) = retry_store();
        ls.set_event_bus_batch_id("group", "b0").unwrap();
        ls.set_meta(crate::store::FULL_METADATA_MARKER, "2")
            .unwrap();
        // Fail each write in turn, without disabling any of the reads.
        let db = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        db.pragma_update(None, "key", format!("x'{}'", hex::encode([9; 32])))
            .unwrap();
        db.execute_batch(
            "
            CREATE TRIGGER reject_sync BEFORE DELETE ON store_meta
                BEGIN SELECT RAISE(FAIL, 'sync unavailable'); END;
            CREATE TRIGGER reject_cursor BEFORE INSERT ON event_bus_state
                BEGIN SELECT RAISE(FAIL, 'cursor unavailable'); END;
        ",
        )
        .unwrap();
        let store = MailStore::new();
        store.set_folder_list(vec![folder()]).await;
        let ids = Mutex::new(ls.load_event_bus_state().unwrap());
        let mut recovery = Recovery::default();
        let backend = OfflineBackend {
            partial_reads: usize::MAX,
            ..Default::default()
        };
        process(&store, &ls, &backend, &ids, &mut recovery, arrival()).await;
        for _ in 0..MAX_RETRIES {
            retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        }
        assert_eq!(ids.lock().unwrap()["group"], "b0");
        assert!(ls.get_meta(crate::store::FULL_METADATA_MARKER).is_some());
        assert!(recovery.background_at.is_none());
        db.execute_batch("DROP TRIGGER reject_sync").unwrap();
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert!(ls.get_meta(crate::store::FULL_METADATA_MARKER).is_none());
        assert!(recovery.background.folders.contains_key("entries"));
        let due = recovery.background_at.unwrap();
        assert_eq!(ls.load_event_bus_state().unwrap()["group"], "b0");
        assert_eq!(ids.lock().unwrap()["group"], "b0");
        db.execute_batch("DROP TRIGGER reject_cursor").unwrap();
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert!(recovery.pending.is_empty());
        assert_eq!(ls.load_event_bus_state().unwrap()["group"], "b1");
        assert_eq!(ids.lock().unwrap()["group"], "b1");
        assert_eq!(backend.inbox_reads.load(Ordering::Relaxed), 1 + MAX_RETRIES);
        assert_eq!(recovery.background_at, Some(due));
        assert!(recovery.background.folders.contains_key("entries"));
        drop((ls, db));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn failed_update_keeps_cached_mail_until_confirmed_missing() {
        let (dir, ls) = retry_store();
        let store = MailStore::new();
        let mut backend = OfflineBackend {
            listed: Some(vec![mail("cached", 1)]),
            ..Default::default()
        };
        sync_folder(&store, &ls, &backend, &folder()).await.unwrap();
        let update = || {
            batch(
                "group",
                "first",
                vec![tests::ev(
                    TUTANOTA_APP,
                    MAIL_TYPE_ID,
                    "list1",
                    "cached",
                    Operation::Update,
                )],
            )
        };
        let ids = Mutex::new(HashMap::new());
        let mut recovery = Recovery::default();
        ls.set_meta(crate::store::FULL_METADATA_MARKER, "2")
            .unwrap();
        process(&store, &ls, &backend, &ids, &mut recovery, update()).await;
        assert!(in_memory(&store, "cached").await);
        assert_eq!(ls.load_folder_metadata(FOLDER).unwrap().len(), 1);
        assert!(ls.load_event_bus_state().unwrap().is_empty());
        assert!(ls.get_meta(crate::store::FULL_METADATA_MARKER).is_none());

        backend.mail_not_found = true;
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert!(recovery.pending.is_empty());
        assert!(!in_memory(&store, "cached").await);
        assert!(ls.load_folder_metadata(FOLDER).unwrap().is_empty());
        assert_eq!(ls.load_event_bus_state().unwrap()["group"], "first");
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn failed_fallback_holds_only_its_group_cursor_until_repaired() {
        let (dir, ls) = retry_store();
        let store = MailStore::new();
        ls.set_event_bus_batch_id("group", "b0").unwrap();
        let ids = Mutex::new(ls.load_event_bus_state().unwrap());
        let mut recovery = Recovery::default();
        let mut backend = OfflineBackend::default();
        // The folder list was unavailable at startup. A later MailSet event
        // can still populate it while the cursor is held.
        process(&store, &ls, &backend, &ids, &mut recovery, arrival()).await;
        assert_eq!(ids.lock().unwrap()["group"], "b0");
        let refresh = || {
            let event = tests::ev(
                TUTANOTA_APP,
                MAIL_SET_TYPE_ID,
                "folders",
                FOLDER,
                Operation::Update,
            );
            batch("group", "b2", vec![event])
        };
        process(&store, &ls, &backend, &ids, &mut recovery, refresh()).await;
        assert_eq!(store.list_folders().await.len(), 1);
        let other = batch("other", "b2", vec![]);
        process(&store, &ls, &backend, &ids, &mut recovery, other).await;
        let disk = ls.load_event_bus_state().unwrap();
        assert_eq!(disk["group"], "b0");
        assert_eq!(disk["other"], "b2");
        assert_eq!(*ids.lock().unwrap(), disk);

        // A duplicate from a reconnect must not bypass or reset the backoff.
        let deadline = recovery.pending["group"].retry_at;
        process(&store, &ls, &backend, &ids, &mut recovery, arrival()).await;
        assert_eq!(recovery.pending["group"].retry_at, deadline);
        assert_eq!(backend.inbox_reads.load(Ordering::Relaxed), 0);

        // A failed refresh and a partial one both leave b1 pending.
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert_eq!(ls.load_event_bus_state().unwrap(), disk);
        let mut invalid = mail("bad", 1);
        invalid._id = None;
        backend.listed = Some(vec![invalid]);
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert_eq!(ls.load_event_bus_state().unwrap(), disk);

        backend.listed = Some(vec![mail("-----------0", 1)]);
        retry_group(&store, &ls, &backend, &ids, &mut recovery, "group").await;
        assert!(in_memory(&store, "-----------0").await);
        assert!(recovery.pending.is_empty());
        assert_eq!(ids.lock().unwrap()["group"], "b2");
        assert_eq!(ls.load_event_bus_state().unwrap()["group"], "b2");
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A mail deleted while the bridge was off: its catch-up event lands after
    /// the cache load read the disk. Applied at once, the load's replace of
    /// the folder brought the mail back in memory for the whole session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_catch_up_event_during_the_cache_load_is_not_overwritten() {
        let ls = cache_of_a_previous_run();
        let store = MailStore::new();
        let backend: Arc<dyn MailBackend> = Arc::new(OfflineBackend::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (startup_tx, startup_rx) = watch::channel(false);
        let (event_tx, event_rx) = mpsc::channel(64);
        let victim = "m0000042";

        let syncer = tokio::spawn(run_syncer(
            store.clone(),
            ls.clone(),
            backend.clone(),
            1,
            startup_tx,
            shutdown_rx.clone(),
        ));
        let handler = tokio::spawn(run_event_handler(
            store.clone(),
            ls.clone(),
            backend,
            Arc::new(Mutex::new(HashMap::new())),
            event_rx,
            startup_rx,
            shutdown_rx,
            None,
        ));

        let t = Instant::now();
        while !disk_snapshot_taken(&ls) {
            assert!(
                t.elapsed() < Duration::from_secs(30),
                "the cache load never ran"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        event_tx.send(delete_batch(victim)).await.unwrap();

        // Wait for the load to land in memory, then for the event.
        let t = Instant::now();
        loop {
            let loaded = store.get_folder(FOLDER).await.len() >= CACHED;
            if loaded && !in_memory(&store, victim).await {
                break;
            }
            assert!(
                t.elapsed() < Duration::from_secs(30),
                "the deleted mail is still listed after the cache load (loaded: {loaded})"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let deleted_on_disk = !ls
            .load_folder_metadata(FOLDER)
            .unwrap()
            .iter()
            .any(|m| m.element_id == victim);
        assert!(deleted_on_disk);

        let _ = shutdown_tx.send(true);
        let _ = tokio::join!(syncer, handler);
    }

    /// Mail clients are served once the cached mails are in memory. They wait
    /// for a folder list that Tuta is slow to give, not for the full sync.
    #[tokio::test(start_paused = true)]
    async fn the_mailbox_is_served_once_the_cached_mails_are_loaded() {
        let ls = cache_of_a_previous_run();
        ls.begin_full_sync().unwrap();
        let store = MailStore::new();
        let backend = OfflineBackend {
            failed_folder_lists: 6.into(),
            ..Default::default()
        };
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (startup_tx, startup_rx) = watch::channel(false);
        let syncer = tokio::spawn(run_syncer(
            store.clone(),
            ls,
            Arc::new(backend),
            1,
            startup_tx,
            shutdown_rx,
        ));

        store.loaded().await;
        assert_eq!(store.folder_count(FOLDER).await, CACHED + 1);
        assert!(!*startup_rx.borrow(), "the full sync was waited for");
        syncer.abort();
    }

    /// A syncer that ends before signalling (it only does on shutdown) must
    /// not leave the event handler waiting forever.
    #[tokio::test]
    async fn events_are_released_if_the_syncer_ends_without_signalling() {
        let ls = cache_of_a_previous_run();
        let store = MailStore::new();
        store
            .upsert_mail_in_folder(
                FOLDER,
                StoredMail {
                    mail: mail("m0000001", 1_000_001),
                    body_loaded: false,
                    uid: 2,
                    attachments_pending: false,
                },
            )
            .await;
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (startup_tx, startup_rx) = watch::channel(false);
        let (event_tx, event_rx) = mpsc::channel(64);
        let handler = tokio::spawn(run_event_handler(
            store.clone(),
            ls,
            Arc::new(OfflineBackend::default()),
            Arc::new(Mutex::new(HashMap::new())),
            event_rx,
            startup_rx,
            shutdown_rx,
            None,
        ));

        drop(startup_tx);
        event_tx.send(delete_batch("m0000001")).await.unwrap();
        drop(event_tx);

        tokio::time::timeout(Duration::from_secs(10), handler)
            .await
            .expect("the event handler kept waiting")
            .unwrap();
        assert!(!in_memory(&store, "m0000001").await);
    }

    /// A mail moved between two cached folders gets a fresh UID in the target.
    /// The disk row is the same one, re-pointed at the new folder: it has to
    /// take that UID too, or the mail comes back from a restart with the UID
    /// it had in the folder it left.
    #[tokio::test]
    async fn a_moved_mail_keeps_its_new_uid_across_a_restart() {
        fn folder(id: &str) -> FolderInfo {
            FolderInfo {
                id: id.to_string(),
                list_id: "folders".to_string(),
                entries_list_id: format!("{id}_entries"),
                kind: MailSetKind::Custom,
                imap_path: id.to_string(),
                special_use: None,
            }
        }
        async fn uids(store: &MailStore, folder_id: &str) -> Vec<(String, u32)> {
            let (mails, _) = store.folder_with_uid_next(folder_id).await;
            let mut uids: Vec<_> = mails
                .iter()
                .map(|m| (m.mail._id.as_ref().unwrap().element_id.0.clone(), m.uid))
                .collect();
            uids.sort();
            uids
        }
        let open = |dir: &std::path::Path| {
            let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[7; 32]).unwrap());
            LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap()
        };
        let dir = std::env::temp_dir().join(format!("tb_moved_uid_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let (big, small) = (folder("big"), folder("small"));

        let ls = open(&dir);
        let store = MailStore::new();
        for (target, count) in [(&big, 50), (&small, 3)] {
            for i in 1..=count {
                let eid = format!("{}{i:02}", target.id);
                let mut arriving = StoredMail {
                    mail: mail(&eid, 1_000_000),
                    body_loaded: false,
                    uid: 0,
                    attachments_pending: false,
                };
                assign_uid_and_upsert(&store, &ls, target, &eid, &mut arriving).await;
            }
        }
        // big50 (UID 50 there) moves to `small`, as the event bus applies it:
        // the cached mail is cloned into the target, then leaves the source.
        let (_, mut moved) = store.find_mail_anywhere("big50").await.unwrap();
        assign_uid_and_upsert(&store, &ls, &small, "big50", &mut moved).await;
        store.remove_mail_from_folder(&big.id, "big50").await;
        let running = uids(&store, "small").await;
        assert_eq!(running.last().unwrap(), &("small03".to_string(), 3));
        assert_eq!(running[0], ("big50".to_string(), 4));
        assert_eq!(store.folder_with_uid_next("small").await.1, 5);

        drop((store, ls));
        let ls = Arc::new(open(&dir));
        let store = MailStore::new();
        crate::sync::load_cached_folder(&store, &ls, &small)
            .await
            .unwrap();
        assert_eq!(uids(&store, "small").await, running);
        assert_eq!(store.folder_with_uid_next("small").await.1, 5);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn inline_body_is_searchable_as_soon_as_it_arrives() {
        use tutasdk::entities::generated::tutanota::{Body, Recipients};
        let dir = std::env::temp_dir().join(format!("tb_inline_{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
        let ls = LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap();
        let store = MailStore::new();
        let inbox = folder();
        store.set_folder_list(vec![inbox.clone()]).await;
        let eid = "aaaaaaaaaaaa";
        let mail = mail(eid, 1_000_000);
        let entry = mail_set_entry_id::construct(mail.receivedDate, &id(eid));
        let details = MailDetails {
            _id: None,
            sentDate: mail.receivedDate,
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
                text: None,
                compressedText: Some("<p class=\"hiddenword\">zanzibar</p>".into()),
                _errors: Default::default(),
            },
        };
        let ev = EntityUpdateEvent {
            application: TUTANOTA_APP.into(),
            type_id: MAIL_SET_ENTRY_TYPE_ID,
            instance_list_id: inbox.entries_list_id.clone(),
            instance_id: entry.0,
            operation: Operation::Create,
            instance: None,
            blob_instance: None,
        };
        let pending = PendingMail {
            mail,
            details: Some(details),
        };
        apply_mail_set_entry_create(
            &store,
            &ls,
            &OfflineBackend::default(),
            &HashMap::from([(inbox.entries_list_id.as_str(), &inbox)]),
            &mut HashSet::new(),
            &mut HashMap::from([(eid.to_string(), pending)]),
            &ev,
        )
        .await;
        assert!(ls.has_eml(eid));
        assert_eq!(ls.search_body("zanzibar").unwrap(), vec![eid]);
        assert!(ls.search_body("hiddenword").unwrap().is_empty());
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn backfill_repairs_missing_bodies_in_a_v1_index_offline() {
        use crate::store::{FTS_BACKFILL_MARKER, FULL_METADATA_MARKER};
        let dir = std::env::temp_dir().join(format!("tb_fts_{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
        let ls =
            Arc::new(LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap());
        let validity = ls.uid_validity().unwrap();
        for (uid, eid) in [(1, "indexed"), (2, "missed")] {
            ls.upsert_mail_metadata(&mail_to_metadata(&mail(eid, 1_000_000), FOLDER, uid))
                .unwrap();
            ls.write_eml(eid, "Content-Type: text/plain\r\n\r\nA trip to Zanzibar.")
                .unwrap();
            ls.mark_has_details(eid).unwrap();
        }
        ls.index_body("indexed", "alreadyindexed").unwrap();
        ls.set_event_bus_batch_id("group", "batch0").unwrap();
        ls.set_meta(FULL_METADATA_MARKER, "1").unwrap();
        ls.set_meta("body_fts_indexed_v1", "1").unwrap();
        ls.set_meta("message_ids_backfilled_v1", "1").unwrap();
        let backend = Arc::new(OfflineBackend::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (startup_tx, mut startup_rx) = watch::channel(false);
        let syncer = tokio::spawn(run_syncer(
            MailStore::new(),
            ls.clone(),
            backend.clone(),
            0,
            startup_tx,
            shutdown_rx,
        ));
        startup_rx.changed().await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while ls.get_meta(FTS_BACKFILL_MARKER).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        shutdown_tx.send(true).unwrap();
        syncer.await.unwrap();
        assert_eq!(ls.search_body("zanzibar").unwrap(), vec!["missed"]);
        assert_eq!(ls.search_body("alreadyindexed").unwrap(), vec!["indexed"]);
        assert_eq!(ls.uid_validity().unwrap(), validity);
        assert_eq!(
            backend
                .details_asked
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The same arrival applied twice (a batch replayed after a crash, or a
    /// mail the sync had already listed) leaves the mail on its UID.
    #[tokio::test]
    async fn an_arrival_applied_twice_keeps_the_uid() {
        let ls = cache_of_a_previous_run();
        let store = MailStore::new();
        let folder = FolderInfo {
            id: "target".to_string(),
            list_id: "folders".to_string(),
            entries_list_id: "target_entries".to_string(),
            kind: MailSetKind::Custom,
            imap_path: "target".to_string(),
            special_use: None,
        };
        let mut arriving = StoredMail {
            mail: mail("again", 1_000_000),
            body_loaded: false,
            uid: 0,
            attachments_pending: false,
        };
        assign_uid_and_upsert(&store, &ls, &folder, "again", &mut arriving).await;
        assert_eq!(arriving.uid, 1);

        let (_, mut replayed) = store.find_mail_anywhere("again").await.unwrap();
        assign_uid_and_upsert(&store, &ls, &folder, "again", &mut replayed).await;
        assert_eq!(replayed.uid, 1);
        let (mails, uid_next) = store.folder_with_uid_next("target").await;
        assert_eq!((mails.len(), mails[0].uid, uid_next), (1, 1, 2));
        assert_eq!(ls.folder_next_uid("target").unwrap(), 2);
    }

    async fn sync_until_ready(ls: &Arc<LocalStore>, backend: OfflineBackend) -> Arc<MailStore> {
        let store = MailStore::new();
        let (stop, shutdown) = watch::channel(false);
        let (tx, mut rx) = watch::channel(false);
        let syncer = tokio::spawn(run_syncer(
            store.clone(),
            ls.clone(),
            Arc::new(backend),
            0,
            tx,
            shutdown,
        ));
        rx.changed().await.unwrap();
        stop.send(true).unwrap();
        syncer.await.unwrap();
        store
    }

    #[tokio::test]
    async fn label_list_loads_at_startup_and_refreshes_on_mail_set_update() {
        let dir = std::env::temp_dir().join(format!("tb_labels_{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
        let ls =
            Arc::new(LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap());
        let label = IdTupleGenerated::new(id("sets"), id("label"));
        let backend = |name: &str| OfflineBackend {
            listed: Some(vec![]),
            labels: vec![LabelInfo {
                id: label.clone(),
                name: name.into(),
            }],
            ..Default::default()
        };
        let store = sync_until_ready(&ls, backend("Before")).await;
        assert_eq!(store.labels().await[0].name, "Before");

        let batch = EntityUpdateBatch {
            batch_id: "batch1".into(),
            group_id: "group".into(),
            updates: vec![EntityUpdateEvent {
                application: TUTANOTA_APP.into(),
                type_id: MAIL_SET_TYPE_ID,
                instance_list_id: "sets".into(),
                instance_id: "label".into(),
                operation: Operation::Update,
                instance: None,
                blob_instance: None,
            }],
        };
        apply_batch(
            &store,
            &ls,
            &backend("After"),
            &batch,
            &mut Repairs::default(),
            &mut Repairs::default(),
        )
        .await;
        let labels = store.labels().await;
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].id, label);
        assert_eq!(labels[0].name, "After");
        assert_eq!(store.list_folders().await.len(), 1);
        drop((ls, store));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn partial_folders_publish_inbox_without_pruning_cached_folders() {
        let dir = std::env::temp_dir().join(format!("tb_folders_{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
        let ls =
            Arc::new(LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap());
        ls.write_eml("unknown", "keep").unwrap();
        let backend = || OfflineBackend {
            listed: Some(vec![mail("fresh", 1_000_000)]),
            broken_folder: true,
            ..Default::default()
        };
        let store = sync_until_ready(&ls, backend()).await;
        assert_eq!(store.list_folders().await.len(), 1);
        assert_eq!(store.folder_count(FOLDER).await, 1);
        assert!(ls.has_eml("unknown"));
        assert!(ls.get_meta(crate::store::FULL_METADATA_MARKER).is_none());
        let old = FolderInfo {
            id: "old".into(),
            imap_path: "Old".into(),
            ..folder()
        };
        store.set_folder_list(vec![old.clone()]).await;
        store.set_folder(&old.id, vec![]).await;
        ls.upsert_mail_metadata(&mail_to_metadata(&mail("unknown", 1), &old.id, 1))
            .unwrap();
        assert!(!refresh_folder_list(&store, &ls, &backend()).await);
        assert!(store.folder_by_imap_path("Old").await.is_some());
        assert!(store.folder_by_imap_path("INBOX").await.is_some());
        assert!(ls.has_eml("unknown"));
        drop((ls, store));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn partial_fallback_merges_good_mails_and_preserves_cached_mails() {
        let dir = std::env::temp_dir().join(format!("tb_fallback_{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
        let ls =
            Arc::new(LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap());
        let store = MailStore::new();
        let mut bad = mail("bad", 3);
        bad._id = None;
        let backend = |mails| OfflineBackend {
            listed: Some(mails),
            ..Default::default()
        };
        sync_folder(&store, &ls, &backend(vec![mail("cached", 1)]), &folder())
            .await
            .unwrap();
        ls.write_eml("cached", "keep").unwrap();
        ls.remember_message_id("kept@example.org", "cached")
            .unwrap();
        sync_folder(&store, &ls, &backend(vec![bad, mail("new", 2)]), &folder())
            .await
            .unwrap();
        assert_eq!(store.folder_count(FOLDER).await, 2);
        assert_eq!(ls.load_folder_metadata(FOLDER).unwrap().len(), 2);
        assert!(ls.has_eml("cached") && ls.knows_message_id("kept@example.org"));
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn legacy_orphans_survive_a_partial_listing_and_are_removed_after_retry() {
        use crate::store::FULL_METADATA_MARKER;
        let dir = std::env::temp_dir().join(format!("tb_orphans_{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
        let ls =
            Arc::new(LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap());
        ls.set_meta(FULL_METADATA_MARKER, "1").unwrap();
        ls.set_event_bus_batch_id("group", "batch0").unwrap();
        let kept = mail("kept", 1_000_000);
        ls.write_eml("kept", "body").unwrap();
        ls.write_eml("gone", "body").unwrap();
        ls.remember_message_id("gone@example.org", "gone").unwrap();
        ls.index_body("gone", "orphanword").unwrap();
        let mut incomplete = kept.clone();
        incomplete._id = None;
        let reads: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
        let backend = |archive| OfflineBackend {
            listed: Some(vec![]),
            archive: Some(vec![archive, mail("visible", 2)]),
            inbox_reads: reads.clone(),
            ..Default::default()
        };
        let store = sync_until_ready(&ls, backend(incomplete.clone())).await;
        assert_eq!(store.folder_count("archive").await, 1);
        sync_until_ready(&ls, backend(incomplete)).await;
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(ls.get_meta(FULL_METADATA_MARKER).is_none());
        assert!(ls.has_eml("gone"));
        assert!(ls.knows_message_id("gone@example.org"));
        sync_until_ready(&ls, backend(kept)).await;
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert!(ls.get_meta(crate::store::SYNC_PROGRESS).is_none());
        assert!(ls.get_meta(FULL_METADATA_MARKER).is_some());
        assert!(ls.has_eml("kept"));
        assert!(!ls.has_eml("gone"));
        assert!(!ls.knows_message_id("gone@example.org"));
        assert!(ls.search_body("orphanword").unwrap().is_empty());
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn full_sync_keeps_a_mail_moved_to_a_later_folder() {
        let dir = std::env::temp_dir().join(format!("tb_move_{}", rand::random::<u64>()));
        let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
        let ls =
            Arc::new(LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap());
        let moved = mail("moved", 1_000_000);
        ls.upsert_mail_metadata(&mail_to_metadata(&moved, FOLDER, 1))
            .unwrap();
        ls.write_eml("moved", "body").unwrap();
        ls.remember_message_id("kept@example.org", "moved").unwrap();
        let backend = OfflineBackend {
            listed: Some(vec![]),
            archive: Some(vec![moved]),
            ..Default::default()
        };
        sync_until_ready(&ls, backend).await;
        assert_eq!(
            ls.load_folder_metadata("archive").unwrap()[0].element_id,
            "moved"
        );
        assert!(ls.has_eml("moved"));
        assert!(ls.knows_message_id("kept@example.org"));
        drop(ls);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A cache as schema 4 could leave it: two mails on one UID, a UID above
    /// the folder's counter, and everything saying the cache is complete.
    /// The first start on the new schema rebuilds the mail list with fresh
    /// UIDs under a new UIDVALIDITY. The bodies stay on disk: they are made
    /// searchable again and none is asked from Tuta.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_schema_4_cache_is_rebuilt_and_keeps_its_bodies() {
        use crate::store::{FTS_BACKFILL_MARKER, FULL_METADATA_MARKER};
        let open = |dir: &std::path::Path| {
            let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
            Arc::new(LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap())
        };
        let dir = std::env::temp_dir().join(format!("tb_schema4_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();

        // Oldest first. `moved` came from a bigger folder and kept its UID 50.
        let old_uids = [("first", 1), ("twin_a", 2), ("twin_b", 2), ("moved", 50)];
        let ls = open(&dir);
        ls.allocate_folder_uids(FOLDER, &["first", "twin_a", "twin_b", "x"])
            .unwrap();
        for (i, (eid, uid)) in old_uids.iter().enumerate() {
            let m = mail(eid, 1_000_000 + i as u64);
            ls.upsert_mail_metadata(&mail_to_metadata(&m, FOLDER, *uid))
                .unwrap();
            let body = format!("Subject: s\r\nContent-Type: text/plain\r\n\r\nword{i} zanzibar");
            ls.write_eml(eid, &body).unwrap();
        }
        // Only `first` was flagged as having its body, and only it was indexed.
        ls.remember_message_id("kept@example.org", "first").unwrap();
        ls.remember_message_id("gone@example.org", "gone").unwrap();
        ls.write_eml("gone", "deleted offline").unwrap();
        ls.write_eml("file_only", "no message id").unwrap();
        ls.remember_message_id("id-only@example.org", "id_only")
            .unwrap();
        ls.mark_has_details("first").unwrap();
        ls.index_body("first", "word0 zanzibar").unwrap();
        // A body file cut short by a power loss: it no longer decrypts.
        std::fs::write(dir.join("mails").join("twin_b.eml.enc"), b"truncated").unwrap();
        ls.set_event_bus_batch_id("group", "batch0").unwrap();
        ls.set_meta(FULL_METADATA_MARKER, "1").unwrap();
        ls.set_meta(FTS_BACKFILL_MARKER, "1").unwrap();
        ls.set_meta("message_ids_backfilled_v1", "1").unwrap();
        ls.set_meta("uid_validity", "1").unwrap();
        ls.set_meta("schema_version", "4").unwrap();
        drop(ls);

        let ls = open(&dir);
        let uid_validity = ls.uid_validity().unwrap();
        assert!(uid_validity > 1);
        let store = MailStore::new();
        let listed = old_uids
            .iter()
            .enumerate()
            .rev()
            .map(|(i, (eid, _))| mail(eid, 1_000_000 + i as u64))
            .collect();
        let backend = Arc::new(OfflineBackend {
            listed: Some(listed),
            ..Default::default()
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (startup_tx, _startup_rx) = watch::channel(false);
        let syncer = tokio::spawn(run_syncer(
            store.clone(),
            ls.clone(),
            backend.clone(),
            0,
            startup_tx,
            shutdown_rx,
        ));
        let t = Instant::now();
        while ls.get_meta(FTS_BACKFILL_MARKER).is_none() {
            assert!(
                t.elapsed() < Duration::from_secs(30),
                "the body index was never rebuilt"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Let the body prefetch, which follows, look at every mail.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = shutdown_tx.send(true);
        let _ = syncer.await;

        let expected: Vec<(u32, String)> = old_uids
            .iter()
            .zip(1..)
            .map(|((eid, _), uid)| (uid, eid.to_string()))
            .collect();
        let (mails, uid_next) = store.folder_with_uid_next(FOLDER).await;
        let mut uids: Vec<(u32, String)> = mails
            .iter()
            .map(|m| (m.uid, m.mail._id.as_ref().unwrap().element_id.0.clone()))
            .collect();
        uids.sort();
        assert_eq!(uids, expected);
        assert_eq!(uid_next, 5);
        assert_eq!(ls.folder_next_uid(FOLDER).unwrap(), 5);
        assert!(!ls.has_eml("gone"));
        assert!(!ls.has_eml("file_only"));
        assert!(!ls.knows_message_id("gone@example.org"));
        assert!(!ls.knows_message_id("id-only@example.org"));
        assert!(ls.knows_message_id("kept@example.org"));

        // Every readable body is found again, flagged or not before.
        let mut found = ls.search_body("zanzibar").unwrap();
        found.sort();
        assert_eq!(found, vec!["first", "moved", "twin_a"]);
        assert_eq!(ls.search_body("word3").unwrap(), vec!["moved"]);
        let asked = backend
            .details_asked
            .load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(asked, 0, "a body kept on disk was asked from Tuta");

        // The next start is an ordinary one: nothing is dropped or renumbered.
        drop((store, ls));
        let ls = open(&dir);
        assert_eq!(ls.uid_validity().unwrap(), uid_validity);
        let rows = ls.load_folder_metadata(FOLDER).unwrap();
        // The bodies read were flagged again in one go. Only `twin_b`, which
        // does not decrypt, is left for the cache load to flag.
        let mut unflagged: Vec<&str> = rows
            .iter()
            .filter(|m| !m.has_details)
            .map(|m| m.element_id.as_str())
            .collect();
        unflagged.sort();
        assert_eq!(unflagged, vec!["twin_b"]);
        let mut on_disk: Vec<(u32, String)> = rows
            .into_iter()
            .map(|m| (m.uid as u32, m.element_id))
            .collect();
        on_disk.sort();
        assert_eq!(on_disk, expected);
        assert_eq!(ls.search_body("word3").unwrap(), vec!["moved"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The first start after a rebuild cannot list the folder (Tuta is
    /// unreachable through every retry, which is what makes this test take
    /// seconds). Nothing may then claim the cache is complete: the next
    /// start lists the folder and indexes the body it kept on disk.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_folder_whose_rebuild_failed_is_listed_and_indexed_at_the_next_start() {
        use crate::store::{FTS_BACKFILL_MARKER, FULL_METADATA_MARKER};
        async fn start(ls: &Arc<LocalStore>, listed: Option<Vec<Mail>>) -> usize {
            let listed_any = listed.is_some();
            let store = MailStore::new();
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let (startup_tx, mut startup_rx) = watch::channel(false);
            let syncer = tokio::spawn(run_syncer(
                store.clone(),
                ls.clone(),
                Arc::new(OfflineBackend {
                    listed,
                    ..Default::default()
                }),
                0,
                startup_tx,
                shutdown_rx,
            ));
            while !*startup_rx.borrow() {
                startup_rx.changed().await.unwrap();
            }
            // The body index is dealt with right after the startup signal.
            // When the folder was listed, wait for it to be marked done; when
            // it was not, give a wrong run the time to leave that marker.
            let t = Instant::now();
            while listed_any && ls.get_meta(FTS_BACKFILL_MARKER).is_none() {
                assert!(
                    t.elapsed() < Duration::from_secs(30),
                    "the body index was never rebuilt"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if !listed_any {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let _ = shutdown_tx.send(true);
            let _ = syncer.await;
            store.get_folder(FOLDER).await.len()
        }
        let open = |dir: &std::path::Path| {
            let key = GenericAesKey::Aes256(Aes256Key::from_bytes(&[9; 32]).unwrap());
            Arc::new(LocalStore::open(&dir.join("store.db"), &dir.join("mails"), key).unwrap())
        };
        let dir = std::env::temp_dir().join(format!("tb_retry_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let ls = open(&dir);
        let kept = mail("kept", 1_000_000);
        ls.write_eml("gone", "deleted offline").unwrap();
        ls.remember_message_id("gone@example.org", "gone").unwrap();
        ls.upsert_mail_metadata(&mail_to_metadata(&kept, FOLDER, 1))
            .unwrap();
        ls.write_eml(
            "kept",
            "Content-Type: text/plain\r\n\r\nA word like zanzibar.",
        )
        .unwrap();
        ls.set_event_bus_batch_id("group", "batch0").unwrap();
        ls.set_meta(FULL_METADATA_MARKER, "1").unwrap();
        ls.set_meta(FTS_BACKFILL_MARKER, "1").unwrap();
        ls.set_meta("message_ids_backfilled_v1", "1").unwrap();
        ls.set_meta("schema_version", "4").unwrap();
        drop(ls);

        let ls = open(&dir);
        assert_eq!(start(&ls, None).await, 0);
        assert!(ls.has_eml("gone"));
        assert!(ls.knows_message_id("gone@example.org"));
        assert_eq!(ls.get_meta(FULL_METADATA_MARKER), None);
        assert_eq!(ls.get_meta(FTS_BACKFILL_MARKER), None);

        // The event bus saves its cursor with the first batch it applies, so
        // from here on only the missing markers say the cache is incomplete.
        ls.set_event_bus_batch_id("group", "batch1").unwrap();
        assert_eq!(start(&ls, Some(vec![kept])).await, 1);
        assert!(!ls.has_eml("gone"));
        assert!(!ls.knows_message_id("gone@example.org"));
        assert_eq!(ls.search_body("zanzibar").unwrap(), vec!["kept"]);
        assert!(ls.get_meta(FTS_BACKFILL_MARKER).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
