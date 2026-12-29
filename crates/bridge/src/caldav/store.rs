//! In-memory CalDAV store and [`CalendarBackend`] abstraction.
//!
//! Keeps per-calendar resources (grouped by `UID`), deterministic ETags/CTags,
//! and dirty markers driven by Tuta's realtime WebSocket event bus so
//! Thunderbird only fetches changed events.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use tokio::sync::RwLock;
use tutabridge_tuta::calendar::{AlarmTemplate, CalendarInfo};
use tutasdk::entities::generated::sys::UserAlarmInfo;
use tutasdk::entities::generated::tutanota::CalendarEvent;
use tutasdk::IdTupleCustom;

use super::http::percent_encode_segment;
use super::ical;

/// Backend operations needed by the CalDAV server. Implemented by
/// [`crate::tuta::TutaSession`] in production and mocked in tests.
#[async_trait::async_trait]
pub trait CalendarBackend: Send + Sync {
    async fn list_calendars(&self) -> Result<Vec<CalendarInfo>, String>;
    async fn load_events(&self, calendar: &CalendarInfo) -> Result<Vec<CalendarEvent>, String>;
    async fn load_user_alarms(&self) -> Result<Vec<UserAlarmInfo>, String>;
    async fn replace_events(
        &self,
        calendar: &CalendarInfo,
        old_ids: &[IdTupleCustom],
        new_events: Vec<(CalendarEvent, Vec<AlarmTemplate>)>,
    ) -> Result<(Vec<CalendarEvent>, Vec<UserAlarmInfo>), String>;
    async fn delete_events(&self, event_ids: &[IdTupleCustom]) -> Result<(), String>;
}

/// One CalDAV `.ics` object resource (a single UID, consisting of a progenitor
/// `CalendarEvent` and any `RECURRENCE-ID` altered instances).
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub struct CalendarResource {
    /// Filename segment inside `/dav/calendars/<cal_id>/`, e.g. `uid-1.ics`.
    pub href_name: String,
    pub uid: String,
    pub events: Vec<CalendarEvent>,
    pub ics: String,
    /// Unquoted hex ETag (SHA-256 of `ics`).
    pub etag: String,
}

impl CalendarResource {
    /// True if any event in this resource can overlap `[start_ms, end_ms)`.
    /// Repeating events are included whenever they start before `end_ms` and
    /// their exclusive `UNTIL` (if any) is after `start_ms`.
    pub fn overlaps_range(&self, start_ms: Option<u64>, end_ms: Option<u64>) -> bool {
        self.events.iter().any(|ev| {
            let ev_start = ev.startTime.as_millis();
            let ev_end = ev.endTime.as_millis().max(ev_start);
            if let Some(end) = end_ms {
                if ev_start >= end {
                    return false;
                }
            }
            if let Some(start) = start_ms {
                if let Some(rr) = &ev.repeatRule {
                    if rr.endType == 2 {
                        if let Some(until_ms) = rr.endValue.filter(|&v| v > 0) {
                            return (until_ms as u64) > start;
                        }
                    }
                    return true;
                }
                if ev_end <= start && ev_start < start {
                    return false;
                }
            }
            true
        })
    }
}

/// Cached snapshot of one Tuta calendar.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub struct CachedCalendar {
    pub info: CalendarInfo,
    pub resources: Vec<CalendarResource>,
    pub ctag: String,
}

impl CachedCalendar {
    pub fn sync_token(&self) -> String {
        format!(
            "https://tutabridge.local/sync/{}/{}",
            self.info.id, self.ctag
        )
    }

    pub fn find_by_href_name(&self, href_name: &str) -> Option<&CalendarResource> {
        self.resources.iter().find(|r| r.href_name == href_name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutOutcome {
    Created { etag: String },
    Updated { etag: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    NotFound,
    Forbidden(&'static str),
    PreconditionFailed,
    Backend(String),
}

struct DirtyFlags {
    all_calendars: bool,
    calendars: HashSet<String>,
}

struct StoreInner {
    loaded_calendars: bool,
    calendars: Vec<CachedCalendar>,
    /// Preserves the exact `.ics` filename Thunderbird chose on `PUT` for a
    /// `(calendar_id, uid)` pair across cache refreshes.
    href_overrides: HashMap<(String, String), String>,
}

/// Thread-safe, lazily-populated calendar cache invalidated by Tuta's event bus.
pub struct CalendarStore {
    dirty: Mutex<DirtyFlags>,
    inner: RwLock<StoreInner>,
}

impl Default for CalendarStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CalendarStore {
    pub fn new() -> Self {
        Self {
            dirty: Mutex::new(DirtyFlags {
                all_calendars: true,
                calendars: HashSet::new(),
            }),
            inner: RwLock::new(StoreInner {
                loaded_calendars: false,
                calendars: Vec::new(),
                href_overrides: HashMap::new(),
            }),
        }
    }

    /// Mark the calendar list and every calendar's events dirty so the next
    /// CalDAV request refreshes from Tuta.
    pub fn mark_all_dirty(&self) {
        let mut d = crate::util::lock_recover(&self.dirty);
        d.all_calendars = true;
    }

    /// Mark a single calendar group dirty (called from the WebSocket event
    /// handler on `CalendarEvent` create/update/delete).
    pub fn mark_calendar_dirty(&self, group_id: &str) {
        let mut d = crate::util::lock_recover(&self.dirty);
        d.calendars.insert(group_id.to_owned());
    }

    /// Return fresh snapshots of every calendar (reloading any dirty ones).
    pub async fn all_calendars(
        &self,
        backend: &dyn CalendarBackend,
    ) -> Result<Vec<CachedCalendar>, StoreError> {
        self.refresh_if_needed(backend, None).await?;
        let guard = self.inner.read().await;
        Ok(guard.calendars.clone())
    }

    /// Return a fresh snapshot of calendar `cal_id`.
    pub async fn calendar(
        &self,
        backend: &dyn CalendarBackend,
        cal_id: &str,
    ) -> Result<Option<CachedCalendar>, StoreError> {
        self.refresh_if_needed(backend, Some(cal_id)).await?;
        let guard = self.inner.read().await;
        Ok(guard
            .calendars
            .iter()
            .find(|c| c.info.id.as_str() == cal_id)
            .cloned())
    }

    /// Create or update one `.ics` resource in `cal_id`.
    pub async fn put_resource(
        &self,
        backend: &dyn CalendarBackend,
        cal_id: &str,
        href_name: &str,
        mut parsed_events: Vec<ical::ParsedEvent>,
        if_match: Option<&str>,
        if_none_match_star: bool,
    ) -> Result<PutOutcome, StoreError> {
        self.refresh_if_needed(backend, Some(cal_id)).await?;

        let (cal_info, existing_idx, existing_etag, old_ids, resolved_uid) = {
            let guard = self.inner.read().await;
            let cal = guard
                .calendars
                .iter()
                .find(|c| c.info.id.as_str() == cal_id)
                .ok_or(StoreError::NotFound)?;
            if cal.info.read_only {
                return Err(StoreError::Forbidden("calendar is read-only"));
            }

            let incoming_uid = parsed_events
                .iter()
                .find_map(|p| p.event.uid.as_deref().filter(|s| !s.is_empty()))
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    href_name
                        .strip_suffix(".ics")
                        .unwrap_or(href_name)
                        .to_owned()
                });

            let existing = cal
                .resources
                .iter()
                .enumerate()
                .find(|(_, r)| r.href_name == href_name || r.uid == incoming_uid);

            match existing {
                Some((idx, res)) => {
                    if if_none_match_star {
                        return Err(StoreError::PreconditionFailed);
                    }
                    if let Some(expected) = if_match {
                        if !etag_matches(expected, &res.etag) {
                            return Err(StoreError::PreconditionFailed);
                        }
                    }
                    let old_ids: Vec<IdTupleCustom> =
                        res.events.iter().filter_map(|e| e._id.clone()).collect();
                    (
                        cal.info.clone(),
                        Some(idx),
                        Some(res.etag.clone()),
                        old_ids,
                        incoming_uid,
                    )
                }
                None => {
                    if let Some(expected) = if_match {
                        if expected.trim() != "*" {
                            return Err(StoreError::PreconditionFailed);
                        }
                    }
                    (cal.info.clone(), None, None, Vec::new(), incoming_uid)
                }
            }
        };

        for parsed in &mut parsed_events {
            if parsed.event.uid.as_deref().is_none_or(str::is_empty) {
                parsed.event.uid = Some(resolved_uid.clone());
            }
        }
        let payload: Vec<(CalendarEvent, Vec<AlarmTemplate>)> = parsed_events
            .into_iter()
            .map(|p| (p.event, p.alarms))
            .collect();

        let (created, saved_alarms) = backend
            .replace_events(&cal_info, &old_ids, payload)
            .await
            .map_err(StoreError::Backend)?;

        let resource = build_resource(
            href_name.to_owned(),
            resolved_uid.clone(),
            created,
            &saved_alarms,
        );
        let new_etag = resource.etag.clone();

        let mut guard = self.inner.write().await;
        guard
            .href_overrides
            .insert((cal_id.to_owned(), resolved_uid), href_name.to_owned());
        if let Some(cal) = guard
            .calendars
            .iter_mut()
            .find(|c| c.info.id.as_str() == cal_id)
        {
            if let Some(idx) = existing_idx {
                if idx < cal.resources.len() {
                    cal.resources[idx] = resource;
                } else {
                    cal.resources.push(resource);
                }
            } else {
                cal.resources.push(resource);
            }
            cal.ctag = compute_ctag(&cal.info, &cal.resources);
        }

        if existing_etag.is_some() {
            Ok(PutOutcome::Updated { etag: new_etag })
        } else {
            Ok(PutOutcome::Created { etag: new_etag })
        }
    }

    /// Delete one `.ics` resource from `cal_id`.
    pub async fn delete_resource(
        &self,
        backend: &dyn CalendarBackend,
        cal_id: &str,
        href_name: &str,
        if_match: Option<&str>,
    ) -> Result<(), StoreError> {
        self.refresh_if_needed(backend, Some(cal_id)).await?;

        let (old_ids, uid) = {
            let guard = self.inner.read().await;
            let cal = guard
                .calendars
                .iter()
                .find(|c| c.info.id.as_str() == cal_id)
                .ok_or(StoreError::NotFound)?;
            if cal.info.read_only {
                return Err(StoreError::Forbidden("calendar is read-only"));
            }
            let res = cal
                .find_by_href_name(href_name)
                .ok_or(StoreError::NotFound)?;
            if let Some(expected) = if_match {
                if !etag_matches(expected, &res.etag) {
                    return Err(StoreError::PreconditionFailed);
                }
            }
            let ids: Vec<IdTupleCustom> = res.events.iter().filter_map(|e| e._id.clone()).collect();
            (ids, res.uid.clone())
        };

        backend
            .delete_events(&old_ids)
            .await
            .map_err(StoreError::Backend)?;

        let mut guard = self.inner.write().await;
        guard.href_overrides.remove(&(cal_id.to_owned(), uid));
        if let Some(cal) = guard
            .calendars
            .iter_mut()
            .find(|c| c.info.id.as_str() == cal_id)
        {
            cal.resources.retain(|r| r.href_name != href_name);
            cal.ctag = compute_ctag(&cal.info, &cal.resources);
        }
        Ok(())
    }

    async fn refresh_if_needed(
        &self,
        backend: &dyn CalendarBackend,
        only_calendar: Option<&str>,
    ) -> Result<(), StoreError> {
        let (need_all, dirty_set) = {
            let mut d = crate::util::lock_recover(&self.dirty);
            if d.all_calendars {
                d.all_calendars = false;
                d.calendars.clear();
                (true, HashSet::new())
            } else if let Some(cid) = only_calendar {
                let mut set = HashSet::new();
                if d.calendars.remove(cid) {
                    set.insert(cid.to_owned());
                }
                (false, set)
            } else {
                let set = std::mem::take(&mut d.calendars);
                (false, set)
            }
        };

        let loaded = self.inner.read().await.loaded_calendars;
        if !loaded || need_all {
            let infos = backend
                .list_calendars()
                .await
                .map_err(StoreError::Backend)?;
            let alarms = backend.load_user_alarms().await.unwrap_or_default();
            let overrides = self.inner.read().await.href_overrides.clone();
            let mut refreshed = Vec::with_capacity(infos.len());
            for info in infos {
                let events = backend
                    .load_events(&info)
                    .await
                    .map_err(StoreError::Backend)?;
                let resources = group_into_resources(info.id.as_str(), events, &alarms, &overrides);
                let ctag = compute_ctag(&info, &resources);
                refreshed.push(CachedCalendar {
                    info,
                    resources,
                    ctag,
                });
            }
            let mut guard = self.inner.write().await;
            guard.calendars = refreshed;
            guard.loaded_calendars = true;
            return Ok(());
        }

        if dirty_set.is_empty() {
            return Ok(());
        }

        let alarms = backend.load_user_alarms().await.unwrap_or_default();
        let (targets, overrides): (Vec<CalendarInfo>, HashMap<(String, String), String>) = {
            let guard = self.inner.read().await;
            let targets = guard
                .calendars
                .iter()
                .filter(|c| dirty_set.contains(c.info.id.as_str()))
                .map(|c| c.info.clone())
                .collect();
            (targets, guard.href_overrides.clone())
        };

        for info in targets {
            let events = backend
                .load_events(&info)
                .await
                .map_err(StoreError::Backend)?;
            let resources = group_into_resources(info.id.as_str(), events, &alarms, &overrides);
            let ctag = compute_ctag(&info, &resources);
            let mut guard = self.inner.write().await;
            if let Some(cal) = guard.calendars.iter_mut().find(|c| c.info.id == info.id) {
                cal.resources = resources;
                cal.ctag = ctag;
            }
        }
        Ok(())
    }
}

fn group_into_resources(
    cal_id: &str,
    events: Vec<CalendarEvent>,
    alarms: &[UserAlarmInfo],
    overrides: &HashMap<(String, String), String>,
) -> Vec<CalendarResource> {
    let mut order: Vec<String> = Vec::new();
    let mut by_uid: HashMap<String, Vec<CalendarEvent>> = HashMap::new();

    for ev in events {
        let uid = ev
            .uid
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                ev._id
                    .as_ref()
                    .map(|id| format!("{}-{}@tutabridge.local", id.list_id, id.element_id))
                    .unwrap_or_else(|| format!("{}@tutabridge.local", ev.startTime.as_millis()))
            });
        if !by_uid.contains_key(&uid) {
            order.push(uid.clone());
        }
        by_uid.entry(uid).or_default().push(ev);
    }

    let mut resources = Vec::with_capacity(order.len());
    for uid in order {
        let mut group = by_uid.remove(&uid).unwrap_or_default();
        // Progenitor (recurrenceId == None) first, then altered instances in
        // chronological order for deterministic serialization & ETags.
        group.sort_by_key(|e| {
            (
                e.recurrenceId.is_some(),
                e.recurrenceId.map(|d| d.as_millis()).unwrap_or(0),
                e.startTime.as_millis(),
            )
        });
        let href_name = overrides
            .get(&(cal_id.to_owned(), uid.clone()))
            .cloned()
            .unwrap_or_else(|| default_href_name(&uid));
        resources.push(build_resource(href_name, uid, group, alarms));
    }
    resources.sort_by(|a, b| a.href_name.cmp(&b.href_name));
    resources
}

fn build_resource(
    href_name: String,
    uid: String,
    events: Vec<CalendarEvent>,
    alarms: &[UserAlarmInfo],
) -> CalendarResource {
    let ics = ical::serialize_events(&events, alarms);
    let etag = sha256_hex(ics.as_bytes());
    CalendarResource {
        href_name,
        uid,
        events,
        ics,
        etag,
    }
}

pub fn default_href_name(uid: &str) -> String {
    let encoded = percent_encode_segment(uid);
    if encoded.ends_with(".ics") {
        encoded
    } else {
        format!("{encoded}.ics")
    }
}

fn compute_ctag(info: &CalendarInfo, resources: &[CalendarResource]) -> String {
    let mut material = format!("{}|{}|{}", info.id, info.name, info.color);
    let mut pairs: Vec<(&str, &str)> = resources
        .iter()
        .map(|r| (r.href_name.as_str(), r.etag.as_str()))
        .collect();
    pairs.sort_unstable();
    for (href, etag) in pairs {
        material.push('\n');
        material.push_str(href);
        material.push('=');
        material.push_str(etag);
    }
    let full = sha256_hex(material.as_bytes());
    full[..24].to_owned()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(crypto_primitives::sha::sha256(bytes))
}

/// Compare an HTTP `If-Match` header value (possibly comma-separated, weak
/// `W/"..."`, or `*`) against an unquoted `etag`.
pub fn etag_matches(header_value: &str, etag: &str) -> bool {
    for candidate in header_value.split(',') {
        let trimmed = candidate.trim();
        if trimmed == "*" {
            return true;
        }
        let unweak = trimmed
            .strip_prefix("W/")
            .or_else(|| trimmed.strip_prefix("w/"))
            .unwrap_or(trimmed);
        let unquoted = unweak.trim_matches('"');
        if unquoted == etag {
            return true;
        }
    }
    false
}
