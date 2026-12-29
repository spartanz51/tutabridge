//! Calendar operations composed from the public API of Tuta's Rust SDK:
//! listing calendars, loading events and alarms, and creating, replacing, and
//! deleting `CalendarEvent` entities.

use base64::Engine;
use crypto_primitives::aes::{Aes256Key, InitializationVector};
use crypto_primitives::key::GenericAesKey;
use crypto_primitives::randomizer_facade::RandomizerFacade;
use crypto_primitives::sha::sha256;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tutasdk::bindings::rest_client::{HttpMethod, RestClient, RestClientOptions};
use tutasdk::bindings::suspendable_rest_client::SuspensionBehavior;
use tutasdk::entities::generated::sys::{
    AlarmInfo, AlarmInfoTransferAggregatedType, AlarmNotificationTransferAggregatedType,
    AlarmServicePost, CalendarAdvancedRepeatRuleTransferAggregatedType, CalendarEventRef,
    CalendarEventRefTransferAggregatedType, DateWrapperTransferAggregatedType, GroupInfo,
    NotificationSessionKeyTransferAggregatedType, NotificationTransferAggregatedType,
    PushIdentifier, RepeatRuleTransferAggregatedType, UserAlarmInfo,
    UserAlarmInfoTransferAggregatedType,
};
use tutasdk::entities::generated::tutanota::{
    CalendarEvent, CalendarGroupRoot, GroupSettings, UserSettingsGroupRoot,
};
use tutasdk::entities::Entity;
use tutasdk::rest_error::HttpError;
use tutasdk::services::generated::sys::AlarmService;
use tutasdk::services::ExtraServiceParams;
use tutasdk::tutanota_constants::GroupType;
use tutasdk::{
    ApiCallError, CustomId, GeneratedId, IdTupleCustom, IdTupleGenerated, ListLoadDirection,
    LoggedInSdk,
};

/// Maximum duration (15 days in ms) of a short calendar event, and half-width
/// of the random shift applied to event element IDs (matches Tuta's
/// `DAYS_SHIFTED_MS` in `CommonCalendarUtils.ts`).
pub const DAYS_SHIFTED_MS: i64 = 15 * 24 * 60 * 60 * 1000;

/// Default calendar color when no `GroupSettings` entry exists (Tuta blue).
pub const DEFAULT_CALENDAR_COLOR: &str = "#2196f3";

/// Default name for the user's unnamed primary calendar.
pub const DEFAULT_CALENDAR_NAME: &str = "Private";

/// Page size for `CalendarEvent` range loads.
const EVENT_PAGE_SIZE: usize = 1000;

/// Tuta `ShareCapability::Read` numeric value (`"0"` in `TutanotaConstants.ts`).
const SHARE_CAPABILITY_READ: i64 = 0;

/// Attribute ID of `_permissions` on `CalendarEvent` (`tutanota.json` type 933).
const CALENDAR_EVENT_PERMISSIONS_ATTR: &str = "936";

/// Metadata for one Tuta calendar the logged-in user is a member of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarInfo {
    /// Calendar group ID (also `CalendarGroupRoot._id`).
    pub id: GeneratedId,
    /// Display name (from `GroupSettings`, `GroupInfo`, or fallback `"Private"`).
    pub name: String,
    /// Hex color with leading `#`, e.g. `#2196f3`.
    pub color: String,
    /// List ID holding short (`<= 15 days`, non-repeating) events.
    pub short_events: GeneratedId,
    /// List ID holding long (`> 15 days`) and repeating events.
    pub long_events: GeneratedId,
    /// True for read-only shared calendars and subscribed external calendars.
    pub read_only: bool,
}

/// One reminder attached to a calendar event in Tuta's compact trigger format
/// (e.g. `"5M"`, `"15M"`, `"1H"`, `"1D"`, `"1W"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmTemplate {
    pub trigger: String,
    pub alarm_identifier: String,
}

/// Calendar operations for a logged-in Tuta session.
pub struct CalendarExtensions {
    sdk: Arc<LoggedInSdk>,
    rest_client: Arc<dyn RestClient>,
    api_url: String,
    access_token: String,
}

impl CalendarExtensions {
    pub fn new(
        sdk: Arc<LoggedInSdk>,
        rest_client: Arc<dyn RestClient>,
        api_url: String,
        access_token: String,
    ) -> Self {
        Self {
            sdk,
            rest_client,
            api_url: api_url.trim_end_matches('/').to_owned(),
            access_token,
        }
    }

    /// Enumerate all calendars the user belongs to, with names, colors, list
    /// IDs, and write capability.
    pub async fn list_calendars(&self) -> Result<Vec<CalendarInfo>, ApiCallError> {
        let user = self.sdk.get_user();
        let crypto = self.sdk.mail_facade().get_crypto_entity_client();

        let group_settings: Vec<GroupSettings> = match crypto
            .load::<UserSettingsGroupRoot, _>(&user.userGroup.group)
            .await
        {
            Ok(root) => root.groupSettings,
            Err(ApiCallError::ServerResponseError {
                source: HttpError::NotFoundError,
            }) => Vec::new(),
            Err(e) => return Err(e),
        };

        let mut calendars = Vec::new();
        for membership in &user.memberships {
            if membership.groupType != Some(GroupType::Calendar as i64) {
                continue;
            }
            let group_info: GroupInfo = crypto.load(&membership.groupInfo).await?;
            let group_root: CalendarGroupRoot = crypto.load(&membership.group).await?;
            let settings = group_settings.iter().find(|s| s.group == membership.group);

            let name =
                resolve_calendar_name(&group_info.name, settings.and_then(|s| s.name.as_deref()));
            let color = normalize_calendar_color(settings.map(|s| s.color.as_str()));
            let is_external = settings.and_then(|s| s.sourceUrl.as_deref()).is_some();
            let read_only = is_external || membership.capability == Some(SHARE_CAPABILITY_READ);

            calendars.push(CalendarInfo {
                id: membership.group.clone(),
                name,
                color,
                short_events: group_root.shortEvents,
                long_events: group_root.longEvents,
                read_only,
            });
        }

        Ok(calendars)
    }

    /// Load every `CalendarEvent` from both `short_events` and `long_events`
    /// lists of `calendar`.
    pub async fn load_events(
        &self,
        calendar: &CalendarInfo,
    ) -> Result<Vec<CalendarEvent>, ApiCallError> {
        let mut short = self.load_all_custom_list(&calendar.short_events).await?;
        let mut long = self.load_all_custom_list(&calendar.long_events).await?;
        short.append(&mut long);
        Ok(short)
    }

    /// Load all `UserAlarmInfo` entities for the logged-in user so exported
    /// events can include their `VALARM` reminders.
    pub async fn load_user_alarms(&self) -> Result<Vec<UserAlarmInfo>, ApiCallError> {
        let user = self.sdk.get_user();
        let Some(alarm_list) = &user.alarmInfoList else {
            return Ok(Vec::new());
        };
        let crypto = self.sdk.mail_facade().get_crypto_entity_client();
        match crypto
            .load_all::<UserAlarmInfo>(&alarm_list.alarms, ListLoadDirection::ASC)
            .await
        {
            Ok(alarms) => Ok(alarms),
            Err(ApiCallError::ServerResponseError {
                source: HttpError::NotFoundError,
            }) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// Create a single `CalendarEvent` in `calendar` and return the saved copy
    /// with its assigned `_id`, `uid`, `hashedUid`, and ownership metadata.
    pub async fn create_event(
        &self,
        calendar: &CalendarInfo,
        event: CalendarEvent,
    ) -> Result<CalendarEvent, ApiCallError> {
        let mut used_ids = HashSet::new();
        self.create_event_avoiding(calendar, event, &mut used_ids)
            .await
    }

    /// Delete one `CalendarEvent` by its `(list_id, custom_element_id)`.
    pub async fn delete_event(&self, event_id: &IdTupleCustom) -> Result<(), ApiCallError> {
        let entity_client = self.sdk.get_entity_client();
        let type_model = entity_client.resolve_client_type_ref(&CalendarEvent::type_ref())?;
        let url = format!(
            "{}/rest/{}/{}/{}/{}",
            self.api_url,
            CalendarEvent::type_ref().app,
            type_model.name,
            event_id.list_id,
            event_id.element_id
        );
        let options = RestClientOptions {
            headers: self.auth_headers(type_model.version),
            body: None,
            suspension_behavior: Some(SuspensionBehavior::Suspend),
        };
        let response = self
            .rest_client
            .request_binary(url, HttpMethod::DELETE, options)
            .await?;
        match response.status {
            200..=299 => Ok(()),
            _ => Err(ApiCallError::ServerResponseError {
                source: HttpError::from_http_response(response.status, &response.headers)?,
            }),
        }
    }

    /// Replace existing `old_ids` with `new_events` (each with its alarm
    /// templates) in `calendar`, mirroring Tuta's
    /// `CalendarFacade.replaceCalendarEvent`: erases old entities first so
    /// `CalendarEventUidIndex` stays clean, creates every new event, and
    /// persists all attached reminders through `AlarmService`.
    pub async fn replace_events(
        &self,
        calendar: &CalendarInfo,
        old_ids: &[IdTupleCustom],
        new_events: Vec<(CalendarEvent, Vec<AlarmTemplate>)>,
    ) -> Result<(Vec<CalendarEvent>, Vec<UserAlarmInfo>), ApiCallError> {
        for old_id in old_ids {
            match self.delete_event(old_id).await {
                Ok(()) => {}
                Err(ApiCallError::ServerResponseError {
                    source: HttpError::NotFoundError,
                }) => {}
                Err(e) => return Err(e),
            }
        }
        let mut used_ids: HashSet<String> = old_ids
            .iter()
            .map(|id| id.element_id.as_str().to_owned())
            .collect();
        let mut created_with_alarms: Vec<(CalendarEvent, Vec<AlarmTemplate>)> =
            Vec::with_capacity(new_events.len());
        for (event, alarms) in new_events {
            let created = self
                .create_event_avoiding(calendar, event, &mut used_ids)
                .await?;
            created_with_alarms.push((created, alarms));
        }
        let saved_alarms = self.create_alarms(&created_with_alarms).await?;
        let created_events = created_with_alarms.into_iter().map(|(ev, _)| ev).collect();
        Ok((created_events, saved_alarms))
    }

    /// Persist reminders for newly created events via `AlarmService` (mirrors
    /// `AlarmFacade.createAlarms` in Tuta's TypeScript worker).
    async fn create_alarms(
        &self,
        events_with_alarms: &[(CalendarEvent, Vec<AlarmTemplate>)],
    ) -> Result<Vec<UserAlarmInfo>, ApiCallError> {
        if events_with_alarms
            .iter()
            .all(|(_, alarms)| alarms.is_empty())
        {
            return Ok(Vec::new());
        }

        let user = self.sdk.get_user();
        let user_id = user
            ._id
            .clone()
            .ok_or_else(|| ApiCallError::internal("Logged-in user has no _id".into()))?;
        let user_group_id = self.sdk.get_user_group_id();
        let user_group_key = self.sdk.get_current_sym_group_key(&user_group_id).await?;

        let randomizer = RandomizerFacade::from_core(rand_core::OsRng);
        let session_key: GenericAesKey = Aes256Key::generate(&randomizer).into();

        let device_keys = self
            .encrypt_notification_key_for_push_identifiers(&session_key, &randomizer)
            .await;

        let (post_data, saved_alarms) = build_alarm_service_post(
            &user_id,
            &user_group_id,
            &user_group_key.object,
            user_group_key.version as i64,
            &session_key,
            &device_keys,
            events_with_alarms,
            &randomizer,
        )?;

        self.sdk
            .get_service_executor()
            .post::<AlarmService>(
                post_data,
                ExtraServiceParams {
                    session_key: Some(session_key),
                    ..Default::default()
                },
            )
            .await?;

        Ok(saved_alarms)
    }

    /// Encrypt `notification_sk` with each registered `PushIdentifier`'s
    /// session key so mobile/desktop Tuta apps can decrypt push notifications.
    async fn encrypt_notification_key_for_push_identifiers(
        &self,
        notification_sk: &GenericAesKey,
        randomizer: &RandomizerFacade,
    ) -> Vec<(IdTupleGenerated, Vec<u8>)> {
        let user = self.sdk.get_user();
        let Some(push_list) = &user.pushIdentifierList else {
            return Vec::new();
        };
        let crypto = self.sdk.mail_facade().get_crypto_entity_client();
        let identifiers: Vec<PushIdentifier> = match crypto
            .load_all(&push_list.list, ListLoadDirection::ASC)
            .await
        {
            Ok(list) => list,
            Err(_) => return Vec::new(),
        };
        let key_loader = crypto.get_crypto_facade().get_key_loader_facade();
        let mut result = Vec::new();
        for ident in identifiers {
            let (Some(id), Some(owner_group), Some(enc_sk)) = (
                ident._id.as_ref(),
                ident._ownerGroup.as_ref(),
                ident._ownerEncSessionKey.as_ref(),
            ) else {
                continue;
            };
            let version = ident._ownerKeyVersion.unwrap_or(0).unsigned_abs();
            let Ok(group_key) = key_loader
                .load_sym_group_key(owner_group, version, None)
                .await
            else {
                continue;
            };
            let Ok(push_sk) = group_key.decrypt_aes_key(enc_sk) else {
                continue;
            };
            let encrypted =
                push_sk.encrypt_key(notification_sk, InitializationVector::generate(randomizer));
            result.push((id.clone(), encrypted));
        }
        result
    }

    async fn create_event_avoiding(
        &self,
        calendar: &CalendarInfo,
        mut event: CalendarEvent,
        used_ids: &mut HashSet<String>,
    ) -> Result<CalendarEvent, ApiCallError> {
        let randomizer = RandomizerFacade::from_core(rand_core::OsRng);
        let list_id = if is_long_event(&event) {
            calendar.long_events.clone()
        } else {
            calendar.short_events.clone()
        };

        let element_id =
            unique_event_element_id(event.startTime.as_millis(), &randomizer, used_ids);
        let uid = match event.uid.as_deref() {
            Some(u) if !u.is_empty() => u.to_owned(),
            _ => tutasdk::util::generate_event_uid(&calendar.id, event.startTime),
        };
        event.uid = Some(uid.clone());
        event.hashedUid = Some(hash_uid(&uid));

        let session_key: GenericAesKey = Aes256Key::generate(&randomizer).into();
        let group_key = self.sdk.get_current_sym_group_key(&calendar.id).await?;
        let owner_enc_session_key = group_key
            .object
            .encrypt_key(&session_key, InitializationVector::generate(&randomizer));

        event._id = Some(IdTupleCustom::new(list_id.clone(), element_id));
        event._permissions = GeneratedId::default();
        event._format = 0;
        event._ownerGroup = Some(calendar.id.clone());
        event._ownerEncSessionKey = Some(owner_enc_session_key);
        event._ownerKeyVersion = Some(group_key.version as i64);
        event._kdfNonce = None;
        event.alarmInfos = Vec::new();
        ensure_aggregate_ids(&mut event, &randomizer);

        let raw_json = self
            .sdk
            .serialize_instance_to_json(event.clone(), session_key)?;
        let body = prepare_post_body(&raw_json)?;

        let entity_client = self.sdk.get_entity_client();
        let type_model = entity_client.resolve_client_type_ref(&CalendarEvent::type_ref())?;
        let url = format!(
            "{}/rest/{}/{}/{}",
            self.api_url,
            CalendarEvent::type_ref().app,
            type_model.name,
            list_id
        );
        let mut headers = self.auth_headers(type_model.version);
        headers.insert("Content-Type".to_owned(), "application/json".to_owned());
        let options = RestClientOptions {
            headers,
            body: Some(body),
            suspension_behavior: Some(SuspensionBehavior::Suspend),
        };
        let response = self
            .rest_client
            .request_binary(url, HttpMethod::POST, options)
            .await?;
        match response.status {
            200..=299 => Ok(event),
            _ => Err(ApiCallError::ServerResponseError {
                source: HttpError::from_http_response(response.status, &response.headers)?,
            }),
        }
    }

    /// Load every element in a CustomId list (`shortEvents` or `longEvents`).
    /// Starts from `CustomId("")` (the true minimum custom ID; `EntityClient::load_all`
    /// uses `GeneratedId::min_id()` which is not smaller than all base64url IDs).
    async fn load_all_custom_list(
        &self,
        list_id: &GeneratedId,
    ) -> Result<Vec<CalendarEvent>, ApiCallError> {
        let crypto = self.sdk.mail_facade().get_crypto_entity_client();
        let mut start_id = CustomId(String::new());
        let mut all = Vec::new();
        loop {
            let page: Vec<CalendarEvent> = crypto
                .load_range(list_id, &start_id, EVENT_PAGE_SIZE, ListLoadDirection::ASC)
                .await?;
            let page_len = page.len();
            let next_start = page
                .last()
                .and_then(|e| e._id.as_ref())
                .map(|id| id.element_id.clone());
            all.extend(page);
            if page_len < EVENT_PAGE_SIZE {
                break;
            }
            match next_start {
                Some(next) if next != start_id => start_id = next,
                _ => break,
            }
        }
        Ok(all)
    }

    fn auth_headers(&self, model_version: u64) -> HashMap<String, String> {
        HashMap::from([
            ("cv".to_owned(), tutasdk::CLIENT_VERSION.to_owned()),
            ("v".to_owned(), model_version.to_string()),
            ("accessToken".to_owned(), self.access_token.clone()),
        ])
    }
}

/// Whether `event` belongs in `CalendarGroupRoot.longEvents` (matches Tuta's
/// `isLongEvent`: repeating events or events spanning more than 15 days).
pub fn is_long_event(event: &CalendarEvent) -> bool {
    event.repeatRule.is_some()
        || event
            .endTime
            .as_millis()
            .saturating_sub(event.startTime.as_millis())
            > DAYS_SHIFTED_MS as u64
}

/// SHA-256 of the UTF-8 UID bytes, matching Tuta's `hashUid` for
/// `CalendarEvent.hashedUid` and `CalendarEventUidIndex`.
pub fn hash_uid(uid: &str) -> Vec<u8> {
    sha256(uid.as_bytes())
}

/// Encode a shifted event timestamp as a Tuta `CustomId` (base64url of decimal
/// milliseconds, matching `createEventElementId` in `CommonCalendarUtils.ts`).
pub fn create_event_element_id(timestamp_ms: u64, shift_ms: i64) -> CustomId {
    let shifted = (timestamp_ms as i128 + shift_ms as i128).max(0);
    CustomId::from_custom_string(&shifted.to_string())
}

/// Generate a semi-randomized event element ID with a shift in
/// `[-DAYS_SHIFTED_MS, +DAYS_SHIFTED_MS]`.
pub fn generate_event_element_id(timestamp_ms: u64, randomizer: &RandomizerFacade) -> CustomId {
    let raw = u64::from_le_bytes(randomizer.generate_random_array::<8>());
    let span = (DAYS_SHIFTED_MS as u64) * 2 + 1;
    let offset = (raw % span) as i64 - DAYS_SHIFTED_MS;
    create_event_element_id(timestamp_ms, offset)
}

fn unique_event_element_id(
    timestamp_ms: u64,
    randomizer: &RandomizerFacade,
    used: &mut HashSet<String>,
) -> CustomId {
    for _ in 0..32 {
        let candidate = generate_event_element_id(timestamp_ms, randomizer);
        if used.insert(candidate.as_str().to_owned()) {
            return candidate;
        }
    }
    // Deterministic fallback if 32 random draws somehow collided.
    let mut ts = timestamp_ms;
    loop {
        let candidate = create_event_element_id(ts, 0);
        if used.insert(candidate.as_str().to_owned()) {
            return candidate;
        }
        ts = ts.saturating_add(1);
    }
}

/// Prepare a serialized `CalendarEvent` JSON object for HTTP `POST`: clear
/// `_permissions` (field `"936"`) to `null` while keeping the client-chosen
/// CustomId `_id` (field `"935"`).
pub fn prepare_post_body(raw_json: &str) -> Result<Vec<u8>, ApiCallError> {
    let mut value: serde_json::Value = serde_json::from_str(raw_json).map_err(|e| {
        ApiCallError::internal(format!("Invalid serialized CalendarEvent JSON: {e}"))
    })?;
    let obj = value.as_object_mut().ok_or_else(|| {
        ApiCallError::internal("Serialized CalendarEvent is not a JSON object".to_owned())
    })?;
    obj.insert(
        CALENDAR_EVENT_PERMISSIONS_ATTR.to_owned(),
        serde_json::Value::Null,
    );
    serde_json::to_vec(&value)
        .map_err(|e| ApiCallError::internal(format!("Failed to encode CalendarEvent JSON: {e}")))
}

/// Resolve a calendar's display name: per-user override in `GroupSettings`,
/// else `GroupInfo.name`, else `"Private"`.
pub fn resolve_calendar_name(group_info_name: &str, settings_name: Option<&str>) -> String {
    if let Some(name) = settings_name.map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_owned();
    }
    let trimmed = group_info_name.trim();
    if !trimmed.is_empty() {
        trimmed.to_owned()
    } else {
        DEFAULT_CALENDAR_NAME.to_owned()
    }
}

/// Normalize a Tuta calendar color (usually 6 hex digits without `#`) into
/// `#rrggbb`, falling back to [`DEFAULT_CALENDAR_COLOR`].
pub fn normalize_calendar_color(color: Option<&str>) -> String {
    let Some(raw) = color.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_CALENDAR_COLOR.to_owned();
    };
    let hex = raw.strip_prefix('#').unwrap_or(raw);
    if (hex.len() == 6 || hex.len() == 8) && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("#{hex}")
    } else {
        DEFAULT_CALENDAR_COLOR.to_owned()
    }
}

fn random_aggregate_id(randomizer: &RandomizerFacade) -> CustomId {
    CustomId(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(randomizer.generate_random_array::<4>()),
    )
}

/// Fill any missing `_id` on nested aggregates of a `CalendarEvent` before
/// serialization (Tuta requires non-null `_id` on every aggregate).
pub fn ensure_aggregate_ids(event: &mut CalendarEvent, randomizer: &RandomizerFacade) {
    if let Some(rr) = &mut event.repeatRule {
        if rr._id.is_none() {
            rr._id = Some(random_aggregate_id(randomizer));
        }
        for ex in &mut rr.excludedDates {
            if ex._id.is_none() {
                ex._id = Some(random_aggregate_id(randomizer));
            }
        }
        for adv in &mut rr.advancedRules {
            if adv._id.is_none() {
                adv._id = Some(random_aggregate_id(randomizer));
            }
        }
    }
    if let Some(org) = &mut event.organizer {
        if org._id.is_none() {
            org._id = Some(random_aggregate_id(randomizer));
        }
    }
    for att in &mut event.attendees {
        if att._id.is_none() {
            att._id = Some(random_aggregate_id(randomizer));
        }
        if att.address._id.is_none() {
            att.address._id = Some(random_aggregate_id(randomizer));
        }
    }
}

/// Build the `AlarmServicePost` payload and matching in-memory `UserAlarmInfo`
/// records for newly created events and their alarm templates.
#[allow(clippy::too_many_arguments)]
pub fn build_alarm_service_post(
    user_id: &GeneratedId,
    user_group_id: &GeneratedId,
    user_group_key: &GenericAesKey,
    user_group_key_version: i64,
    session_key: &GenericAesKey,
    device_keys: &[(IdTupleGenerated, Vec<u8>)],
    events_with_alarms: &[(CalendarEvent, Vec<AlarmTemplate>)],
    randomizer: &RandomizerFacade,
) -> Result<(AlarmServicePost, Vec<UserAlarmInfo>), ApiCallError> {
    let notification_enc_sk =
        user_group_key.encrypt_key(session_key, InitializationVector::generate(randomizer));
    let mut user_alarm_infos = Vec::new();
    let mut alarm_notifications = Vec::new();
    let mut saved_alarms = Vec::new();

    for (event, templates) in events_with_alarms {
        if templates.is_empty() {
            continue;
        }
        let event_id = event._id.as_ref().ok_or_else(|| {
            ApiCallError::internal("CalendarEvent missing _id before creating alarms".into())
        })?;

        for template in templates {
            let alarm_identifier = if template.alarm_identifier.is_empty() {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(randomizer.generate_random_array::<9>())
            } else {
                template.alarm_identifier.clone()
            };

            let alarm_info_transfer = AlarmInfoTransferAggregatedType {
                _id: Some(random_aggregate_id(randomizer)),
                trigger: template.trigger.clone(),
                alarmIdentifier: alarm_identifier.clone(),
                calendarRef: CalendarEventRefTransferAggregatedType {
                    _id: Some(random_aggregate_id(randomizer)),
                    elementId: event_id.element_id.clone(),
                    listId: event_id.list_id.clone(),
                },
                _errors: Default::default(),
            };

            let uai_enc_sk =
                user_group_key.encrypt_key(session_key, InitializationVector::generate(randomizer));
            user_alarm_infos.push(UserAlarmInfoTransferAggregatedType {
                _id: Some(random_aggregate_id(randomizer)),
                _ownerEncSessionKey: Some(uai_enc_sk),
                _ownerKeyVersion: Some(user_group_key_version),
                _kdfNonce: None,
                _ownerGroup: Some(user_group_id.clone()),
                alarmInfo: alarm_info_transfer.clone(),
            });

            let repeat_rule =
                event
                    .repeatRule
                    .as_ref()
                    .map(|rr| RepeatRuleTransferAggregatedType {
                        _id: Some(random_aggregate_id(randomizer)),
                        frequency: rr.frequency,
                        endType: rr.endType,
                        endValue: rr.endValue,
                        interval: rr.interval,
                        timeZone: rr.timeZone.clone(),
                        excludedDates: rr
                            .excludedDates
                            .iter()
                            .map(|d| DateWrapperTransferAggregatedType {
                                _id: Some(random_aggregate_id(randomizer)),
                                date: d.date,
                                _errors: Default::default(),
                            })
                            .collect(),
                        advancedRules: rr
                            .advancedRules
                            .iter()
                            .map(|a| CalendarAdvancedRepeatRuleTransferAggregatedType {
                                _id: Some(random_aggregate_id(randomizer)),
                                ruleType: a.ruleType,
                                interval: a.interval.clone(),
                                _errors: Default::default(),
                            })
                            .collect(),
                        _errors: Default::default(),
                    });

            let notification_session_keys = device_keys
                .iter()
                .map(
                    |(push_id, enc)| NotificationSessionKeyTransferAggregatedType {
                        _id: Some(random_aggregate_id(randomizer)),
                        pushIdentifier: push_id.clone(),
                        pushIdentifierSessionEncSessionKey: enc.clone(),
                    },
                )
                .collect();

            alarm_notifications.push(AlarmNotificationTransferAggregatedType {
                _id: Some(random_aggregate_id(randomizer)),
                operation: 0, // OperationType::CREATE
                summary: event.summary.clone(),
                eventStart: event.startTime,
                eventEnd: event.endTime,
                alarmInfo: alarm_info_transfer,
                repeatRule: repeat_rule,
                notificationSessionKeys: notification_session_keys,
                user: user_id.clone(),
                _errors: Default::default(),
            });

            saved_alarms.push(UserAlarmInfo {
                _id: None,
                _permissions: GeneratedId::default(),
                _format: 0,
                _ownerGroup: Some(user_group_id.clone()),
                _ownerEncSessionKey: None,
                _ownerKeyVersion: Some(user_group_key_version),
                _kdfNonce: None,
                alarmInfo: AlarmInfo {
                    _id: None,
                    trigger: template.trigger.clone(),
                    alarmIdentifier: alarm_identifier,
                    calendarRef: CalendarEventRef {
                        _id: None,
                        elementId: event_id.element_id.clone(),
                        listId: event_id.list_id.clone(),
                    },
                    _errors: Default::default(),
                },
                _errors: Default::default(),
            });
        }
    }

    let post = AlarmServicePost {
        _format: 0,
        alarmNotifications: Vec::new(),
        userAlarmInfoData: Vec::new(),
        notification: Some(NotificationTransferAggregatedType {
            _id: Some(random_aggregate_id(randomizer)),
            _ownerEncSessionKey: Some(notification_enc_sk),
            _ownerKeyVersion: Some(user_group_key_version),
            _kdfNonce: None,
            alarms: alarm_notifications,
        }),
        userAlarmInfo: user_alarm_infos,
        _errors: Default::default(),
    };
    Ok((post, saved_alarms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tutasdk::date::DateTime;
    use tutasdk::entities::generated::sys::DateWrapper;
    use tutasdk::entities::generated::tutanota::{
        AdvancedRepeatRule, CalendarEventAttendee, CalendarRepeatRule, EncryptedMailAddress,
    };

    fn sample_event(start_ms: u64, end_ms: u64) -> CalendarEvent {
        CalendarEvent {
            _id: None,
            _permissions: GeneratedId::default(),
            _format: 0,
            _ownerGroup: None,
            _ownerEncSessionKey: None,
            summary: "Standup".into(),
            description: String::new(),
            startTime: DateTime::from_millis(start_ms),
            endTime: DateTime::from_millis(end_ms),
            location: String::new(),
            uid: Some("uid-1@example.com".into()),
            hashedUid: None,
            sequence: 0,
            invitedConfidentially: None,
            recurrenceId: None,
            _ownerKeyVersion: None,
            sender: None,
            pendingInvitation: None,
            _kdfNonce: None,
            startTimeZone: None,
            endTimeZone: None,
            repeatRule: None,
            alarmInfos: vec![],
            attendees: vec![],
            organizer: None,
            _errors: Default::default(),
        }
    }

    #[test]
    fn short_vs_long_event_classification() {
        let start = 1_700_000_000_000u64;
        assert!(!is_long_event(&sample_event(start, start + 3_600_000)));
        assert!(!is_long_event(&sample_event(
            start,
            start + DAYS_SHIFTED_MS as u64
        )));
        assert!(is_long_event(&sample_event(
            start,
            start + DAYS_SHIFTED_MS as u64 + 1
        )));

        let mut repeating = sample_event(start, start + 3_600_000);
        repeating.repeatRule = Some(CalendarRepeatRule {
            _id: None,
            frequency: 0,
            endType: 0,
            endValue: None,
            interval: 1,
            timeZone: "UTC".into(),
            excludedDates: vec![],
            advancedRules: vec![],
            _errors: Default::default(),
        });
        assert!(is_long_event(&repeating));
    }

    #[test]
    fn event_element_id_encodes_shifted_timestamp() {
        let id = create_event_element_id(1_700_000_000_000, -1000);
        assert_eq!(id.to_custom_string(), "1699999999000");

        let clamped = create_event_element_id(500, -10_000);
        assert_eq!(clamped.to_custom_string(), "0");
    }

    #[test]
    fn hash_uid_matches_sha256() {
        let h = hash_uid("test-uid");
        assert_eq!(h.len(), 32);
        assert_eq!(h, sha256(b"test-uid"));
    }

    #[test]
    fn prepare_post_body_clears_permissions_and_keeps_custom_id() {
        let raw = r#"{"935":["list1","custom1"],"936":"perm","940":"enc"}"#;
        let out = prepare_post_body(raw).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["935"], serde_json::json!(["list1", "custom1"]));
        assert_eq!(parsed["936"], serde_json::Value::Null);
        assert_eq!(parsed["940"], serde_json::json!("enc"));
    }

    #[test]
    fn resolve_calendar_name_and_color_fallbacks() {
        assert_eq!(resolve_calendar_name("Work", Some("My Work")), "My Work");
        assert_eq!(resolve_calendar_name("Work", Some("  ")), "Work");
        assert_eq!(resolve_calendar_name("", None), "Private");

        assert_eq!(normalize_calendar_color(Some("ff00aa")), "#ff00aa");
        assert_eq!(normalize_calendar_color(Some("#112233")), "#112233");
        assert_eq!(
            normalize_calendar_color(Some("bad")),
            DEFAULT_CALENDAR_COLOR
        );
        assert_eq!(normalize_calendar_color(None), DEFAULT_CALENDAR_COLOR);
    }

    #[test]
    fn ensure_aggregate_ids_populates_all_nested_ids() {
        let mut ev = sample_event(1_700_000_000_000, 1_700_003_600_000);
        ev.repeatRule = Some(CalendarRepeatRule {
            _id: None,
            frequency: 1,
            endType: 0,
            endValue: None,
            interval: 1,
            timeZone: "UTC".into(),
            excludedDates: vec![DateWrapper {
                _id: None,
                date: DateTime::from_millis(1_700_000_000_000),
                _errors: Default::default(),
            }],
            advancedRules: vec![AdvancedRepeatRule {
                _id: None,
                ruleType: 2,
                interval: "MO".into(),
                _errors: Default::default(),
            }],
            _errors: Default::default(),
        });
        ev.organizer = Some(EncryptedMailAddress {
            _id: None,
            name: "Alice".into(),
            address: "alice@example.com".into(),
            _errors: Default::default(),
        });
        ev.attendees.push(CalendarEventAttendee {
            _id: None,
            status: 1,
            address: EncryptedMailAddress {
                _id: None,
                name: "Bob".into(),
                address: "bob@example.com".into(),
                _errors: Default::default(),
            },
            _errors: Default::default(),
        });
        let randomizer = RandomizerFacade::from_core(rand_core::OsRng);
        ensure_aggregate_ids(&mut ev, &randomizer);

        let rr = ev.repeatRule.as_ref().unwrap();
        assert!(rr._id.is_some());
        assert!(rr.excludedDates[0]._id.is_some());
        assert!(rr.advancedRules[0]._id.is_some());
        assert!(ev.organizer.as_ref().unwrap()._id.is_some());
        assert!(ev.attendees[0]._id.is_some());
        assert!(ev.attendees[0].address._id.is_some());
    }

    #[test]
    fn alarm_service_post_wires_notifications_and_user_alarms() {
        let mut ev = sample_event(1_700_000_000_000, 1_700_003_600_000);
        ev._id = Some(IdTupleCustom::new(
            GeneratedId("list1".into()),
            CustomId("elem1".into()),
        ));
        let randomizer = RandomizerFacade::from_core(rand_core::OsRng);
        let user_key: GenericAesKey = Aes256Key::generate(&randomizer).into();
        let session_key: GenericAesKey = Aes256Key::generate(&randomizer).into();
        let push_id = IdTupleGenerated::new(
            GeneratedId("push-list".into()),
            GeneratedId("push-1".into()),
        );
        let templates = vec![
            AlarmTemplate {
                trigger: "15M".into(),
                alarm_identifier: "alarm-1".into(),
            },
            AlarmTemplate {
                trigger: "1H".into(),
                alarm_identifier: String::new(),
            },
        ];

        let (post, saved) = build_alarm_service_post(
            &GeneratedId("user-1".into()),
            &GeneratedId("user-group".into()),
            &user_key,
            1,
            &session_key,
            &[(push_id.clone(), vec![9, 8, 7])],
            &[(ev, templates)],
            &randomizer,
        )
        .unwrap();

        assert_eq!(post.userAlarmInfo.len(), 2);
        assert_eq!(saved.len(), 2);
        assert_eq!(saved[0].alarmInfo.trigger, "15M");
        assert_eq!(saved[0].alarmInfo.alarmIdentifier, "alarm-1");
        assert_eq!(saved[1].alarmInfo.trigger, "1H");
        assert!(!saved[1].alarmInfo.alarmIdentifier.is_empty());
        assert_eq!(saved[0].alarmInfo.calendarRef.listId.as_str(), "list1");
        assert_eq!(saved[0].alarmInfo.calendarRef.elementId.as_str(), "elem1");

        let notif = post.notification.expect("notification aggregate set");
        assert_eq!(notif.alarms.len(), 2);
        assert_eq!(notif.alarms[0].operation, 0);
        assert_eq!(notif.alarms[0].notificationSessionKeys.len(), 1);
        assert_eq!(
            notif.alarms[0].notificationSessionKeys[0].pushIdentifier,
            push_id
        );
    }
}
