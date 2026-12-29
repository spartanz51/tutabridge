//! Pure RFC 5545 iCalendar (`VCALENDAR`/`VEVENT`) <-> Tuta `CalendarEvent`
//! conversion, including `VTIMEZONE` resolution, `RRULE`, `EXDATE`,
//! `RECURRENCE-ID`, `ORGANIZER`/`ATTENDEE`, and `VALARM`.

use std::collections::HashMap;
use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset, Weekday};
use time_tz::{timezones, Offset, PrimitiveDateTimeExt, TimeZone, Tz};
use tutabridge_tuta::calendar::AlarmTemplate;
use tutasdk::date::DateTime;
use tutasdk::entities::generated::sys::{DateWrapper, UserAlarmInfo};
use tutasdk::entities::generated::tutanota::{
    AdvancedRepeatRule, CalendarEvent, CalendarEventAttendee, CalendarRepeatRule,
    EncryptedMailAddress,
};
use tutasdk::GeneratedId;

/// One parsed `VEVENT` paired with its parsed `VALARM` reminder templates.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub struct ParsedEvent {
    pub event: CalendarEvent,
    pub alarms: Vec<AlarmTemplate>,
}

/// Error returned when an incoming CalDAV `.ics` payload cannot be parsed into
/// valid Tuta `CalendarEvent`s.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IcalError {
    #[error("missing VCALENDAR component")]
    MissingCalendar,
    #[error("no VEVENT found in VCALENDAR")]
    NoEvents,
    #[error("missing required property: {0}")]
    MissingProperty(&'static str),
    #[error("invalid date/time value: {0}")]
    InvalidDateTime(String),
    #[error("invalid RRULE: {0}")]
    InvalidRrule(String),
    #[error("invalid duration: {0}")]
    InvalidDuration(String),
    #[error("event date before Unix epoch is not supported by Tuta")]
    PreEpochDate,
}

/// Whether `start` and `end` encode a Tuta all-day event (both UTC midnight,
/// matching `isAllDayEventByTimes` in `CommonCalendarUtils.ts`).
pub fn is_all_day_event(event: &CalendarEvent) -> bool {
    let start_s = (event.startTime.as_millis() / 1000) as i64;
    let end_s = (event.endTime.as_millis() / 1000) as i64;
    let Ok(s) = OffsetDateTime::from_unix_timestamp(start_s) else {
        return false;
    };
    let Ok(e) = OffsetDateTime::from_unix_timestamp(end_s) else {
        return false;
    };
    s.hour() == 0
        && s.minute() == 0
        && s.second() == 0
        && e.hour() == 0
        && e.minute() == 0
        && e.second() == 0
        && event.endTime.as_millis() >= event.startTime.as_millis() + 86_400_000
}

/// Serialize one or more Tuta `CalendarEvent`s sharing a `UID` (progenitor +
/// altered instances) into an RFC 5545 `VCALENDAR` suitable for CalDAV (no
/// `METHOD` property per RFC 4791 §4.1).
///
/// Deterministic: `DTSTAMP` is derived from the event's `startTime` so ETag
/// hashing and repeated `GET`s are byte-identical unless the event changes.
pub fn serialize_events(events: &[CalendarEvent], alarms: &[UserAlarmInfo]) -> String {
    let mut lines: Vec<String> = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        "PRODID:-//TutaBridge//CalDAV//EN".into(),
        "CALSCALE:GREGORIAN".into(),
    ];

    // Emit one VTIMEZONE block per distinct non-UTC IANA timezone used by
    // timed events so clients (Thunderbird, Apple Calendar) expand RRULEs
    // across DST transitions at the right local wall-clock time.
    let mut tz_order: Vec<(&str, &Tz, i32)> = Vec::new();
    for event in events {
        if is_all_day_event(event) {
            continue;
        }
        let ref_year = epoch_ms_year(event.startTime.as_millis());
        let start_tz = effective_start_tz(event);
        let end_tz = effective_end_tz(event, start_tz);
        for candidate in [start_tz, end_tz].into_iter().flatten() {
            if let Some(entry) = tz_order.iter_mut().find(|(id, _, _)| *id == candidate.0) {
                entry.2 = entry.2.min(ref_year);
            } else {
                tz_order.push((candidate.0, candidate.1, ref_year));
            }
        }
    }
    for (tzid, tz, ref_year) in tz_order {
        serialize_vtimezone(tzid, tz, ref_year, &mut lines);
    }

    for event in events {
        let mut matching_alarms: Vec<&UserAlarmInfo> = match &event._id {
            Some(id) => alarms
                .iter()
                .filter(|a| {
                    a.alarmInfo.calendarRef.listId == id.list_id
                        && a.alarmInfo.calendarRef.elementId == id.element_id
                })
                .collect(),
            None => Vec::new(),
        };
        matching_alarms.sort_by(|a, b| {
            a.alarmInfo.trigger.cmp(&b.alarmInfo.trigger).then_with(|| {
                a.alarmInfo
                    .alarmIdentifier
                    .cmp(&b.alarmInfo.alarmIdentifier)
            })
        });
        serialize_vevent(event, &matching_alarms, &mut lines);
    }
    lines.push("END:VCALENDAR".into());

    let mut out = String::new();
    for line in lines {
        fold_line(&line, &mut out);
        out.push_str("\r\n");
    }
    out
}

fn serialize_vevent(event: &CalendarEvent, alarms: &[&UserAlarmInfo], lines: &mut Vec<String>) {
    let all_day = is_all_day_event(event);
    lines.push("BEGIN:VEVENT".into());

    let uid = event
        .uid
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            event
                ._id
                .as_ref()
                .map(|id| format!("{}-{}@tutabridge.local", id.list_id, id.element_id))
                .unwrap_or_else(|| format!("{}@tutabridge.local", event.startTime.as_millis()))
        });
    lines.push(format!("UID:{uid}"));
    lines.push(format!("DTSTAMP:{}", format_utc_datetime(event.startTime)));

    let start_tz = if all_day {
        None
    } else {
        effective_start_tz(event)
    };
    let end_tz = if all_day {
        None
    } else {
        effective_end_tz(event, start_tz)
    };

    if all_day {
        lines.push(format!(
            "DTSTART;VALUE=DATE:{}",
            format_utc_date(event.startTime)
        ));
        lines.push(format!(
            "DTEND;VALUE=DATE:{}",
            format_utc_date(event.endTime)
        ));
    } else {
        match start_tz {
            Some((tzid, tz)) => lines.push(format!(
                "DTSTART;TZID={tzid}:{}",
                format_tz_datetime(event.startTime, tz)
            )),
            None => lines.push(format!("DTSTART:{}", format_utc_datetime(event.startTime))),
        }
        match end_tz {
            Some((tzid, tz)) => lines.push(format!(
                "DTEND;TZID={tzid}:{}",
                format_tz_datetime(event.endTime, tz)
            )),
            None => lines.push(format!("DTEND:{}", format_utc_datetime(event.endTime))),
        }
    }

    lines.push(format!("SEQUENCE:{}", event.sequence));
    lines.push(format!("SUMMARY:{}", escape_ical_text(&event.summary)));

    if !event.description.is_empty() {
        lines.push(format!(
            "DESCRIPTION:{}",
            escape_ical_text(&event.description)
        ));
    }
    if !event.location.is_empty() {
        lines.push(format!("LOCATION:{}", escape_ical_text(&event.location)));
    }

    if let Some(rec_id) = event.recurrenceId {
        if all_day {
            lines.push(format!(
                "RECURRENCE-ID;VALUE=DATE:{}",
                format_utc_date(rec_id)
            ));
        } else if let Some((tzid, tz)) = start_tz {
            lines.push(format!(
                "RECURRENCE-ID;TZID={tzid}:{}",
                format_tz_datetime(rec_id, tz)
            ));
        } else {
            lines.push(format!("RECURRENCE-ID:{}", format_utc_datetime(rec_id)));
        }
    } else if let Some(rr) = &event.repeatRule {
        if let Some(rrule_line) = serialize_rrule(rr, all_day) {
            lines.push(rrule_line);
        }
        if !rr.excludedDates.is_empty() {
            if all_day {
                let formatted: Vec<String> = rr
                    .excludedDates
                    .iter()
                    .map(|d| format_utc_date(d.date))
                    .collect();
                lines.push(format!("EXDATE;VALUE=DATE:{}", formatted.join(",")));
            } else if let Some((tzid, tz)) = start_tz {
                let formatted: Vec<String> = rr
                    .excludedDates
                    .iter()
                    .map(|d| format_tz_datetime(d.date, tz))
                    .collect();
                lines.push(format!("EXDATE;TZID={tzid}:{}", formatted.join(",")));
            } else {
                let formatted: Vec<String> = rr
                    .excludedDates
                    .iter()
                    .map(|d| format_utc_datetime(d.date))
                    .collect();
                lines.push(format!("EXDATE:{}", formatted.join(",")));
            }
        }
    }
    if let Some(org) = &event.organizer {
        if !org.address.is_empty() {
            if org.name.is_empty() {
                lines.push(format!("ORGANIZER:mailto:{}", org.address));
            } else {
                lines.push(format!(
                    "ORGANIZER;CN={}:mailto:{}",
                    quote_param(&org.name),
                    org.address
                ));
            }
        }
    }

    for att in &event.attendees {
        if att.address.address.is_empty() {
            continue;
        }
        let partstat = status_to_partstat(att.status);
        let cn = if att.address.name.is_empty() {
            String::new()
        } else {
            format!(";CN={}", quote_param(&att.address.name))
        };
        lines.push(format!(
            "ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT={partstat};RSVP=TRUE{cn}:mailto:{}",
            att.address.address
        ));
    }

    for alarm in alarms {
        if let Some(trigger) = tuta_trigger_to_ical(&alarm.alarmInfo.trigger) {
            lines.push("BEGIN:VALARM".into());
            lines.push("ACTION:DISPLAY".into());
            lines.push("DESCRIPTION:Reminder".into());
            lines.push(format!("TRIGGER:{trigger}"));
            lines.push("END:VALARM".into());
        }
    }

    lines.push("END:VEVENT".into());
}

fn serialize_rrule(rr: &CalendarRepeatRule, all_day: bool) -> Option<String> {
    let freq = match rr.frequency {
        0 => "DAILY",
        1 => "WEEKLY",
        2 => "MONTHLY",
        3 => "YEARLY",
        _ => return None,
    };
    let mut parts = vec![format!("FREQ={freq}")];
    if rr.interval > 1 {
        parts.push(format!("INTERVAL={}", rr.interval));
    }
    match rr.endType {
        1 => {
            if let Some(count) = rr.endValue.filter(|&v| v > 0) {
                parts.push(format!("COUNT={count}"));
            }
        }
        2 => {
            if let Some(end_ms) = rr.endValue.filter(|&v| v > 0) {
                // Tuta stores UNTIL exclusively; RFC 5545 UNTIL is inclusive.
                if all_day {
                    let inclusive_ms = (end_ms as u64).saturating_sub(86_400_000);
                    parts.push(format!(
                        "UNTIL={}",
                        format_utc_date(DateTime::from_millis(inclusive_ms))
                    ));
                } else {
                    let inclusive_ms = (end_ms as u64).saturating_sub(1_000);
                    parts.push(format!(
                        "UNTIL={}",
                        format_utc_datetime(DateTime::from_millis(inclusive_ms))
                    ));
                }
            }
        }
        _ => {}
    }

    // Group Tuta's per-value AdvancedRepeatRule rows back into RFC 5545 BY* keys.
    let mut by_order: Vec<&'static str> = Vec::new();
    let mut by_values: HashMap<&'static str, Vec<&str>> = HashMap::new();
    for adv in &rr.advancedRules {
        if let Some(key) = by_rule_type_to_ical(adv.ruleType) {
            if !by_values.contains_key(key) {
                by_order.push(key);
            }
            by_values
                .entry(key)
                .or_default()
                .push(adv.interval.as_str());
        }
    }
    for key in by_order {
        if let Some(vals) = by_values.get(key) {
            parts.push(format!("{key}={}", vals.join(",")));
        }
    }

    Some(format!("RRULE:{}", parts.join(";")))
}

fn by_rule_type_to_ical(rule_type: i64) -> Option<&'static str> {
    match rule_type {
        0 => Some("BYMINUTE"),
        1 => Some("BYHOUR"),
        2 => Some("BYDAY"),
        3 => Some("BYMONTHDAY"),
        4 => Some("BYYEARDAY"),
        5 => Some("BYWEEKNO"),
        6 => Some("BYMONTH"),
        7 => Some("BYSETPOS"),
        8 => Some("WKST"),
        _ => None,
    }
}

fn ical_to_by_rule_type(key: &str) -> Option<i64> {
    match key {
        "BYMINUTE" => Some(0),
        "BYHOUR" => Some(1),
        "BYDAY" => Some(2),
        "BYMONTHDAY" => Some(3),
        "BYYEARDAY" => Some(4),
        "BYWEEKNO" => Some(5),
        "BYMONTH" => Some(6),
        "BYSETPOS" => Some(7),
        "WKST" => Some(8),
        _ => None,
    }
}

fn status_to_partstat(status: i64) -> &'static str {
    match status {
        2 => "ACCEPTED",
        3 => "DECLINED",
        4 => "TENTATIVE",
        _ => "NEEDS-ACTION",
    }
}

fn partstat_to_status(partstat: &str) -> i64 {
    match partstat.to_ascii_uppercase().as_str() {
        "ACCEPTED" => 2,
        "DECLINED" => 3,
        "TENTATIVE" => 4,
        _ => 1,
    }
}

/// Convert Tuta's compact alarm interval (e.g. `"5M"`, `"1H"`, `"2D"`, `"1W"`)
/// into an RFC 5545 negative duration trigger (e.g. `"-PT5M"`, `"-PT1H"`,
/// `"-P2D"`, `"-P1W"`).
pub fn tuta_trigger_to_ical(trigger: &str) -> Option<String> {
    let trimmed = trigger.trim();
    if trimmed.len() < 2 {
        return None;
    }
    let unit = trimmed.chars().last()?;
    let value: u64 = trimmed[..trimmed.len() - unit.len_utf8()].parse().ok()?;
    match unit {
        'M' | 'H' => Some(format!("-PT{value}{unit}")),
        'D' | 'W' => Some(format!("-P{value}{unit}")),
        _ => None,
    }
}

fn format_utc_datetime(dt: DateTime) -> String {
    let secs = (dt.as_millis() / 1000) as i64;
    let odt = OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        odt.year(),
        odt.month() as u8,
        odt.day(),
        odt.hour(),
        odt.minute(),
        odt.second()
    )
}

fn format_utc_date(dt: DateTime) -> String {
    let secs = (dt.as_millis() / 1000) as i64;
    let odt = OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!("{:04}{:02}{:02}", odt.year(), odt.month() as u8, odt.day())
}

fn escape_ical_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\\n");
            }
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

fn unescape_ical_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(';') => out.push(';'),
                Some(',') => out.push(','),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn quote_param(value: &str) -> String {
    format!("\"{}\"", value.replace('"', ""))
}

/// Fold a single RFC 5545 content line to <= 75 octets per line, respecting
/// UTF-8 character boundaries.
fn fold_line(line: &str, out: &mut String) {
    if line.len() <= 75 {
        out.push_str(line);
        return;
    }
    let mut col = 0usize;
    let mut first = true;
    for ch in line.chars() {
        let ch_len = ch.len_utf8();
        let limit = if first { 75 } else { 74 };
        if col + ch_len > limit && col > 0 {
            out.push_str("\r\n ");
            col = 0;
            first = false;
        }
        out.push(ch);
        col += ch_len;
    }
}

// ---------------------------------------------------------------------------
// Parsing (VCALENDAR -> Vec<CalendarEvent>)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Property {
    name: String,
    params: HashMap<String, String>,
    value: String,
}

#[derive(Debug, Clone)]
struct Component {
    name: String,
    properties: Vec<Property>,
    children: Vec<Component>,
}

/// Parse an RFC 5545 `VCALENDAR` document into one or more parsed Tuta
/// events with their `VALARM` reminder templates.
pub fn parse_calendar(ics: &str) -> Result<Vec<ParsedEvent>, IcalError> {
    let unfolded = unfold_lines(ics);
    let root = parse_components(&unfolded)?;
    let vcal = root
        .into_iter()
        .find(|c| c.name == "VCALENDAR")
        .ok_or(IcalError::MissingCalendar)?;

    let timezones = parse_vtimezones(&vcal);
    let vevents: Vec<&Component> = vcal
        .children
        .iter()
        .filter(|c| c.name == "VEVENT")
        .collect();
    if vevents.is_empty() {
        return Err(IcalError::NoEvents);
    }

    let mut events = Vec::with_capacity(vevents.len());
    for vevent in vevents {
        events.push(component_to_event(vevent, &timezones)?);
    }
    Ok(events)
}

fn unfold_lines(ics: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw_line in ics.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t')) {
            if let Some(prev) = lines.last_mut() {
                prev.push_str(rest);
                continue;
            }
        }
        if !line.is_empty() {
            lines.push(line.to_owned());
        }
    }
    lines
}

fn parse_components(lines: &[String]) -> Result<Vec<Component>, IcalError> {
    let mut stack: Vec<Component> = Vec::new();
    let mut roots: Vec<Component> = Vec::new();

    for line in lines {
        let Some(prop) = parse_property(line) else {
            continue;
        };
        if prop.name == "BEGIN" {
            stack.push(Component {
                name: prop.value.trim().to_ascii_uppercase(),
                properties: Vec::new(),
                children: Vec::new(),
            });
        } else if prop.name == "END" {
            let expected = prop.value.trim().to_ascii_uppercase();
            if let Some(comp) = stack.pop() {
                if comp.name == expected {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(comp);
                    } else {
                        roots.push(comp);
                    }
                }
            }
        } else if let Some(current) = stack.last_mut() {
            current.properties.push(prop);
        }
    }
    Ok(roots)
}

fn parse_property(line: &str) -> Option<Property> {
    // Split on the first unquoted ':'.
    let mut in_quotes = false;
    let mut colon_idx = None;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let colon_idx = colon_idx?;
    let head = &line[..colon_idx];
    let value = line[colon_idx + 1..].to_owned();

    // Split `head` on unquoted ';'.
    let mut segments: Vec<&str> = Vec::new();
    let mut start = 0;
    in_quotes = false;
    for (idx, ch) in head.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                segments.push(&head[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    segments.push(&head[start..]);

    let name = segments.first()?.trim().to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    let mut params = HashMap::new();
    for param in segments.iter().skip(1) {
        if let Some((k, v)) = param.split_once('=') {
            let key = k.trim().to_ascii_uppercase();
            let val = v.trim().trim_matches('"').to_owned();
            params.insert(key, val);
        }
    }

    Some(Property {
        name,
        params,
        value,
    })
}

fn component_to_event(
    vevent: &Component,
    timezones: &TimezoneMap,
) -> Result<ParsedEvent, IcalError> {
    let dtstart_prop = find_prop(vevent, "DTSTART").ok_or(IcalError::MissingProperty("DTSTART"))?;
    let parsed_start = parse_ical_datetime(dtstart_prop, timezones)?;
    let all_day = parsed_start.all_day;
    let start_ms = to_epoch_millis(parsed_start.utc)?;

    let (end_ms, end_tz) = if let Some(dtend_prop) = find_prop(vevent, "DTEND") {
        let parsed_end = parse_ical_datetime(dtend_prop, timezones)?;
        let raw_end_ms = to_epoch_millis(parsed_end.utc)?;
        let adjusted = if raw_end_ms > start_ms {
            raw_end_ms
        } else if all_day {
            start_ms + 86_400_000
        } else {
            start_ms + 1_000
        };
        (adjusted, parsed_end.tzid)
    } else if let Some(dur_prop) = find_prop(vevent, "DURATION") {
        let dur_ms = parse_ical_duration_ms(&dur_prop.value)?;
        let end_ms = start_ms.saturating_add(dur_ms.max(if all_day { 86_400_000 } else { 1_000 }));
        (end_ms, parsed_start.tzid.clone())
    } else if all_day {
        (start_ms + 86_400_000, None)
    } else {
        (start_ms + 1_000, parsed_start.tzid.clone())
    };

    let uid = find_prop(vevent, "UID")
        .map(|p| p.value.trim().to_owned())
        .filter(|s| !s.is_empty());
    let summary = find_prop(vevent, "SUMMARY")
        .map(|p| unescape_ical_text(&p.value))
        .unwrap_or_default();
    let description = find_prop(vevent, "DESCRIPTION")
        .map(|p| unescape_ical_text(&p.value))
        .unwrap_or_default();
    let location = find_prop(vevent, "LOCATION")
        .map(|p| unescape_ical_text(&p.value))
        .unwrap_or_default();
    let sequence = find_prop(vevent, "SEQUENCE")
        .and_then(|p| p.value.trim().parse::<i64>().ok())
        .unwrap_or(0);

    let recurrence_id = match find_prop(vevent, "RECURRENCE-ID") {
        Some(prop) => {
            let parsed = parse_ical_datetime(prop, timezones)?;
            Some(DateTime::from_millis(to_epoch_millis(parsed.utc)?))
        }
        None => None,
    };

    let mut repeat_rule = if recurrence_id.is_none() {
        match find_prop(vevent, "RRULE") {
            Some(prop) => Some(parse_rrule(
                &prop.value,
                all_day,
                parsed_start.tzid.as_deref().unwrap_or("UTC"),
            )?),
            None => None,
        }
    } else {
        None
    };

    if let Some(rr) = &mut repeat_rule {
        let mut exdates = Vec::new();
        for prop in vevent.properties.iter().filter(|p| p.name == "EXDATE") {
            let tzid = prop.params.get("TZID").map(String::as_str);
            let value_type = prop.params.get("VALUE").map(String::as_str);
            for item in prop.value.split(',') {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let synthetic = Property {
                    name: "EXDATE".into(),
                    params: {
                        let mut m = HashMap::new();
                        if let Some(tz) = tzid {
                            m.insert("TZID".into(), tz.to_owned());
                        }
                        if let Some(v) = value_type {
                            m.insert("VALUE".into(), v.to_owned());
                        }
                        m
                    },
                    value: trimmed.to_owned(),
                };
                let parsed = parse_ical_datetime(&synthetic, timezones)?;
                let ms = to_epoch_millis(parsed.utc)?;
                if !exdates
                    .iter()
                    .any(|d: &DateWrapper| d.date.as_millis() == ms)
                {
                    exdates.push(DateWrapper {
                        _id: None,
                        date: DateTime::from_millis(ms),
                        _errors: Default::default(),
                    });
                }
            }
        }
        exdates.sort_by_key(|d| d.date.as_millis());
        rr.excludedDates = exdates;
    }

    let organizer = find_prop(vevent, "ORGANIZER").and_then(parse_organizer);
    let attendees: Vec<CalendarEventAttendee> = vevent
        .properties
        .iter()
        .filter(|p| p.name == "ATTENDEE")
        .filter_map(parse_attendee)
        .collect();

    let alarms = parse_valarms(vevent, start_ms, timezones);

    Ok(ParsedEvent {
        event: CalendarEvent {
            _id: None,
            _permissions: GeneratedId::default(),
            _format: 0,
            _ownerGroup: None,
            _ownerEncSessionKey: None,
            summary,
            description,
            startTime: DateTime::from_millis(start_ms),
            endTime: DateTime::from_millis(end_ms),
            location,
            uid,
            hashedUid: None,
            sequence,
            invitedConfidentially: None,
            recurrenceId: recurrence_id,
            _ownerKeyVersion: None,
            sender: None,
            pendingInvitation: None,
            _kdfNonce: None,
            startTimeZone: parsed_start.tzid,
            endTimeZone: end_tz,
            repeatRule: repeat_rule,
            alarmInfos: Vec::new(),
            attendees,
            organizer,
            _errors: Default::default(),
        },
        alarms,
    })
}

/// Parse every `VALARM` child of a `VEVENT` into Tuta `AlarmTemplate`s
/// (matching `parseAlarm` / `triggerToAlarmInterval` in Tuta's
/// `CalendarParser.ts`).
fn parse_valarms(
    vevent: &Component,
    event_start_ms: u64,
    timezones: &TimezoneMap,
) -> Vec<AlarmTemplate> {
    let mut alarms: Vec<AlarmTemplate> = Vec::new();
    for child in vevent.children.iter().filter(|c| c.name == "VALARM") {
        let Some(trigger_prop) = find_prop(child, "TRIGGER") else {
            continue;
        };
        let Some(trigger) = parse_alarm_trigger(trigger_prop, event_start_ms, timezones) else {
            continue;
        };
        if alarms.iter().any(|a| a.trigger == trigger) {
            continue;
        }
        let alarm_identifier = find_prop(child, "X-WR-ALARMUID")
            .or_else(|| find_prop(child, "UID"))
            .map(|p| p.value.trim().to_owned())
            .unwrap_or_default();
        alarms.push(AlarmTemplate {
            trigger,
            alarm_identifier,
        });
    }
    alarms
}

/// Convert an RFC 5545 `TRIGGER` property into Tuta's compact alarm interval
/// string (e.g. `"-PT15M"` -> `"15M"`, `"-P1D"` -> `"1D"`, `"-PT1H30M"` ->
/// `"90M"`, `"PT0S"` -> `"0M"`). Returns `None` for positive after-start
/// triggers or malformed values.
fn parse_alarm_trigger(
    prop: &Property,
    event_start_ms: u64,
    timezones: &TimezoneMap,
) -> Option<String> {
    let raw = prop.value.trim();
    if raw.is_empty() {
        return None;
    }
    let is_abs = prop
        .params
        .get("VALUE")
        .is_some_and(|v| v.eq_ignore_ascii_case("DATE-TIME"))
        || raw.ends_with('Z')
        || raw.ends_with('z');
    if is_abs {
        let parsed = parse_ical_datetime(prop, timezones).ok()?;
        let trigger_ms = to_epoch_millis(parsed.utc).ok()?;
        if trigger_ms > event_start_ms {
            return None;
        }
        let mins = (event_start_ms - trigger_ms) / 60_000;
        return Some(format!("{mins}M"));
    }

    // Relative duration (e.g. `-PT15M`, `-P1W`, `-PT1H30M`, `-PT0S`, `PT0S`).
    let (is_negative, rest) = if let Some(r) = raw.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = raw.strip_prefix('+') {
        (false, r)
    } else {
        (false, raw)
    };
    let body = rest.strip_prefix('P')?;
    let mut weeks: u64 = 0;
    let mut days: u64 = 0;
    let mut hours: u64 = 0;
    let mut minutes: u64 = 0;
    let mut seconds: u64 = 0;
    let mut in_time = false;
    let mut num = String::new();
    for ch in body.chars() {
        if ch == 'T' {
            in_time = true;
            continue;
        }
        if ch.is_ascii_digit() {
            num.push(ch);
            continue;
        }
        let n: u64 = num.parse().ok()?;
        num.clear();
        match (in_time, ch) {
            (false, 'W') => weeks = weeks.saturating_add(n),
            (false, 'D') => days = days.saturating_add(n),
            (true, 'H') => hours = hours.saturating_add(n),
            (true, 'M') => minutes = minutes.saturating_add(n),
            (true, 'S') => seconds = seconds.saturating_add(n),
            _ => return None,
        }
    }
    if !num.is_empty() {
        return None;
    }
    let total_secs = weeks
        .saturating_mul(7 * 86_400)
        .saturating_add(days.saturating_mul(86_400))
        .saturating_add(hours.saturating_mul(3_600))
        .saturating_add(minutes.saturating_mul(60))
        .saturating_add(seconds);
    if !is_negative && total_secs > 0 {
        // Positive trigger (after event start) is not supported by Tuta.
        return None;
    }
    if total_secs == 0 {
        return Some("0M".into());
    }
    if minutes > 0 || seconds > 0 {
        Some(format!("{}M", total_secs / 60))
    } else if hours > 0 {
        Some(format!("{}H", total_secs / 3_600))
    } else if days > 0 {
        Some(format!("{}D", total_secs / 86_400))
    } else {
        Some(format!("{}W", weeks))
    }
}

fn find_prop<'a>(comp: &'a Component, name: &str) -> Option<&'a Property> {
    comp.properties.iter().find(|p| p.name == name)
}

fn strip_mailto(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("mailto:") {
        trimmed[7..].trim().to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_organizer(prop: &Property) -> Option<EncryptedMailAddress> {
    let address = strip_mailto(&prop.value);
    if address.is_empty() {
        return None;
    }
    let name = prop.params.get("CN").cloned().unwrap_or_default();
    Some(EncryptedMailAddress {
        _id: None,
        name,
        address,
        _errors: Default::default(),
    })
}

fn parse_attendee(prop: &Property) -> Option<CalendarEventAttendee> {
    let address = strip_mailto(&prop.value);
    if address.is_empty() {
        return None;
    }
    let name = prop.params.get("CN").cloned().unwrap_or_default();
    let status = prop
        .params
        .get("PARTSTAT")
        .map(|s| partstat_to_status(s))
        .unwrap_or(1);
    Some(CalendarEventAttendee {
        _id: None,
        status,
        address: EncryptedMailAddress {
            _id: None,
            name,
            address,
            _errors: Default::default(),
        },
        _errors: Default::default(),
    })
}

fn parse_rrule(value: &str, all_day: bool, tz: &str) -> Result<CalendarRepeatRule, IcalError> {
    let mut frequency: Option<i64> = None;
    let mut interval: i64 = 1;
    let mut end_type: i64 = 0;
    let mut end_value: Option<i64> = None;
    let mut advanced_rules: Vec<AdvancedRepeatRule> = Vec::new();

    for part in value.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((k, v)) = part.split_once('=') else {
            return Err(IcalError::InvalidRrule(part.to_owned()));
        };
        let key = k.trim().to_ascii_uppercase();
        let val = v.trim();
        match key.as_str() {
            "FREQ" => {
                frequency = Some(match val.to_ascii_uppercase().as_str() {
                    "DAILY" => 0,
                    "WEEKLY" => 1,
                    "MONTHLY" => 2,
                    "YEARLY" => 3,
                    other => {
                        return Err(IcalError::InvalidRrule(format!("unsupported FREQ={other}")))
                    }
                });
            }
            "INTERVAL" => {
                interval = val
                    .parse::<i64>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| IcalError::InvalidRrule(format!("bad INTERVAL={val}")))?;
            }
            "COUNT" => {
                let count = val
                    .parse::<i64>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| IcalError::InvalidRrule(format!("bad COUNT={val}")))?;
                end_type = 1;
                end_value = Some(count);
            }
            "UNTIL" => {
                let parsed = parse_raw_datetime(val, None, false, &TimezoneMap::default())?;
                let ms = to_epoch_millis(parsed.utc)?;
                // Convert RFC 5545 inclusive UNTIL into Tuta's exclusive endValue.
                let exclusive_ms = if all_day || parsed.all_day {
                    ms.saturating_add(86_400_000)
                } else {
                    ms.saturating_add(1_000)
                };
                end_type = 2;
                end_value = Some(exclusive_ms as i64);
            }
            other => {
                if let Some(rule_type) = ical_to_by_rule_type(other) {
                    for item in val.split(',') {
                        let item = item.trim();
                        if !item.is_empty() {
                            advanced_rules.push(AdvancedRepeatRule {
                                _id: None,
                                ruleType: rule_type,
                                interval: item.to_owned(),
                                _errors: Default::default(),
                            });
                        }
                    }
                }
            }
        }
    }

    let frequency = frequency.ok_or_else(|| IcalError::InvalidRrule("missing FREQ".into()))?;
    Ok(CalendarRepeatRule {
        _id: None,
        frequency,
        endType: end_type,
        endValue: end_value,
        interval,
        timeZone: if tz.is_empty() {
            "UTC".into()
        } else {
            tz.to_owned()
        },
        excludedDates: Vec::new(),
        advancedRules: advanced_rules,
        _errors: Default::default(),
    })
}

fn parse_ical_duration_ms(raw: &str) -> Result<u64, IcalError> {
    let s = raw.trim();
    let s = s.strip_prefix('+').unwrap_or(s);
    if s.starts_with('-') {
        return Ok(0);
    }
    let Some(rest) = s.strip_prefix('P') else {
        return Err(IcalError::InvalidDuration(raw.to_owned()));
    };
    let mut total_secs: u64 = 0;
    let mut in_time = false;
    let mut num = String::new();
    for ch in rest.chars() {
        if ch == 'T' {
            in_time = true;
            continue;
        }
        if ch.is_ascii_digit() {
            num.push(ch);
            continue;
        }
        let n: u64 = num
            .parse()
            .map_err(|_| IcalError::InvalidDuration(raw.to_owned()))?;
        num.clear();
        let mult = match (in_time, ch) {
            (false, 'W') => 7 * 86_400,
            (false, 'D') => 86_400,
            (true, 'H') => 3_600,
            (true, 'M') => 60,
            (true, 'S') => 1,
            _ => return Err(IcalError::InvalidDuration(raw.to_owned())),
        };
        total_secs = total_secs.saturating_add(n.saturating_mul(mult));
    }
    Ok(total_secs.saturating_mul(1000))
}

struct ParsedDateTime {
    utc: OffsetDateTime,
    all_day: bool,
    tzid: Option<String>,
}

fn parse_ical_datetime(
    prop: &Property,
    timezones: &TimezoneMap,
) -> Result<ParsedDateTime, IcalError> {
    let tzid = prop.params.get("TZID").map(String::as_str);
    let force_date = prop
        .params
        .get("VALUE")
        .is_some_and(|v| v.eq_ignore_ascii_case("DATE"));
    parse_raw_datetime(&prop.value, tzid, force_date, timezones)
}

fn parse_raw_datetime(
    value: &str,
    tzid: Option<&str>,
    force_date: bool,
    timezones: &TimezoneMap,
) -> Result<ParsedDateTime, IcalError> {
    let v = value.trim();
    if force_date || (v.len() == 8 && v.bytes().all(|b| b.is_ascii_digit())) {
        let date = parse_yyyymmdd(&v[..8.min(v.len())])?;
        let utc = OffsetDateTime::new_utc(date, Time::MIDNIGHT);
        return Ok(ParsedDateTime {
            utc,
            all_day: true,
            tzid: None,
        });
    }

    let (core, is_utc) = match v.strip_suffix('Z').or_else(|| v.strip_suffix('z')) {
        Some(c) => (c, true),
        None => (v, false),
    };
    let (date_str, time_str) = core
        .split_once('T')
        .or_else(|| core.split_once('t'))
        .ok_or_else(|| IcalError::InvalidDateTime(value.to_owned()))?;
    let date = parse_yyyymmdd(date_str)?;
    let time = parse_hhmmss(time_str)?;
    let local = PrimitiveDateTime::new(date, time);

    if is_utc {
        return Ok(ParsedDateTime {
            utc: local.assume_utc(),
            all_day: false,
            tzid: Some("UTC".into()),
        });
    }

    if let Some(tz) = tzid {
        let offset_secs = timezones.resolve_offset_secs(tz, local).unwrap_or(0);
        let offset = UtcOffset::from_whole_seconds(offset_secs).unwrap_or(UtcOffset::UTC);
        return Ok(ParsedDateTime {
            utc: local.assume_offset(offset).to_offset(UtcOffset::UTC),
            all_day: false,
            tzid: Some(tz.to_owned()),
        });
    }

    // Floating local time without TZID: treat as UTC.
    Ok(ParsedDateTime {
        utc: local.assume_utc(),
        all_day: false,
        tzid: None,
    })
}

fn parse_yyyymmdd(s: &str) -> Result<Date, IcalError> {
    if s.len() != 8 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IcalError::InvalidDateTime(s.to_owned()));
    }
    let year: i32 = s[0..4]
        .parse()
        .map_err(|_| IcalError::InvalidDateTime(s.to_owned()))?;
    let month_num: u8 = s[4..6]
        .parse()
        .map_err(|_| IcalError::InvalidDateTime(s.to_owned()))?;
    let day: u8 = s[6..8]
        .parse()
        .map_err(|_| IcalError::InvalidDateTime(s.to_owned()))?;
    let month = Month::try_from(month_num).map_err(|_| IcalError::InvalidDateTime(s.to_owned()))?;
    Date::from_calendar_date(year, month, day).map_err(|_| IcalError::InvalidDateTime(s.to_owned()))
}

fn parse_hhmmss(s: &str) -> Result<Time, IcalError> {
    if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IcalError::InvalidDateTime(s.to_owned()));
    }
    let hour: u8 = s[0..2]
        .parse()
        .map_err(|_| IcalError::InvalidDateTime(s.to_owned()))?;
    let min: u8 = s[2..4]
        .parse()
        .map_err(|_| IcalError::InvalidDateTime(s.to_owned()))?;
    let sec: u8 = s[4..6]
        .parse()
        .map_err(|_| IcalError::InvalidDateTime(s.to_owned()))?;
    Time::from_hms(hour, min, sec).map_err(|_| IcalError::InvalidDateTime(s.to_owned()))
}

fn to_epoch_millis(dt: OffsetDateTime) -> Result<u64, IcalError> {
    let secs = dt.unix_timestamp();
    if secs < 0 {
        return Err(IcalError::PreEpochDate);
    }
    Ok((secs as u64) * 1000)
}

// ---------------------------------------------------------------------------
// VTIMEZONE resolution (handles Thunderbird's embedded VTIMEZONE definitions)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct TimezoneMap {
    zones: HashMap<String, Vec<TzObservance>>,
}

#[derive(Debug, Clone)]
struct TzObservance {
    dtstart: PrimitiveDateTime,
    offset_to: i32,
    rrule: Option<TzYearlyRule>,
    rdates: Vec<PrimitiveDateTime>,
}

#[derive(Debug, Clone)]
struct TzYearlyRule {
    month: Month,
    by_day: Option<(i8, Weekday)>,
    by_monthday: Option<u8>,
}

impl TimezoneMap {
    fn resolve_offset_secs(&self, tzid: &str, local: PrimitiveDateTime) -> Option<i32> {
        if let Some(obs_list) = self.zones.get(tzid) {
            return resolve_observances(obs_list, local);
        }
        if let Some(tz) = timezones::get_by_name(tzid) {
            if let Some(odt) = local.assume_timezone(tz).take_first() {
                return Some(odt.offset().whole_seconds());
            }
        }
        parse_fixed_tzid_offset(tzid)
    }
}

fn resolve_export_tz(raw: Option<&str>) -> Option<(&str, &'static Tz)> {
    let tzid = raw.map(str::trim).filter(|s| !s.is_empty())?;
    if tzid.eq_ignore_ascii_case("UTC")
        || tzid.eq_ignore_ascii_case("Etc/UTC")
        || tzid.eq_ignore_ascii_case("GMT")
        || tzid.eq_ignore_ascii_case("Etc/GMT")
    {
        return None;
    }
    let tz = timezones::get_by_name(tzid)?;
    Some((tzid, tz))
}

fn effective_start_tz(event: &CalendarEvent) -> Option<(&str, &'static Tz)> {
    resolve_export_tz(event.startTimeZone.as_deref())
        .or_else(|| resolve_export_tz(event.repeatRule.as_ref().map(|r| r.timeZone.as_str())))
}

fn effective_end_tz<'a>(
    event: &'a CalendarEvent,
    start_tz: Option<(&'a str, &'static Tz)>,
) -> Option<(&'a str, &'static Tz)> {
    resolve_export_tz(event.endTimeZone.as_deref()).or(start_tz)
}

fn epoch_ms_year(ms: u64) -> i32 {
    let secs = (ms / 1000) as i64;
    OffsetDateTime::from_unix_timestamp(secs)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .year()
}

fn format_tz_datetime(dt: DateTime, tz: &Tz) -> String {
    let secs = (dt.as_millis() / 1000) as i64;
    let utc = OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let offset = tz.get_offset_utc(&utc).to_utc();
    let local = utc.to_offset(offset);
    format_primitive_datetime(PrimitiveDateTime::new(local.date(), local.time()))
}

fn format_primitive_datetime(dt: PrimitiveDateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn format_utc_offset(offset: UtcOffset) -> String {
    let total = offset.whole_seconds();
    let sign = if total < 0 { '-' } else { '+' };
    let abs = total.abs();
    let hours = abs / 3600;
    let mins = (abs % 3600) / 60;
    format!("{sign}{hours:02}{mins:02}")
}

fn weekday_to_ical(w: Weekday) -> &'static str {
    match w {
        Weekday::Monday => "MO",
        Weekday::Tuesday => "TU",
        Weekday::Wednesday => "WE",
        Weekday::Thursday => "TH",
        Weekday::Friday => "FR",
        Weekday::Saturday => "SA",
        Weekday::Sunday => "SU",
    }
}

struct DstTransition {
    local_dt: PrimitiveDateTime,
    before_offset: UtcOffset,
    after_offset: UtcOffset,
    is_dst: bool,
    tzname: String,
}

fn find_year_transitions(tz: &Tz, year: i32) -> Vec<DstTransition> {
    let Some(start_date) = Date::from_calendar_date(year, Month::January, 1).ok() else {
        return Vec::new();
    };
    let Some(end_date) = Date::from_calendar_date(year + 1, Month::January, 1).ok() else {
        return Vec::new();
    };
    let start_ts = OffsetDateTime::new_utc(start_date, Time::MIDNIGHT).unix_timestamp();
    let end_ts = OffsetDateTime::new_utc(end_date, Time::MIDNIGHT).unix_timestamp();
    // 10-day step is well below any DST period while keeping probes tiny.
    let step = 10 * 86_400i64;
    let mut transitions = Vec::new();
    let mut t = start_ts;
    while t < end_ts {
        let next = (t + step).min(end_ts);
        let o1 = tz
            .get_offset_utc(&OffsetDateTime::from_unix_timestamp(t).unwrap())
            .to_utc();
        let o2 = tz
            .get_offset_utc(&OffsetDateTime::from_unix_timestamp(next).unwrap())
            .to_utc();
        if o1 != o2 {
            let mut lo = t;
            let mut hi = next;
            while lo + 1 < hi {
                let mid = lo + (hi - lo) / 2;
                let om = tz
                    .get_offset_utc(&OffsetDateTime::from_unix_timestamp(mid).unwrap())
                    .to_utc();
                if om == o1 {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let after_utc = OffsetDateTime::from_unix_timestamp(hi).unwrap();
            let after_info = tz.get_offset_utc(&after_utc);
            let local = after_utc.to_offset(o1);
            transitions.push(DstTransition {
                local_dt: PrimitiveDateTime::new(local.date(), local.time()),
                before_offset: o1,
                after_offset: after_info.to_utc(),
                is_dst: after_info.is_dst(),
                tzname: after_info.name().to_owned(),
            });
        }
        t = next;
    }
    transitions
}

/// Emit an RFC 5545 `VTIMEZONE` component for `tzid` starting at `ref_year - 1`
/// so both `STANDARD` and `DAYLIGHT` observances are already active before any
/// occurrence in `ref_year` or later.
fn serialize_vtimezone(tzid: &str, tz: &Tz, ref_year: i32, lines: &mut Vec<String>) {
    let base_year = (ref_year - 1).max(1970);
    let base_transitions = find_year_transitions(tz, base_year);
    let next_transitions = find_year_transitions(tz, base_year + 1);

    lines.push("BEGIN:VTIMEZONE".into());
    lines.push(format!("TZID:{tzid}"));

    if base_transitions.is_empty() {
        let probe = Date::from_calendar_date(ref_year, Month::January, 1)
            .map(|d| OffsetDateTime::new_utc(d, Time::MIDNIGHT))
            .unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let off = tz.get_offset_utc(&probe);
        let off_str = format_utc_offset(off.to_utc());
        lines.push("BEGIN:STANDARD".into());
        lines.push("DTSTART:19700101T000000".into());
        lines.push(format!("TZOFFSETFROM:{off_str}"));
        lines.push(format!("TZOFFSETTO:{off_str}"));
        if !off.name().is_empty() {
            lines.push(format!("TZNAME:{}", off.name()));
        }
        lines.push("END:STANDARD".into());
    } else {
        for tr in &base_transitions {
            let comp = if tr.is_dst { "DAYLIGHT" } else { "STANDARD" };
            lines.push(format!("BEGIN:{comp}"));
            lines.push(format!(
                "TZOFFSETFROM:{}",
                format_utc_offset(tr.before_offset)
            ));
            lines.push(format!("TZOFFSETTO:{}", format_utc_offset(tr.after_offset)));
            if !tr.tzname.is_empty() {
                lines.push(format!("TZNAME:{}", tr.tzname));
            }
            lines.push(format!(
                "DTSTART:{}",
                format_primitive_datetime(tr.local_dt)
            ));

            if let Some(next_tr) = next_transitions
                .iter()
                .find(|n| n.is_dst == tr.is_dst && n.local_dt.month() == tr.local_dt.month())
            {
                let month_num = tr.local_dt.month() as u8;
                let wd = tr.local_dt.weekday();
                let is_last_1 = tr.local_dt.day() + 7 > tr.local_dt.month().length(base_year);
                let is_last_2 =
                    next_tr.local_dt.day() + 7 > next_tr.local_dt.month().length(base_year + 1);
                let nth_1 = (tr.local_dt.day() - 1) / 7 + 1;
                let nth_2 = (next_tr.local_dt.day() - 1) / 7 + 1;
                if wd == next_tr.local_dt.weekday() && is_last_1 && is_last_2 {
                    lines.push(format!(
                        "RRULE:FREQ=YEARLY;BYMONTH={month_num};BYDAY=-1{}",
                        weekday_to_ical(wd)
                    ));
                } else if wd == next_tr.local_dt.weekday() && nth_1 == nth_2 {
                    lines.push(format!(
                        "RRULE:FREQ=YEARLY;BYMONTH={month_num};BYDAY={nth_1}{}",
                        weekday_to_ical(wd)
                    ));
                } else if tr.local_dt.day() == next_tr.local_dt.day() {
                    lines.push(format!(
                        "RRULE:FREQ=YEARLY;BYMONTH={month_num};BYMONTHDAY={}",
                        tr.local_dt.day()
                    ));
                } else {
                    lines.push(format!(
                        "RDATE:{}",
                        format_primitive_datetime(next_tr.local_dt)
                    ));
                }
            }
            lines.push(format!("END:{comp}"));
        }
    }

    lines.push("END:VTIMEZONE".into());
}

fn parse_vtimezones(vcal: &Component) -> TimezoneMap {
    let mut zones = HashMap::new();
    for vtz in vcal.children.iter().filter(|c| c.name == "VTIMEZONE") {
        let Some(tzid) = find_prop(vtz, "TZID").map(|p| p.value.trim().to_owned()) else {
            continue;
        };
        let mut observances = Vec::new();
        for sub in vtz
            .children
            .iter()
            .filter(|c| c.name == "STANDARD" || c.name == "DAYLIGHT")
        {
            let Some(offset_to) =
                find_prop(sub, "TZOFFSETTO").and_then(|p| parse_tz_offset(&p.value))
            else {
                continue;
            };
            let Some(dtstart) = find_prop(sub, "DTSTART").and_then(|p| parse_local_dt(&p.value))
            else {
                continue;
            };
            let rrule = find_prop(sub, "RRULE").and_then(|p| parse_tz_rrule(&p.value, dtstart));
            let mut rdates = Vec::new();
            for rdate in sub.properties.iter().filter(|p| p.name == "RDATE") {
                for item in rdate.value.split(',') {
                    if let Some(dt) = parse_local_dt(item.trim()) {
                        rdates.push(dt);
                    }
                }
            }
            observances.push(TzObservance {
                dtstart,
                offset_to,
                rrule,
                rdates,
            });
        }
        if !observances.is_empty() {
            zones.insert(tzid, observances);
        }
    }
    TimezoneMap { zones }
}

fn resolve_observances(observances: &[TzObservance], local: PrimitiveDateTime) -> Option<i32> {
    let target_year = local.year();
    let mut best: Option<(PrimitiveDateTime, i32)> = None;

    for obs in observances {
        let mut consider = |transition: PrimitiveDateTime| {
            if transition <= local && best.is_none_or(|(prev, _)| transition > prev) {
                best = Some((transition, obs.offset_to));
            }
        };

        consider(obs.dtstart);
        for &rdate in &obs.rdates {
            consider(rdate);
        }
        if let Some(rule) = &obs.rrule {
            // Check previous year and target year to find the most recent
            // transition on or before `local`.
            for year in [target_year - 1, target_year] {
                if year < obs.dtstart.year() {
                    continue;
                }
                if let Some(date) = resolve_yearly_rule_date(year, rule) {
                    consider(PrimitiveDateTime::new(date, obs.dtstart.time()));
                }
            }
        }
    }

    best.map(|(_, offset)| offset)
        .or_else(|| observances.first().map(|o| o.offset_to))
}

fn resolve_yearly_rule_date(year: i32, rule: &TzYearlyRule) -> Option<Date> {
    if let Some((nth, weekday)) = rule.by_day {
        nth_weekday_of_month(year, rule.month, nth, weekday)
    } else if let Some(day) = rule.by_monthday {
        Date::from_calendar_date(year, rule.month, day).ok()
    } else {
        None
    }
}

fn nth_weekday_of_month(year: i32, month: Month, nth: i8, weekday: Weekday) -> Option<Date> {
    if nth == 0 {
        return None;
    }
    if nth > 0 {
        let first = Date::from_calendar_date(year, month, 1).ok()?;
        let diff = (weekday.number_days_from_monday() as i8
            - first.weekday().number_days_from_monday() as i8)
            .rem_euclid(7) as i64;
        let target = first + Duration::days(diff + i64::from(nth - 1) * 7);
        (target.month() == month).then_some(target)
    } else {
        let days = month.length(year);
        let last = Date::from_calendar_date(year, month, days).ok()?;
        let diff = (last.weekday().number_days_from_monday() as i8
            - weekday.number_days_from_monday() as i8)
            .rem_euclid(7) as i64;
        let target = last - Duration::days(diff + i64::from((-nth) - 1) * 7);
        (target.month() == month).then_some(target)
    }
}

fn parse_tz_rrule(value: &str, dtstart: PrimitiveDateTime) -> Option<TzYearlyRule> {
    let mut is_yearly = false;
    let mut month = dtstart.month();
    let mut by_day = None;
    let mut by_monthday = None;

    for part in value.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_uppercase();
        let val = v.trim().to_ascii_uppercase();
        match key.as_str() {
            "FREQ" if val == "YEARLY" => is_yearly = true,
            "BYMONTH" => {
                if let Some(m) = val.parse::<u8>().ok().and_then(|n| Month::try_from(n).ok()) {
                    month = m;
                }
            }
            "BYDAY" => {
                by_day = parse_byday_token(&val);
            }
            "BYMONTHDAY" => {
                by_monthday = val.parse::<u8>().ok();
            }
            _ => {}
        }
    }

    if !is_yearly {
        return None;
    }
    if by_day.is_none() && by_monthday.is_none() {
        by_monthday = Some(dtstart.day());
    }
    Some(TzYearlyRule {
        month,
        by_day,
        by_monthday,
    })
}

fn parse_byday_token(token: &str) -> Option<(i8, Weekday)> {
    if token.len() < 2 {
        return None;
    }
    let (num_part, day_part) = token.split_at(token.len() - 2);
    let weekday = match day_part {
        "MO" => Weekday::Monday,
        "TU" => Weekday::Tuesday,
        "WE" => Weekday::Wednesday,
        "TH" => Weekday::Thursday,
        "FR" => Weekday::Friday,
        "SA" => Weekday::Saturday,
        "SU" => Weekday::Sunday,
        _ => return None,
    };
    let nth = if num_part.is_empty() {
        1
    } else {
        num_part.parse::<i8>().ok()?
    };
    Some((nth, weekday))
}

fn parse_tz_offset(raw: &str) -> Option<i32> {
    let s = raw.trim();
    let (sign, rest) = if let Some(r) = s.strip_prefix('+') {
        (1i32, r)
    } else {
        (-1i32, s.strip_prefix('-')?)
    };
    if rest.len() < 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i32 = rest[0..2].parse().ok()?;
    let mins: i32 = rest[2..4].parse().ok()?;
    let secs: i32 = if rest.len() >= 6 {
        rest[4..6].parse().ok()?
    } else {
        0
    };
    Some(sign * (hours * 3600 + mins * 60 + secs))
}

fn parse_local_dt(raw: &str) -> Option<PrimitiveDateTime> {
    let v = raw.trim().trim_end_matches(['Z', 'z']);
    let (d, t) = v.split_once('T').or_else(|| v.split_once('t'))?;
    let date = parse_yyyymmdd(d).ok()?;
    let time = parse_hhmmss(t).ok()?;
    Some(PrimitiveDateTime::new(date, time))
}

fn parse_fixed_tzid_offset(tzid: &str) -> Option<i32> {
    let upper = tzid.trim().to_ascii_uppercase();
    if matches!(upper.as_str(), "UTC" | "ETC/UTC" | "GMT" | "ETC/GMT" | "Z") {
        return Some(0);
    }
    // `Etc/GMT+X` uses POSIX sign inversion (Etc/GMT-2 == UTC+02:00).
    if let Some(rest) = upper.strip_prefix("ETC/GMT") {
        let sign = if rest.starts_with('-') {
            1
        } else if rest.starts_with('+') {
            -1
        } else {
            return None;
        };
        let hours: i32 = rest[1..].parse().ok()?;
        return Some(sign * hours * 3600);
    }
    // `UTC+02:00`, `GMT-0500`, etc.
    let rest = upper
        .strip_prefix("UTC")
        .or_else(|| upper.strip_prefix("GMT"))?;
    let compact = rest.replace(':', "");
    parse_tz_offset(&compact)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tutasdk::entities::generated::sys::{AlarmInfo, CalendarEventRef};
    use tutasdk::{CustomId, IdTupleCustom};

    fn utc_ms(year: i32, month: u8, day: u8, h: u8, m: u8, s: u8) -> u64 {
        let d = Date::from_calendar_date(year, Month::try_from(month).unwrap(), day).unwrap();
        let t = Time::from_hms(h, m, s).unwrap();
        (OffsetDateTime::new_utc(d, t).unix_timestamp() as u64) * 1000
    }

    #[test]
    fn roundtrip_timed_event_with_attendees_and_rrule() {
        let mut ev = CalendarEvent {
            _id: Some(IdTupleCustom::new(
                GeneratedId("list1".into()),
                CustomId("elem1".into()),
            )),
            _permissions: GeneratedId::default(),
            _format: 0,
            _ownerGroup: Some(GeneratedId("cal1".into())),
            _ownerEncSessionKey: None,
            summary: "Weekly sync; team, review".into(),
            description: "Line 1\nLine 2\\end".into(),
            startTime: DateTime::from_millis(utc_ms(2026, 6, 15, 14, 30, 0)),
            endTime: DateTime::from_millis(utc_ms(2026, 6, 15, 15, 30, 0)),
            location: "Room A, Floor 2".into(),
            uid: Some("sync-123@example.com".into()),
            hashedUid: None,
            sequence: 2,
            invitedConfidentially: None,
            recurrenceId: None,
            _ownerKeyVersion: None,
            sender: None,
            pendingInvitation: None,
            _kdfNonce: None,
            startTimeZone: Some("UTC".into()),
            endTimeZone: Some("UTC".into()),
            repeatRule: Some(CalendarRepeatRule {
                _id: None,
                frequency: 1, // WEEKLY
                endType: 1,   // COUNT
                endValue: Some(10),
                interval: 2,
                timeZone: "UTC".into(),
                excludedDates: vec![DateWrapper {
                    _id: None,
                    date: DateTime::from_millis(utc_ms(2026, 6, 29, 14, 30, 0)),
                    _errors: Default::default(),
                }],
                advancedRules: vec![
                    AdvancedRepeatRule {
                        _id: None,
                        ruleType: 2, // BYDAY
                        interval: "MO".into(),
                        _errors: Default::default(),
                    },
                    AdvancedRepeatRule {
                        _id: None,
                        ruleType: 2,
                        interval: "WE".into(),
                        _errors: Default::default(),
                    },
                ],
                _errors: Default::default(),
            }),
            alarmInfos: vec![],
            attendees: vec![CalendarEventAttendee {
                _id: None,
                status: 2, // ACCEPTED
                address: EncryptedMailAddress {
                    _id: None,
                    name: "Bob".into(),
                    address: "bob@example.com".into(),
                    _errors: Default::default(),
                },
                _errors: Default::default(),
            }],
            organizer: Some(EncryptedMailAddress {
                _id: None,
                name: "Alice".into(),
                address: "alice@example.com".into(),
                _errors: Default::default(),
            }),
            _errors: Default::default(),
        };

        let alarm = UserAlarmInfo {
            _id: None,
            _permissions: GeneratedId::default(),
            _format: 0,
            _ownerGroup: None,
            _ownerEncSessionKey: None,
            _ownerKeyVersion: None,
            _kdfNonce: None,
            alarmInfo: AlarmInfo {
                _id: None,
                trigger: "15M".into(),
                alarmIdentifier: "a1".into(),
                calendarRef: CalendarEventRef {
                    _id: None,
                    listId: GeneratedId("list1".into()),
                    elementId: CustomId("elem1".into()),
                },
                _errors: Default::default(),
            },
            _errors: Default::default(),
        };

        let ics = serialize_events(&[ev.clone()], &[alarm]);
        assert!(
            !ics.contains("METHOD:"),
            "CalDAV VCALENDAR must omit METHOD"
        );
        assert!(ics.contains("TRIGGER:-PT15M"));
        assert!(ics.contains("RRULE:FREQ=WEEKLY;INTERVAL=2;COUNT=10;BYDAY=MO,WE"));

        let parsed = parse_calendar(&ics).unwrap();
        assert_eq!(parsed.len(), 1);
        let p = &parsed[0].event;
        assert_eq!(parsed[0].alarms.len(), 1);
        assert_eq!(parsed[0].alarms[0].trigger, "15M");
        assert_eq!(p.summary, ev.summary);
        assert_eq!(p.description, ev.description);
        assert_eq!(p.location, ev.location);
        assert_eq!(p.uid, ev.uid);
        assert_eq!(p.sequence, 2);
        assert_eq!(p.startTime, ev.startTime);
        assert_eq!(p.endTime, ev.endTime);

        let rr = p.repeatRule.as_ref().unwrap();
        assert_eq!(rr.frequency, 1);
        assert_eq!(rr.interval, 2);
        assert_eq!(rr.endType, 1);
        assert_eq!(rr.endValue, Some(10));
        assert_eq!(rr.excludedDates.len(), 1);
        assert_eq!(
            rr.excludedDates[0].date.as_millis(),
            utc_ms(2026, 6, 29, 14, 30, 0)
        );
        assert_eq!(rr.advancedRules.len(), 2);

        assert_eq!(p.organizer.as_ref().unwrap().address, "alice@example.com");
        assert_eq!(p.attendees.len(), 1);
        assert_eq!(p.attendees[0].status, 2);
        assert_eq!(p.attendees[0].address.name, "Bob");

        // All-day event test
        ev.startTime = DateTime::from_millis(utc_ms(2026, 12, 25, 0, 0, 0));
        ev.endTime = DateTime::from_millis(utc_ms(2026, 12, 26, 0, 0, 0));
        ev.repeatRule = None;
        let all_day_ics = serialize_events(&[ev], &[]);
        assert!(all_day_ics.contains("DTSTART;VALUE=DATE:20261225"));
        assert!(all_day_ics.contains("DTEND;VALUE=DATE:20261226"));
        let all_day_parsed = parse_calendar(&all_day_ics).unwrap();
        assert!(is_all_day_event(&all_day_parsed[0].event));
        assert_eq!(
            all_day_parsed[0].event.startTime.as_millis(),
            utc_ms(2026, 12, 25, 0, 0, 0)
        );
        assert_eq!(
            all_day_parsed[0].event.endTime.as_millis(),
            utc_ms(2026, 12, 26, 0, 0, 0)
        );
    }

    #[test]
    fn parses_thunderbird_vtimezone_summer_and_winter_dst() {
        let ics = "\
BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
PRODID:-//Mozilla.org/NONSGML Mozilla Calendar V1.1//EN\r\n\
BEGIN:VTIMEZONE\r\n\
TZID:Europe/Berlin\r\n\
BEGIN:DAYLIGHT\r\n\
TZOFFSETFROM:+0100\r\n\
TZOFFSETTO:+0200\r\n\
TZNAME:CEST\r\n\
DTSTART:19700329T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n\
END:DAYLIGHT\r\n\
BEGIN:STANDARD\r\n\
TZOFFSETFROM:+0200\r\n\
TZOFFSETTO:+0100\r\n\
TZNAME:CET\r\n\
DTSTART:19701025T030000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n\
END:STANDARD\r\n\
END:VTIMEZONE\r\n\
BEGIN:VEVENT\r\n\
UID:summer-event@tb\r\n\
SUMMARY:Summer meeting\r\n\
DTSTART;TZID=Europe/Berlin:20260715T100000\r\n\
DTEND;TZID=Europe/Berlin:20260715T110000\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:winter-event@tb\r\n\
SUMMARY:Winter meeting\r\n\
DTSTART;TZID=Europe/Berlin:20261215T100000\r\n\
DTEND;TZID=Europe/Berlin:20261215T110000\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

        let events = parse_calendar(ics).unwrap();
        assert_eq!(events.len(), 2);
        // July in Berlin is CEST (+02:00) -> 10:00 local == 08:00 UTC.
        assert_eq!(
            events[0].event.startTime.as_millis(),
            utc_ms(2026, 7, 15, 8, 0, 0)
        );
        assert_eq!(
            events[0].event.startTimeZone.as_deref(),
            Some("Europe/Berlin")
        );
        // December in Berlin is CET (+01:00) -> 10:00 local == 09:00 UTC.
        assert_eq!(
            events[1].event.startTime.as_millis(),
            utc_ms(2026, 12, 15, 9, 0, 0)
        );
    }

    #[test]
    fn parses_folded_lines_and_until_exclusive_conversion() {
        let ics = concat!(
            "BEGIN:VCALENDAR\r\n",
            "VERSION:2.0\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:folded-1\r\n",
            "SUMMARY:Very long summary \r\n",
            " that continues on the next line\r\n",
            "DTSTART;VALUE=DATE:20260101\r\n",
            "RRULE:FREQ=DAILY;UNTIL=20260105\r\n",
            "END:VEVENT\r\n",
            "END:VCALENDAR\r\n",
        );

        let parsed = parse_calendar(ics).unwrap();
        assert_eq!(
            parsed[0].event.summary,
            "Very long summary that continues on the next line"
        );
        // Default 1-day duration for DATE without DTEND.
        assert_eq!(
            parsed[0].event.endTime.as_millis(),
            utc_ms(2026, 1, 2, 0, 0, 0)
        );
        let rr = parsed[0].event.repeatRule.as_ref().unwrap();
        assert_eq!(rr.endType, 2);
        // Exclusive endValue is 2026-01-06 00:00Z.
        assert_eq!(rr.endValue, Some(utc_ms(2026, 1, 6, 0, 0, 0) as i64));

        // Round-trip back to RFC 5545 inclusive UNTIL=20260105.
        let exported = serialize_events(&[parsed[0].event.clone()], &[]);
        assert!(exported.contains("RRULE:FREQ=DAILY;UNTIL=20260105"));
    }
    #[test]
    fn parses_duration_and_rejects_pre_epoch() {
        let ics = "\
BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:dur-1\r\n\
SUMMARY:Quick call\r\n\
DTSTART:20260501T120000Z\r\n\
DURATION:PT45M\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
        let parsed = parse_calendar(ics).unwrap();
        assert_eq!(
            parsed[0].event.endTime.as_millis(),
            utc_ms(2026, 5, 1, 12, 45, 0)
        );
        let pre_epoch = "\
BEGIN:VCALENDAR\r\n\
BEGIN:VEVENT\r\n\
UID:old\r\n\
DTSTART:19690101T000000Z\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
        assert_eq!(
            parse_calendar(pre_epoch).unwrap_err(),
            IcalError::PreEpochDate
        );
    }

    #[test]
    fn parses_relative_and_absolute_valarms_and_skips_positive_triggers() {
        let ics = concat!(
            "BEGIN:VCALENDAR\r\n",
            "VERSION:2.0\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:alarm-test\r\n",
            "SUMMARY:Flight\r\n",
            "DTSTART:20260810T100000Z\r\n",
            "DTEND:20260810T120000Z\r\n",
            "BEGIN:VALARM\r\n",
            "ACTION:DISPLAY\r\n",
            "TRIGGER:-PT1H30M\r\n",
            "END:VALARM\r\n",
            "BEGIN:VALARM\r\n",
            "ACTION:DISPLAY\r\n",
            "TRIGGER:-P1D\r\n",
            "END:VALARM\r\n",
            "BEGIN:VALARM\r\n",
            "ACTION:DISPLAY\r\n",
            "TRIGGER;VALUE=DATE-TIME:20260810T093000Z\r\n",
            "END:VALARM\r\n",
            "BEGIN:VALARM\r\n",
            "ACTION:DISPLAY\r\n",
            "TRIGGER:PT10M\r\n",
            "END:VALARM\r\n",
            "END:VEVENT\r\n",
            "END:VCALENDAR\r\n",
        );
        let parsed = parse_calendar(ics).unwrap();
        let triggers: Vec<&str> = parsed[0]
            .alarms
            .iter()
            .map(|a| a.trigger.as_str())
            .collect();
        assert_eq!(triggers, vec!["90M", "1D", "30M"]);
    }

    #[test]
    fn weekly_berlin_series_spanning_dst_preserves_tzid_and_local_hour() {
        // Weekly 09:00 Europe/Berlin meeting starting 2026-03-22 (CET +01:00 = 08:00Z),
        // spanning the 2026-03-29 DST transition into CEST (+02:00 = 07:00Z).
        let ev = CalendarEvent {
            _id: Some(IdTupleCustom::new(
                GeneratedId("long1".into()),
                CustomId("elem-dst".into()),
            )),
            _permissions: GeneratedId::default(),
            _format: 0,
            _ownerGroup: Some(GeneratedId("cal1".into())),
            _ownerEncSessionKey: None,
            summary: "Berlin Standup".into(),
            description: String::new(),
            startTime: DateTime::from_millis(utc_ms(2026, 3, 22, 8, 0, 0)),
            endTime: DateTime::from_millis(utc_ms(2026, 3, 22, 9, 0, 0)),
            location: String::new(),
            uid: Some("berlin-dst-1@tuta.com".into()),
            hashedUid: None,
            sequence: 0,
            invitedConfidentially: None,
            recurrenceId: None,
            _ownerKeyVersion: None,
            sender: None,
            pendingInvitation: None,
            _kdfNonce: None,
            startTimeZone: Some("Europe/Berlin".into()),
            endTimeZone: Some("Europe/Berlin".into()),
            repeatRule: Some(CalendarRepeatRule {
                _id: None,
                frequency: 1, // WEEKLY
                endType: 1,   // COUNT
                endValue: Some(4),
                interval: 1,
                timeZone: "Europe/Berlin".into(),
                excludedDates: vec![DateWrapper {
                    _id: None,
                    // 2026-04-05 09:00 CEST == 07:00Z
                    date: DateTime::from_millis(utc_ms(2026, 4, 5, 7, 0, 0)),
                    _errors: Default::default(),
                }],
                advancedRules: vec![],
                _errors: Default::default(),
            }),
            alarmInfos: vec![],
            attendees: vec![],
            organizer: None,
            _errors: Default::default(),
        };

        let ics = serialize_events(&[ev.clone()], &[]);
        assert!(ics.contains("BEGIN:VTIMEZONE"), "{ics}");
        assert!(ics.contains("TZID:Europe/Berlin"), "{ics}");
        assert!(
            ics.contains("DTSTART;TZID=Europe/Berlin:20260322T090000"),
            "{ics}"
        );
        assert!(
            ics.contains("DTEND;TZID=Europe/Berlin:20260322T100000"),
            "{ics}"
        );
        assert!(
            ics.contains("EXDATE;TZID=Europe/Berlin:20260405T090000"),
            "{ics}"
        );

        // Round-trip re-import must preserve exact UTC instant, TZID, and RRULE zone.
        let parsed = parse_calendar(&ics).unwrap();
        assert_eq!(parsed.len(), 1);
        let p = &parsed[0].event;
        assert_eq!(p.startTime.as_millis(), utc_ms(2026, 3, 22, 8, 0, 0));
        assert_eq!(p.endTime.as_millis(), utc_ms(2026, 3, 22, 9, 0, 0));
        assert_eq!(p.startTimeZone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(p.endTimeZone.as_deref(), Some("Europe/Berlin"));
        let rr = p.repeatRule.as_ref().unwrap();
        assert_eq!(rr.timeZone, "Europe/Berlin");
        assert_eq!(
            rr.excludedDates[0].date.as_millis(),
            utc_ms(2026, 4, 5, 7, 0, 0)
        );

        // Verify the exported VTIMEZONE itself maps 2026-03-22 09:00 -> 08:00Z (CET)
        // and 2026-03-29 09:00 (after DST) -> 07:00Z (CEST, still 09:00 local).
        let unfolded = unfold_lines(&ics);
        let root = parse_components(&unfolded).unwrap();
        let tz_map = parse_vtimezones(&root[0]);
        let before_dst = PrimitiveDateTime::new(
            Date::from_calendar_date(2026, Month::March, 22).unwrap(),
            Time::from_hms(9, 0, 0).unwrap(),
        );
        let after_dst = PrimitiveDateTime::new(
            Date::from_calendar_date(2026, Month::March, 29).unwrap(),
            Time::from_hms(9, 0, 0).unwrap(),
        );
        assert_eq!(
            tz_map.resolve_offset_secs("Europe/Berlin", before_dst),
            Some(3600)
        );
        assert_eq!(
            tz_map.resolve_offset_secs("Europe/Berlin", after_dst),
            Some(7200)
        );
    }
}
