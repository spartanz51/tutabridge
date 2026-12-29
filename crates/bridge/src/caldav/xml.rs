//! Pure WebDAV / CalDAV XML request parsing and 207 Multi-Status response
//! builders, namespace-prefix agnostic so Thunderbird, Apple Calendar, and
//! other clients work regardless of prefix choice (`D:`, `d:`, `C:`, `cal:`,
//! default `xmlns`, etc.).

use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropRequest {
    AllProp,
    Named(HashSet<String>),
}

impl PropRequest {
    pub fn wants(&self, local_name: &str) -> bool {
        match self {
            Self::AllProp => true,
            Self::Named(set) => set.contains(&local_name.to_ascii_lowercase()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportRequest {
    CalendarMultiget {
        hrefs: Vec<String>,
        props: PropRequest,
    },
    CalendarQuery {
        time_range: Option<(Option<u64>, Option<u64>)>,
        props: PropRequest,
    },
    SyncCollection {
        sync_token: Option<String>,
        props: PropRequest,
    },
}

/// Escape XML text content (`&`, `<`, `>`, `"`, `'`).
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Decode standard XML character entities inside element text or attributes.
pub fn xml_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let Some(semi) = rest.find(';') else {
            out.push('&');
            break;
        };
        let entity = &rest[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                if let Some(ch) = u32::from_str_radix(&num[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(ch);
                }
            }
            num if num.starts_with('#') => {
                if let Some(ch) = num[1..].parse::<u32>().ok().and_then(char::from_u32) {
                    out.push(ch);
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// Parse a `PROPFIND` request body into the set of requested property local
/// names. An empty body defaults to `AllProp` (RFC 4918 §9.1).
pub fn parse_propfind(body: &[u8]) -> PropRequest {
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() {
        return PropRequest::AllProp;
    }
    extract_requested_props(&text)
}

/// Parse a CalDAV / WebDAV `REPORT` request body (`calendar-multiget`,
/// `calendar-query`, or `sync-collection`).
pub fn parse_report(body: &[u8]) -> Option<ReportRequest> {
    let text = String::from_utf8_lossy(body);
    let root = first_element_local_name(&text)?;
    let props = extract_requested_props(&text);
    match root.as_str() {
        "calendar-multiget" => {
            let hrefs = extract_tag_texts(&text, "href");
            Some(ReportRequest::CalendarMultiget { hrefs, props })
        }
        "calendar-query" => {
            let time_range = extract_time_range(&text);
            Some(ReportRequest::CalendarQuery { time_range, props })
        }
        "sync-collection" => {
            let sync_token = extract_tag_texts(&text, "sync-token")
                .into_iter()
                .next()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            Some(ReportRequest::SyncCollection { sync_token, props })
        }
        _ => None,
    }
}

fn local_name(tag: &str) -> String {
    let name = tag.rsplit_once(':').map(|(_, n)| n).unwrap_or(tag);
    name.trim().to_ascii_lowercase()
}

/// Return the local name of the root element (skipping `<?xml ...?>` and
/// `<!-- ... -->`).
fn first_element_local_name(xml: &str) -> Option<String> {
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        if rest.starts_with('?') {
            let end = rest.find("?>")?;
            rest = &rest[end + 2..];
            continue;
        }
        if rest.starts_with("!--") {
            let end = rest.find("-->")?;
            rest = &rest[end + 3..];
            continue;
        }
        if rest.starts_with('!') || rest.starts_with('/') {
            let end = rest.find('>')?;
            rest = &rest[end + 1..];
            continue;
        }
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let raw = &rest[..name_end];
        if !raw.is_empty() {
            return Some(local_name(raw));
        }
    }
    None
}

/// Extract the requested property names from inside `<*:prop>...</*:prop>`,
/// or return `AllProp` if `<*:allprop/>` is present or no `<prop>` block exists.
fn extract_requested_props(xml: &str) -> PropRequest {
    let mut in_prop = false;
    let mut saw_prop = false;
    let mut props = HashSet::new();

    for token in iter_tags(xml) {
        if token.is_closing {
            if token.local == "prop" {
                in_prop = false;
            }
            continue;
        }
        if !in_prop {
            if token.local == "allprop" {
                return PropRequest::AllProp;
            }
            if token.local == "prop" && !token.self_closing {
                in_prop = true;
                saw_prop = true;
            }
        } else {
            props.insert(token.local);
        }
    }

    if saw_prop && !props.is_empty() {
        PropRequest::Named(props)
    } else {
        PropRequest::AllProp
    }
}

/// Extract trimmed inner text of every `<*:tag>...</*:tag>` occurrence.
fn extract_tag_texts(xml: &str, target_local: &str) -> Vec<String> {
    let mut results = Vec::new();
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        let after_lt = &rest[lt + 1..];
        let Some(gt) = after_lt.find('>') else {
            break;
        };
        let inside = after_lt[..gt].trim();
        rest = &after_lt[gt + 1..];

        if inside.starts_with('?') || inside.starts_with('!') || inside.starts_with('/') {
            continue;
        }
        let self_closing = inside.ends_with('/');
        let name_end = inside
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(inside.len());
        if local_name(&inside[..name_end]) != target_local {
            continue;
        }
        if self_closing {
            results.push(String::new());
            continue;
        }
        // Find matching closing tag `</*:target_local>`.
        if let Some((content, after_close)) = split_until_closing_tag(rest, target_local) {
            results.push(xml_unescape(content.trim()));
            rest = after_close;
        }
    }
    results
}

fn split_until_closing_tag<'a>(xml: &'a str, target_local: &str) -> Option<(&'a str, &'a str)> {
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find("</") {
        let start = pos + rel;
        let after = &xml[start + 2..];
        let gt = after.find('>')?;
        let close_name = local_name(after[..gt].trim());
        if close_name == target_local {
            return Some((&xml[..start], &after[gt + 1..]));
        }
        pos = start + 2 + gt + 1;
    }
    None
}

/// Extract optional `<*:time-range start="..." end="..."/>` bounds as epoch ms.
fn extract_time_range(xml: &str) -> Option<(Option<u64>, Option<u64>)> {
    for tag in iter_tags(xml) {
        if !tag.is_closing && tag.local == "time-range" {
            let start = extract_attr(&tag.raw_attrs, "start").and_then(parse_ical_utc_ms);
            let end = extract_attr(&tag.raw_attrs, "end").and_then(parse_ical_utc_ms);
            if start.is_some() || end.is_some() {
                return Some((start, end));
            }
        }
    }
    None
}

fn extract_attr(attrs: &str, key: &str) -> Option<String> {
    let lower = attrs.to_ascii_lowercase();
    let needle = format!("{key}=");
    let mut search = 0;
    while let Some(rel) = lower[search..].find(&needle) {
        let idx = search + rel;
        // Make sure it's preceded by start-of-string or whitespace.
        let boundary_ok = idx == 0 || attrs.as_bytes()[idx - 1].is_ascii_whitespace();
        if boundary_ok {
            let after = &attrs[idx + needle.len()..];
            let quote = after.chars().next()?;
            if quote == '"' || quote == '\'' {
                let inner = &after[1..];
                let end = inner.find(quote)?;
                return Some(xml_unescape(&inner[..end]));
            }
        }
        search = idx + needle.len();
    }
    None
}

fn parse_ical_utc_ms(raw: String) -> Option<u64> {
    let s = raw.trim().trim_end_matches(['Z', 'z']);
    let (d, t) = s.split_once('T').or_else(|| s.split_once('t'))?;
    if d.len() != 8 || t.len() != 6 {
        return None;
    }
    let year: i32 = d[0..4].parse().ok()?;
    let month = time::Month::try_from(d[4..6].parse::<u8>().ok()?).ok()?;
    let day: u8 = d[6..8].parse().ok()?;
    let hour: u8 = t[0..2].parse().ok()?;
    let min: u8 = t[2..4].parse().ok()?;
    let sec: u8 = t[4..6].parse().ok()?;
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    let time = time::Time::from_hms(hour, min, sec).ok()?;
    let ts = time::OffsetDateTime::new_utc(date, time).unix_timestamp();
    u64::try_from(ts).ok().map(|s| s * 1000)
}

struct TagToken {
    local: String,
    is_closing: bool,
    self_closing: bool,
    raw_attrs: String,
}

fn iter_tags(xml: &str) -> Vec<TagToken> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        if rest.starts_with("!--") {
            match rest.find("-->") {
                Some(end) => {
                    rest = &rest[end + 3..];
                    continue;
                }
                None => break,
            }
        }
        if rest.starts_with('?') {
            match rest.find("?>") {
                Some(end) => {
                    rest = &rest[end + 2..];
                    continue;
                }
                None => break,
            }
        }
        let Some(gt) = rest.find('>') else {
            break;
        };
        let inside = rest[..gt].trim();
        rest = &rest[gt + 1..];
        if inside.is_empty() || inside.starts_with('!') {
            continue;
        }
        let is_closing = inside.starts_with('/');
        let body = if is_closing { &inside[1..] } else { inside };
        let self_closing = !is_closing && body.ends_with('/');
        let body = body.strip_suffix('/').unwrap_or(body).trim();
        let name_end = body.find(|c: char| c.is_whitespace()).unwrap_or(body.len());
        let name = &body[..name_end];
        let raw_attrs = body[name_end..].trim().to_owned();
        if !name.is_empty() {
            out.push(TagToken {
                local: local_name(name),
                is_closing,
                self_closing,
                raw_attrs,
            });
        }
    }
    out
}

/// Build a `<D:multistatus>` document with all standard WebDAV / CalDAV / Apple
/// / CalendarServer namespaces declared on the root element.
pub fn multistatus(responses: &str, extra_body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n\
<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" \
xmlns:CS=\"http://calendarserver.org/ns/\" xmlns:A=\"http://apple.com/ns/ical/\">\r\n\
{responses}{extra_body}</D:multistatus>\r\n"
    )
}

/// Format one `<D:response>` entry with 200 OK properties (and optional 404
/// missing property names when needed).
pub fn propstat_response(href: &str, ok_props: &str) -> String {
    format!(
        "  <D:response>\r\n\
    <D:href>{}</D:href>\r\n\
    <D:propstat>\r\n\
      <D:prop>\r\n\
{ok_props}      </D:prop>\r\n\
      <D:status>HTTP/1.1 200 OK</D:status>\r\n\
    </D:propstat>\r\n\
  </D:response>\r\n",
        xml_escape(href)
    )
}

/// Format a `<D:response>` representing a missing resource (e.g. in
/// `calendar-multiget` or deleted item in `sync-collection`).
pub fn status_response(href: &str, status: &str) -> String {
    format!(
        "  <D:response>\r\n\
    <D:href>{}</D:href>\r\n\
    <D:status>{status}</D:status>\r\n\
  </D:response>\r\n",
        xml_escape(href)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_thunderbird_propfind_and_multiget() {
        let propfind = br#"<?xml version="1.0" encoding="UTF-8"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CS="http://calendarserver.org/ns/">
  <D:prop>
    <D:resourcetype/>
    <D:displayname/>
    <CS:getctag/>
    <C:calendar-home-set/>
  </D:prop>
</D:propfind>"#;
        let parsed = parse_propfind(propfind);
        assert!(parsed.wants("resourcetype"));
        assert!(parsed.wants("displayname"));
        assert!(parsed.wants("getctag"));
        assert!(parsed.wants("calendar-home-set"));
        assert!(!parsed.wants("calendar-data"));

        let multiget =
            br#"<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
  <D:href>/dav/calendars/cal1/ev1.ics</D:href>
  <D:href>/dav/calendars/cal1/ev2.ics</D:href>
</C:calendar-multiget>"#;
        match parse_report(multiget).unwrap() {
            ReportRequest::CalendarMultiget { hrefs, props } => {
                assert_eq!(
                    hrefs,
                    vec!["/dav/calendars/cal1/ev1.ics", "/dav/calendars/cal1/ev2.ics"]
                );
                assert!(props.wants("getetag"));
                assert!(props.wants("calendar-data"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_calendar_query_time_range_and_sync_collection() {
        let query =
            br#"<cal:calendar-query xmlns:d="DAV:" xmlns:cal="urn:ietf:params:xml:ns:caldav">
  <d:prop><d:getetag/><cal:calendar-data/></d:prop>
  <cal:filter>
    <cal:comp-filter name="VCALENDAR">
      <cal:comp-filter name="VEVENT">
        <cal:time-range start="20260101T000000Z" end="20260201T000000Z"/>
      </cal:comp-filter>
    </cal:comp-filter>
  </cal:filter>
</cal:calendar-query>"#;
        match parse_report(query).unwrap() {
            ReportRequest::CalendarQuery { time_range, props } => {
                let (s, e) = time_range.unwrap();
                assert!(s.unwrap() < e.unwrap());
                assert!(props.wants("calendar-data"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let sync = br#"<D:sync-collection xmlns:D="DAV:">
  <D:sync-token>https://tutabridge.local/sync/abc</D:sync-token>
  <D:sync-level>1</D:sync-level>
  <D:prop><D:getetag/></D:prop>
</D:sync-collection>"#;
        match parse_report(sync).unwrap() {
            ReportRequest::SyncCollection { sync_token, .. } => {
                assert_eq!(
                    sync_token.as_deref(),
                    Some("https://tutabridge.local/sync/abc")
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}
