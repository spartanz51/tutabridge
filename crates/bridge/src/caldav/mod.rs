//! Local CalDAV server (RFC 4791 / RFC 4918 / RFC 6578) over HTTPS.
//!
//! Exposes Tuta calendars to standard CalDAV clients such as Thunderbird
//! alongside IMAP and SMTP, reusing the bridge's TLS certificate and local
//! bridge password (HTTP Basic Auth).
//!
//! URL layout:
//! - `/.well-known/caldav` -> 301 redirect to `/dav/`
//! - `/` and `/dav/` -> root service discovery (`current-user-principal`)
//! - `/dav/principals/user/` -> principal (`calendar-home-set`, `calendar-user-address-set`)
//! - `/dav/calendars/` -> calendar home listing every Tuta calendar
//! - `/dav/calendars/<calendar_id>/` -> calendar collection (`PROPFIND`, `REPORT`, `OPTIONS`)
//! - `/dav/calendars/<calendar_id>/<resource>.ics` -> event object (`GET`, `HEAD`, `PUT`, `DELETE`)

pub mod http;
pub mod ical;
pub mod store;
pub mod xml;

use base64::Engine;
use log::{debug, error, info, warn};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use http::{
    percent_decode, read_request, write_response, HttpRequest, HttpResponse, ReadRequestError,
};
use store::{
    CachedCalendar, CalendarBackend, CalendarResource, CalendarStore, PutOutcome, StoreError,
};
use xml::{
    multistatus, parse_propfind, parse_report, propstat_response, status_response, xml_escape,
    PropRequest, ReportRequest,
};

const DAV_CAPABILITIES: &str = "1, 2, 3, calendar-access";
const ALLOW_COLLECTION: &str = "OPTIONS, GET, HEAD, PROPFIND, PROPPATCH, REPORT";
const ALLOW_RESOURCE: &str = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND";
const ROOT_HREF: &str = "/dav/";
const PRINCIPAL_HREF: &str = "/dav/principals/user/";
const HOME_HREF: &str = "/dav/calendars/";

#[derive(Clone)]
struct CalDavContext {
    backend: Arc<dyn CalendarBackend>,
    store: Arc<CalendarStore>,
    user_email: String,
    password: Option<String>,
}

/// Bind and serve CalDAV on `address` (TLS).
pub async fn serve(
    address: SocketAddr,
    backend: Arc<dyn CalendarBackend>,
    store: Arc<CalendarStore>,
    user_email: String,
    tls: TlsAcceptor,
    password: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = crate::net::bind("CalDAV", address).await?;
    serve_listener(listener, backend, store, user_email, tls, password).await
}

/// Serve CalDAV on a listener the caller has already bound (see
/// `imap::serve_listener`).
pub async fn serve_listener(
    listener: TcpListener,
    backend: Arc<dyn CalendarBackend>,
    store: Arc<CalendarStore>,
    user_email: String,
    tls: TlsAcceptor,
    password: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let addr = listener.local_addr()?;
    info!("CalDAV server listening on https://{addr}{ROOT_HREF} (TLS)");

    let ctx = CalDavContext {
        backend,
        store,
        user_email,
        password,
    };

    crate::net::accept_loop(
        listener,
        "CalDAV",
        crate::net::MAX_CONNECTIONS,
        move |stream, _peer| {
            let tls = tls.clone();
            let ctx = ctx.clone();
            async move {
                match tokio::time::timeout(crate::net::HANDSHAKE_TIMEOUT, tls.accept(stream)).await
                {
                    Ok(Ok(tls_stream)) => {
                        if let Err(e) = serve_connection(tls_stream, &ctx).await {
                            if !crate::net::is_benign_disconnect(&e) {
                                error!("CalDAV connection error: {e}");
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        log::log!(crate::net::tls_failure_level(&e), "CalDAV TLS failure: {e}");
                    }
                    Err(_) => debug!("CalDAV TLS handshake timed out"),
                }
            }
        },
    )
    .await;

    Ok(())
}

async fn serve_connection<S>(stream: S, ctx: &CalDavContext) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);

    loop {
        let req = match read_request(&mut reader, &mut writer).await {
            Ok(req) => req,
            Err(ReadRequestError::Eof) => break,
            Err(ReadRequestError::BadRequest(msg)) => {
                let resp = HttpResponse::text(400, "Bad Request", msg);
                let _ = write_response(&mut writer, &resp, false, false).await;
                break;
            }
            Err(ReadRequestError::PayloadTooLarge) => {
                let resp = HttpResponse::text(413, "Payload Too Large", "request body too large");
                let _ = write_response(&mut writer, &resp, false, false).await;
                break;
            }
            Err(ReadRequestError::Io(e)) => return Err(e),
        };

        debug!("CalDAV {} {}", req.method, req.path);
        let head_only = req.method == "HEAD";
        let keep_alive = req.keep_alive;
        let response = handle_request(req, ctx).await;
        write_response(&mut writer, &response, head_only, keep_alive).await?;
        if !keep_alive {
            break;
        }
    }
    Ok(())
}

async fn handle_request(req: HttpRequest, ctx: &CalDavContext) -> HttpResponse {
    if req.path == "/.well-known/caldav" || req.path == "/.well-known/caldav/" {
        return HttpResponse::new(301, "Moved Permanently")
            .with_header("Location", ROOT_HREF)
            .with_header("DAV", DAV_CAPABILITIES);
    }

    if !authorized(req.header("authorization"), ctx.password.as_deref()) {
        return HttpResponse::text(401, "Unauthorized", "Authentication required")
            .with_header("WWW-Authenticate", "Basic realm=\"TutaBridge CalDAV\"");
    }

    if req.method == "OPTIONS" {
        let allow = if is_event_path(&req.path) {
            ALLOW_RESOURCE
        } else {
            ALLOW_COLLECTION
        };
        return HttpResponse::new(200, "OK")
            .with_header("DAV", DAV_CAPABILITIES)
            .with_header("Allow", allow);
    }

    match parse_route(&req.path) {
        Route::Root => handle_root(&req),
        Route::Principal => handle_principal(&req, ctx),
        Route::CalendarHome => handle_calendar_home(&req, ctx).await,
        Route::Calendar(cal_id) => handle_calendar_collection(&req, ctx, &cal_id).await,
        Route::Event(cal_id, resource_name) => {
            handle_event_resource(&req, ctx, &cal_id, &resource_name).await
        }
        Route::NotFound => HttpResponse::text(404, "Not Found", "Not found"),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Root,
    Principal,
    CalendarHome,
    Calendar(String),
    Event(String, String),
    NotFound,
}

fn parse_route(path: &str) -> Route {
    let trimmed = path.trim_end_matches('/');
    match trimmed {
        "" | "/dav" => Route::Root,
        "/dav/principals" | "/dav/principals/user" => Route::Principal,
        "/dav/calendars" => Route::CalendarHome,
        other => {
            if let Some(rest) = other.strip_prefix("/dav/calendars/") {
                let mut segs = rest.split('/');
                let Some(cal_seg) = segs.next().filter(|s| !s.is_empty()) else {
                    return Route::NotFound;
                };
                let cal_id = percent_decode(cal_seg);
                match (segs.next(), segs.next()) {
                    (None, _) => Route::Calendar(cal_id),
                    (Some(ev_seg), None) if !ev_seg.is_empty() => {
                        Route::Event(cal_id, ev_seg.to_owned())
                    }
                    _ => Route::NotFound,
                }
            } else {
                Route::NotFound
            }
        }
    }
}

fn is_event_path(path: &str) -> bool {
    matches!(parse_route(path), Route::Event(_, _))
}

fn depth_header(req: &HttpRequest, default: u8) -> u8 {
    match req.header("depth").map(|s| s.trim().to_ascii_lowercase()) {
        Some(ref d) if d == "0" => 0,
        Some(ref d) if d == "1" => 1,
        Some(ref d) if d == "infinity" => 1,
        _ => default,
    }
}

fn handle_root(req: &HttpRequest) -> HttpResponse {
    match req.method.as_str() {
        "PROPFIND" => {
            let props = parse_propfind(&req.body);
            let mut ok = String::new();
            if props.wants("resourcetype") {
                ok.push_str("        <D:resourcetype><D:collection/></D:resourcetype>\r\n");
            }
            if props.wants("current-user-principal") {
                ok.push_str(&format!(
                    "        <D:current-user-principal><D:href>{PRINCIPAL_HREF}</D:href></D:current-user-principal>\r\n"
                ));
            }
            if props.wants("principal-collection-set") {
                ok.push_str(
                    "        <D:principal-collection-set><D:href>/dav/principals/</D:href></D:principal-collection-set>\r\n",
                );
            }
            if props.wants("displayname") {
                ok.push_str("        <D:displayname>TutaBridge CalDAV</D:displayname>\r\n");
            }
            let href = if req.path == "/" { "/" } else { ROOT_HREF };
            multistatus_response(&propstat_response(href, &ok), "")
        }
        "GET" | "HEAD" => HttpResponse::text(200, "OK", "TutaBridge CalDAV server")
            .with_header("DAV", DAV_CAPABILITIES),
        _ => method_not_allowed(ALLOW_COLLECTION),
    }
}

fn handle_principal(req: &HttpRequest, ctx: &CalDavContext) -> HttpResponse {
    match req.method.as_str() {
        "PROPFIND" => {
            let props = parse_propfind(&req.body);
            let mut ok = String::new();
            if props.wants("resourcetype") {
                ok.push_str("        <D:resourcetype><D:principal/></D:resourcetype>\r\n");
            }
            if props.wants("displayname") {
                ok.push_str(&format!(
                    "        <D:displayname>{}</D:displayname>\r\n",
                    xml_escape(&ctx.user_email)
                ));
            }
            if props.wants("current-user-principal") {
                ok.push_str(&format!(
                    "        <D:current-user-principal><D:href>{PRINCIPAL_HREF}</D:href></D:current-user-principal>\r\n"
                ));
            }
            if props.wants("principal-url") {
                ok.push_str(&format!(
                    "        <D:principal-URL><D:href>{PRINCIPAL_HREF}</D:href></D:principal-URL>\r\n"
                ));
            }
            if props.wants("calendar-home-set") {
                ok.push_str(&format!(
                    "        <C:calendar-home-set><D:href>{HOME_HREF}</D:href></C:calendar-home-set>\r\n"
                ));
            }
            if props.wants("calendar-user-address-set") {
                ok.push_str(&format!(
                    "        <C:calendar-user-address-set><D:href>mailto:{}</D:href></C:calendar-user-address-set>\r\n",
                    xml_escape(&ctx.user_email)
                ));
            }
            if props.wants("supported-report-set") {
                ok.push_str(SUPPORTED_REPORT_SET_XML);
            }
            multistatus_response(&propstat_response(PRINCIPAL_HREF, &ok), "")
        }
        "GET" | "HEAD" => HttpResponse::text(200, "OK", "TutaBridge principal"),
        _ => method_not_allowed(ALLOW_COLLECTION),
    }
}

async fn handle_calendar_home(req: &HttpRequest, ctx: &CalDavContext) -> HttpResponse {
    match req.method.as_str() {
        "PROPFIND" => {
            let props = parse_propfind(&req.body);
            let depth = depth_header(req, 1);
            let mut responses = String::new();

            let mut home_ok = String::new();
            if props.wants("resourcetype") {
                home_ok.push_str("        <D:resourcetype><D:collection/></D:resourcetype>\r\n");
            }
            if props.wants("displayname") {
                home_ok.push_str("        <D:displayname>Calendars</D:displayname>\r\n");
            }
            if props.wants("current-user-principal") {
                home_ok.push_str(&format!(
                    "        <D:current-user-principal><D:href>{PRINCIPAL_HREF}</D:href></D:current-user-principal>\r\n"
                ));
            }
            responses.push_str(&propstat_response(HOME_HREF, &home_ok));

            if depth >= 1 {
                let calendars = match ctx.store.all_calendars(ctx.backend.as_ref()).await {
                    Ok(c) => c,
                    Err(e) => return store_error_response(e),
                };
                for cal in &calendars {
                    responses.push_str(&render_calendar_propstat(cal, &props));
                }
            }

            multistatus_response(&responses, "")
        }
        "GET" | "HEAD" => HttpResponse::text(200, "OK", "TutaBridge calendars"),
        _ => method_not_allowed(ALLOW_COLLECTION),
    }
}

async fn handle_calendar_collection(
    req: &HttpRequest,
    ctx: &CalDavContext,
    cal_id: &str,
) -> HttpResponse {
    let cal = match ctx.store.calendar(ctx.backend.as_ref(), cal_id).await {
        Ok(Some(c)) => c,
        Ok(None) => return HttpResponse::text(404, "Not Found", "Calendar not found"),
        Err(e) => return store_error_response(e),
    };

    match req.method.as_str() {
        "PROPFIND" => {
            let props = parse_propfind(&req.body);
            let depth = depth_header(req, 1);
            let mut responses = render_calendar_propstat(&cal, &props);
            if depth >= 1 {
                for res in &cal.resources {
                    responses.push_str(&render_event_propstat(&cal, res, &props));
                }
            }
            multistatus_response(&responses, "")
        }
        "REPORT" => handle_calendar_report(req, &cal),
        "PROPPATCH" => {
            // Thunderbird occasionally sends PROPPATCH (e.g. displayname / color);
            // return a valid 207 response so the client does not treat the calendar
            // as broken.
            let href = calendar_href(cal.info.id.as_str());
            multistatus_response(&propstat_response(&href, ""), "")
        }
        "GET" | "HEAD" => {
            // Convenience: GET on the calendar collection returns the whole
            // calendar as a single `.ics` stream.
            let all_events: Vec<_> = cal
                .resources
                .iter()
                .flat_map(|r| r.events.iter().cloned())
                .collect();
            let body = ical::serialize_events(&all_events, &[]);
            HttpResponse::new(200, "OK")
                .with_header("ETag", format!("\"{}\"", cal.ctag))
                .with_body("text/calendar; charset=utf-8", body.into_bytes())
        }
        _ => method_not_allowed(ALLOW_COLLECTION),
    }
}

fn handle_calendar_report(req: &HttpRequest, cal: &CachedCalendar) -> HttpResponse {
    let Some(report) = parse_report(&req.body) else {
        return HttpResponse::text(400, "Bad Request", "Unsupported or malformed REPORT body");
    };

    match report {
        ReportRequest::CalendarMultiget { hrefs, props } => {
            let prefix = calendar_href(cal.info.id.as_str());
            let mut responses = String::new();
            for href in hrefs {
                let resource_name = extract_resource_name(&href, &prefix);
                match resource_name.and_then(|name| cal.find_by_href_name(name)) {
                    Some(res) => responses.push_str(&render_event_propstat(cal, res, &props)),
                    None => responses.push_str(&status_response(&href, "HTTP/1.1 404 Not Found")),
                }
            }
            multistatus_response(&responses, "")
        }
        ReportRequest::CalendarQuery { time_range, props } => {
            let (start_ms, end_ms) = time_range.unwrap_or((None, None));
            let mut responses = String::new();
            for res in &cal.resources {
                if res.overlaps_range(start_ms, end_ms) {
                    responses.push_str(&render_event_propstat(cal, res, &props));
                }
            }
            multistatus_response(&responses, "")
        }
        ReportRequest::SyncCollection { sync_token, props } => {
            let current_token = cal.sync_token();
            let token_xml = format!(
                "  <D:sync-token>{}</D:sync-token>\r\n",
                xml_escape(&current_token)
            );
            match sync_token.as_deref() {
                Some(token) if token == current_token.as_str() => {
                    multistatus_response("", &token_xml)
                }
                Some(_) => {
                    // RFC 6578 §3.5: without retained deletion tombstones for an
                    // older token, returning only live items would leave deleted
                    // events behind as ghosts. Signal DAV:valid-sync-token so
                    // the client performs a full initial resync.
                    let err_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n\
<D:error xmlns:D=\"DAV:\"><D:valid-sync-token/></D:error>\r\n";
                    HttpResponse::new(403, "Forbidden")
                        .with_header("DAV", DAV_CAPABILITIES)
                        .with_body(
                            "application/xml; charset=utf-8",
                            err_xml.as_bytes().to_vec(),
                        )
                }
                None => {
                    let mut responses = String::new();
                    for res in &cal.resources {
                        responses.push_str(&render_event_propstat(cal, res, &props));
                    }
                    multistatus_response(&responses, &token_xml)
                }
            }
        }
    }
}

async fn handle_event_resource(
    req: &HttpRequest,
    ctx: &CalDavContext,
    cal_id: &str,
    resource_name: &str,
) -> HttpResponse {
    match req.method.as_str() {
        "GET" | "HEAD" => {
            let cal = match ctx.store.calendar(ctx.backend.as_ref(), cal_id).await {
                Ok(Some(c)) => c,
                Ok(None) => return HttpResponse::text(404, "Not Found", "Calendar not found"),
                Err(e) => return store_error_response(e),
            };
            let Some(res) = cal.find_by_href_name(resource_name) else {
                return HttpResponse::text(404, "Not Found", "Event not found");
            };
            HttpResponse::new(200, "OK")
                .with_header("ETag", format!("\"{}\"", res.etag))
                .with_body("text/calendar; charset=utf-8", res.ics.as_bytes().to_vec())
        }
        "PROPFIND" => {
            let cal = match ctx.store.calendar(ctx.backend.as_ref(), cal_id).await {
                Ok(Some(c)) => c,
                Ok(None) => return HttpResponse::text(404, "Not Found", "Calendar not found"),
                Err(e) => return store_error_response(e),
            };
            let Some(res) = cal.find_by_href_name(resource_name) else {
                return HttpResponse::text(404, "Not Found", "Event not found");
            };
            let props = parse_propfind(&req.body);
            multistatus_response(&render_event_propstat(&cal, res, &props), "")
        }
        "PUT" => {
            let body_str = match std::str::from_utf8(&req.body) {
                Ok(s) => s,
                Err(_) => return HttpResponse::text(400, "Bad Request", "Invalid UTF-8 iCalendar"),
            };
            let events = match ical::parse_calendar(body_str) {
                Ok(events) => events,
                Err(e) => {
                    warn!("CalDAV PUT invalid iCalendar: {e}");
                    return HttpResponse::text(
                        400,
                        "Bad Request",
                        format!("Invalid iCalendar: {e}"),
                    );
                }
            };
            let if_match = req.header("if-match");
            let if_none_match_star = req.header("if-none-match").is_some_and(|v| v.trim() == "*");

            match ctx
                .store
                .put_resource(
                    ctx.backend.as_ref(),
                    cal_id,
                    resource_name,
                    events,
                    if_match,
                    if_none_match_star,
                )
                .await
            {
                Ok(PutOutcome::Created { etag }) => {
                    HttpResponse::new(201, "Created").with_header("ETag", format!("\"{etag}\""))
                }
                Ok(PutOutcome::Updated { etag }) => {
                    HttpResponse::new(204, "No Content").with_header("ETag", format!("\"{etag}\""))
                }
                Err(e) => store_error_response(e),
            }
        }
        "DELETE" => {
            let if_match = req.header("if-match");
            match ctx
                .store
                .delete_resource(ctx.backend.as_ref(), cal_id, resource_name, if_match)
                .await
            {
                Ok(()) => HttpResponse::new(204, "No Content"),
                Err(e) => store_error_response(e),
            }
        }
        _ => method_not_allowed(ALLOW_RESOURCE),
    }
}

fn calendar_href(cal_id: &str) -> String {
    format!("{HOME_HREF}{}/", http::percent_encode_segment(cal_id))
}

fn event_href(cal_id: &str, resource_name: &str) -> String {
    format!("{}{resource_name}", calendar_href(cal_id))
}

fn extract_resource_name<'a>(href: &'a str, calendar_prefix: &str) -> Option<&'a str> {
    let path = if let Some(after) = href
        .strip_prefix("https://")
        .or_else(|| href.strip_prefix("http://"))
    {
        after.find('/').map(|i| &after[i..])?
    } else {
        href
    };
    let rest = path.strip_prefix(calendar_prefix)?;
    (!rest.is_empty() && !rest.contains('/')).then_some(rest)
}

const SUPPORTED_REPORT_SET_XML: &str = "\
        <D:supported-report-set>\r\n\
          <D:supported-report><D:report><C:calendar-query/></D:report></D:supported-report>\r\n\
          <D:supported-report><D:report><C:calendar-multiget/></D:report></D:supported-report>\r\n\
          <D:supported-report><D:report><D:sync-collection/></D:report></D:supported-report>\r\n\
        </D:supported-report-set>\r\n";

fn render_calendar_propstat(cal: &CachedCalendar, props: &PropRequest) -> String {
    let href = calendar_href(cal.info.id.as_str());
    let mut ok = String::new();
    if props.wants("resourcetype") {
        ok.push_str("        <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>\r\n");
    }
    if props.wants("displayname") {
        ok.push_str(&format!(
            "        <D:displayname>{}</D:displayname>\r\n",
            xml_escape(&cal.info.name)
        ));
    }
    if props.wants("calendar-color") {
        ok.push_str(&format!(
            "        <A:calendar-color>{}</A:calendar-color>\r\n",
            xml_escape(&cal.info.color)
        ));
    }
    if props.wants("getctag") {
        ok.push_str(&format!(
            "        <CS:getctag>{}</CS:getctag>\r\n",
            xml_escape(&cal.ctag)
        ));
    }
    if props.wants("sync-token") {
        ok.push_str(&format!(
            "        <D:sync-token>{}</D:sync-token>\r\n",
            xml_escape(&cal.sync_token())
        ));
    }
    if props.wants("supported-calendar-component-set") {
        ok.push_str(
            "        <C:supported-calendar-component-set><C:comp name=\"VEVENT\"/></C:supported-calendar-component-set>\r\n",
        );
    }
    if props.wants("supported-calendar-data") {
        ok.push_str(
            "        <C:supported-calendar-data><C:calendar-data content-type=\"text/calendar\" version=\"2.0\"/></C:supported-calendar-data>\r\n",
        );
    }
    if props.wants("supported-report-set") {
        ok.push_str(SUPPORTED_REPORT_SET_XML);
    }
    if props.wants("current-user-privilege-set") {
        if cal.info.read_only {
            ok.push_str(
                "        <D:current-user-privilege-set><D:privilege><D:read/></D:privilege></D:current-user-privilege-set>\r\n",
            );
        } else {
            ok.push_str(
                "        <D:current-user-privilege-set>\r\n\
          <D:privilege><D:read/></D:privilege>\r\n\
          <D:privilege><D:write/></D:privilege>\r\n\
          <D:privilege><D:write-content/></D:privilege>\r\n\
          <D:privilege><D:bind/></D:privilege>\r\n\
          <D:privilege><D:unbind/></D:privilege>\r\n\
        </D:current-user-privilege-set>\r\n",
            );
        }
    }
    if props.wants("current-user-principal") {
        ok.push_str(&format!(
            "        <D:current-user-principal><D:href>{PRINCIPAL_HREF}</D:href></D:current-user-principal>\r\n"
        ));
    }
    propstat_response(&href, &ok)
}

fn render_event_propstat(
    cal: &CachedCalendar,
    res: &CalendarResource,
    props: &PropRequest,
) -> String {
    let href = event_href(cal.info.id.as_str(), &res.href_name);
    let mut ok = String::new();
    if props.wants("resourcetype") {
        ok.push_str("        <D:resourcetype/>\r\n");
    }
    if props.wants("getetag") {
        ok.push_str(&format!(
            "        <D:getetag>&quot;{}&quot;</D:getetag>\r\n",
            xml_escape(&res.etag)
        ));
    }
    if props.wants("getcontenttype") {
        ok.push_str(
            "        <D:getcontenttype>text/calendar; charset=utf-8; component=vevent</D:getcontenttype>\r\n",
        );
    }
    if props.wants("getcontentlength") {
        ok.push_str(&format!(
            "        <D:getcontentlength>{}</D:getcontentlength>\r\n",
            res.ics.len()
        ));
    }
    if props.wants("calendar-data") {
        ok.push_str(&format!(
            "        <C:calendar-data>{}</C:calendar-data>\r\n",
            xml_escape(&res.ics)
        ));
    }
    propstat_response(&href, &ok)
}

fn multistatus_response(responses: &str, extra: &str) -> HttpResponse {
    let xml = multistatus(responses, extra);
    HttpResponse::new(207, "Multi-Status")
        .with_header("DAV", DAV_CAPABILITIES)
        .with_body("application/xml; charset=utf-8", xml.into_bytes())
}

fn method_not_allowed(allow: &str) -> HttpResponse {
    HttpResponse::text(405, "Method Not Allowed", "Method not allowed").with_header("Allow", allow)
}

fn store_error_response(err: StoreError) -> HttpResponse {
    match err {
        StoreError::NotFound => HttpResponse::text(404, "Not Found", "Not found"),
        StoreError::Forbidden(msg) => HttpResponse::text(403, "Forbidden", msg),
        StoreError::PreconditionFailed => {
            HttpResponse::text(412, "Precondition Failed", "ETag precondition failed")
        }
        StoreError::Backend(msg) => {
            error!("CalDAV backend error: {msg}");
            HttpResponse::text(502, "Bad Gateway", format!("Tuta backend error: {msg}"))
        }
    }
}

/// Constant-time HTTP Basic auth check against the bridge password (mirrors
/// IMAP/SMTP/MCP auth semantics).
fn authorized(header: Option<&str>, expected_password: Option<&str>) -> bool {
    let Some(expected) = expected_password else {
        return true;
    };
    let Some(raw) = header else {
        return false;
    };
    let Some(b64) = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))
    else {
        return false;
    };
    let decoded = match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => return false,
    };
    let text = Zeroizing::new(String::from_utf8_lossy(&decoded).into_owned());
    let Some((_user, password)) = text.split_once(':') else {
        return false;
    };
    crate::util::secret_eq(password, expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use tutabridge_tuta::calendar::{AlarmTemplate, CalendarInfo};
    use tutasdk::date::DateTime;
    use tutasdk::entities::generated::sys::{AlarmInfo, CalendarEventRef, UserAlarmInfo};
    use tutasdk::entities::generated::tutanota::CalendarEvent;
    use tutasdk::{CustomId, GeneratedId, IdTupleCustom};

    struct FakeCalendarBackend {
        calendars: Vec<CalendarInfo>,
        events: Mutex<Vec<(String, CalendarEvent)>>,
        alarms: Mutex<Vec<UserAlarmInfo>>,
        next_id: Mutex<u64>,
    }

    impl FakeCalendarBackend {
        fn new(calendars: Vec<CalendarInfo>, initial: Vec<(String, CalendarEvent)>) -> Self {
            Self::with_alarms(calendars, initial, Vec::new())
        }

        fn with_alarms(
            calendars: Vec<CalendarInfo>,
            initial: Vec<(String, CalendarEvent)>,
            alarms: Vec<UserAlarmInfo>,
        ) -> Self {
            Self {
                calendars,
                events: Mutex::new(initial),
                alarms: Mutex::new(alarms),
                next_id: Mutex::new(100),
            }
        }
    }

    #[async_trait::async_trait]
    impl CalendarBackend for FakeCalendarBackend {
        async fn list_calendars(&self) -> Result<Vec<CalendarInfo>, String> {
            Ok(self.calendars.clone())
        }

        async fn load_events(&self, calendar: &CalendarInfo) -> Result<Vec<CalendarEvent>, String> {
            let guard = self.events.lock().unwrap();
            Ok(guard
                .iter()
                .filter(|(cid, _)| cid == calendar.id.as_str())
                .map(|(_, ev)| ev.clone())
                .collect())
        }

        async fn load_user_alarms(&self) -> Result<Vec<UserAlarmInfo>, String> {
            Ok(self.alarms.lock().unwrap().clone())
        }

        async fn replace_events(
            &self,
            calendar: &CalendarInfo,
            old_ids: &[IdTupleCustom],
            new_events: Vec<(CalendarEvent, Vec<AlarmTemplate>)>,
        ) -> Result<(Vec<CalendarEvent>, Vec<UserAlarmInfo>), String> {
            let mut guard = self.events.lock().unwrap();
            guard.retain(|(_, ev)| ev._id.as_ref().is_none_or(|id| !old_ids.contains(id)));
            let mut alarm_guard = self.alarms.lock().unwrap();
            alarm_guard.retain(|a| {
                !old_ids.iter().any(|id| {
                    id.list_id == a.alarmInfo.calendarRef.listId
                        && id.element_id == a.alarmInfo.calendarRef.elementId
                })
            });
            let mut created = Vec::new();
            let mut created_alarms = Vec::new();
            for (mut ev, templates) in new_events {
                let mut counter = self.next_id.lock().unwrap();
                *counter += 1;
                let id = IdTupleCustom::new(
                    calendar.short_events.clone(),
                    CustomId(format!("ev-{}", *counter)),
                );
                ev._id = Some(id.clone());
                ev._ownerGroup = Some(calendar.id.clone());
                guard.push((calendar.id.as_str().to_owned(), ev.clone()));
                created.push(ev);
                for (idx, tmpl) in templates.into_iter().enumerate() {
                    let uai = UserAlarmInfo {
                        _id: None,
                        _permissions: GeneratedId::default(),
                        _format: 0,
                        _ownerGroup: None,
                        _ownerEncSessionKey: None,
                        _ownerKeyVersion: None,
                        _kdfNonce: None,
                        alarmInfo: AlarmInfo {
                            _id: None,
                            trigger: tmpl.trigger,
                            alarmIdentifier: if tmpl.alarm_identifier.is_empty() {
                                format!("a-{}-{idx}", *counter)
                            } else {
                                tmpl.alarm_identifier
                            },
                            calendarRef: CalendarEventRef {
                                _id: None,
                                listId: id.list_id.clone(),
                                elementId: id.element_id.clone(),
                            },
                            _errors: Default::default(),
                        },
                        _errors: Default::default(),
                    };
                    alarm_guard.push(uai.clone());
                    created_alarms.push(uai);
                }
            }
            Ok((created, created_alarms))
        }

        async fn delete_events(&self, event_ids: &[IdTupleCustom]) -> Result<(), String> {
            let mut guard = self.events.lock().unwrap();
            guard.retain(|(_, ev)| ev._id.as_ref().is_none_or(|id| !event_ids.contains(id)));
            let mut alarm_guard = self.alarms.lock().unwrap();
            alarm_guard.retain(|a| {
                !event_ids.iter().any(|id| {
                    id.list_id == a.alarmInfo.calendarRef.listId
                        && id.element_id == a.alarmInfo.calendarRef.elementId
                })
            });
            Ok(())
        }
    }

    fn sample_calendar(id: &str, name: &str, read_only: bool) -> CalendarInfo {
        CalendarInfo {
            id: GeneratedId(id.into()),
            name: name.into(),
            color: "#2196f3".into(),
            short_events: GeneratedId(format!("{id}-short")),
            long_events: GeneratedId(format!("{id}-long")),
            read_only,
        }
    }

    fn sample_event(uid: &str, summary: &str, start_ms: u64, end_ms: u64) -> CalendarEvent {
        CalendarEvent {
            _id: Some(IdTupleCustom::new(
                GeneratedId("cal1-short".into()),
                CustomId(format!("id-{uid}")),
            )),
            _permissions: GeneratedId::default(),
            _format: 0,
            _ownerGroup: Some(GeneratedId("cal1".into())),
            _ownerEncSessionKey: None,
            summary: summary.into(),
            description: String::new(),
            startTime: DateTime::from_millis(start_ms),
            endTime: DateTime::from_millis(end_ms),
            location: String::new(),
            uid: Some(uid.into()),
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

    fn basic_auth(user: &str, pass: &str) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        format!("Basic {encoded}")
    }

    fn req(method: &str, path: &str, auth: Option<&str>, body: &str) -> HttpRequest {
        let mut headers = Vec::new();
        if let Some(a) = auth {
            headers.push(("authorization".into(), a.to_owned()));
        }
        HttpRequest {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            headers,
            body: body.as_bytes().to_vec(),
            keep_alive: true,
        }
    }

    #[tokio::test]
    async fn thunderbird_discovery_and_auth_flow() {
        let backend = Arc::new(FakeCalendarBackend::new(
            vec![
                sample_calendar("cal1", "Personal", false),
                sample_calendar("cal2", "Shared RO", true),
            ],
            vec![(
                "cal1".into(),
                sample_event(
                    "u1@tuta.com",
                    "Dentist",
                    1_780_000_000_000,
                    1_780_003_600_000,
                ),
            )],
        ));
        let ctx = CalDavContext {
            backend,
            store: Arc::new(CalendarStore::new()),
            user_email: "me@tuta.com".into(),
            password: Some("bridge-secret".into()),
        };

        // 1. /.well-known/caldav redirects before auth.
        let r = handle_request(req("PROPFIND", "/.well-known/caldav", None, ""), &ctx).await;
        assert_eq!(r.status, 301);
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k == "Location" && v == "/dav/"));

        // 2. Unauthenticated request returns 401 Basic challenge.
        let r = handle_request(req("PROPFIND", "/dav/", None, ""), &ctx).await;
        assert_eq!(r.status, 401);
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k == "WWW-Authenticate" && v.contains("Basic")));

        // 3. Wrong password rejected.
        let bad = basic_auth("me@tuta.com", "wrong");
        let r = handle_request(req("PROPFIND", "/dav/", Some(&bad), ""), &ctx).await;
        assert_eq!(r.status, 401);

        let good = basic_auth("me@tuta.com", "bridge-secret");

        // 4. Root PROPFIND -> current-user-principal.
        let r = handle_request(
            req(
                "PROPFIND",
                "/dav/",
                Some(&good),
                "<D:propfind xmlns:D='DAV:'><D:prop><D:current-user-principal/></D:prop></D:propfind>",
            ),
            &ctx,
        )
        .await;
        assert_eq!(r.status, 207);
        let body = String::from_utf8(r.body).unwrap();
        assert!(body.contains("/dav/principals/user/"));

        // 5. Principal PROPFIND -> calendar-home-set + mailto.
        let r = handle_request(
            req("PROPFIND", "/dav/principals/user/", Some(&good), ""),
            &ctx,
        )
        .await;
        assert_eq!(r.status, 207);
        let body = String::from_utf8(r.body).unwrap();
        assert!(body.contains("/dav/calendars/"));
        assert!(body.contains("mailto:me@tuta.com"));

        // 6. Calendar home PROPFIND Depth: 1 lists both calendars + privileges.
        let mut home_req = req("PROPFIND", "/dav/calendars/", Some(&good), "");
        home_req.headers.push(("depth".into(), "1".into()));
        let r = handle_request(home_req, &ctx).await;
        assert_eq!(r.status, 207);
        let body = String::from_utf8(r.body).unwrap();
        assert!(body.contains("/dav/calendars/cal1/"));
        assert!(body.contains("Personal"));
        assert!(body.contains("/dav/calendars/cal2/"));
        assert!(body.contains("Shared RO"));
        assert!(body.contains("<D:write/>"));
    }

    #[tokio::test]
    async fn full_crud_multiget_query_and_preconditions() {
        let backend = Arc::new(FakeCalendarBackend::new(
            vec![
                sample_calendar("cal1", "Personal", false),
                sample_calendar("cal2", "ReadOnly", true),
            ],
            vec![],
        ));
        let ctx = CalDavContext {
            backend: backend.clone(),
            store: Arc::new(CalendarStore::new()),
            user_email: "me@tuta.com".into(),
            password: None,
        };

        // PUT new event (Thunderbird create flow with If-None-Match: *).
        let ics_create = "\
BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
BEGIN:VEVENT\r\n\
UID:tb-new-1\r\n\
SUMMARY:Lunch with Sam\r\n\
DTSTART:20260701T120000Z\r\n\
DTEND:20260701T130000Z\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";
        let mut put_req = req("PUT", "/dav/calendars/cal1/tb-new-1.ics", None, ics_create);
        put_req.headers.push(("if-none-match".into(), "*".into()));
        let r = handle_request(put_req, &ctx).await;
        assert_eq!(r.status, 201);
        let etag1 = r
            .headers
            .iter()
            .find(|(k, _)| k == "ETag")
            .unwrap()
            .1
            .clone();

        // Duplicate create with If-None-Match: * fails with 412.
        let mut dup_req = req("PUT", "/dav/calendars/cal1/tb-new-1.ics", None, ics_create);
        dup_req.headers.push(("if-none-match".into(), "*".into()));
        assert_eq!(handle_request(dup_req, &ctx).await.status, 412);

        // Read-only calendar refuses PUT with 403.
        let ro_req = req("PUT", "/dav/calendars/cal2/tb-new-1.ics", None, ics_create);
        assert_eq!(handle_request(ro_req, &ctx).await.status, 403);

        // GET returns the event + matching ETag.
        let get_r = handle_request(
            req("GET", "/dav/calendars/cal1/tb-new-1.ics", None, ""),
            &ctx,
        )
        .await;
        assert_eq!(get_r.status, 200);
        assert!(String::from_utf8(get_r.body)
            .unwrap()
            .contains("SUMMARY:Lunch with Sam"));

        // REPORT calendar-multiget fetches it + reports 404 for a missing href.
        let multiget = "\
<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
<D:prop><D:getetag/><C:calendar-data/></D:prop>\
<D:href>/dav/calendars/cal1/tb-new-1.ics</D:href>\
<D:href>/dav/calendars/cal1/missing.ics</D:href>\
</C:calendar-multiget>";
        let r = handle_request(req("REPORT", "/dav/calendars/cal1/", None, multiget), &ctx).await;
        assert_eq!(r.status, 207);
        let xml = String::from_utf8(r.body).unwrap();
        assert!(xml.contains("Lunch with Sam"));
        assert!(xml.contains("404 Not Found"));

        // PUT update with stale If-Match fails with 412.
        let ics_update = ics_create.replace("Lunch with Sam", "Dinner with Sam");
        let mut stale_put = req("PUT", "/dav/calendars/cal1/tb-new-1.ics", None, &ics_update);
        stale_put
            .headers
            .push(("if-match".into(), "\"wrong-etag\"".into()));
        assert_eq!(handle_request(stale_put, &ctx).await.status, 412);

        // PUT update with matching If-Match succeeds with 204 and new ETag.
        let mut ok_put = req("PUT", "/dav/calendars/cal1/tb-new-1.ics", None, &ics_update);
        ok_put.headers.push(("if-match".into(), etag1.clone()));
        let r = handle_request(ok_put, &ctx).await;
        assert_eq!(r.status, 204);
        let etag2 = r
            .headers
            .iter()
            .find(|(k, _)| k == "ETag")
            .unwrap()
            .1
            .clone();
        assert_ne!(etag1, etag2);

        // DELETE removes it from both store and backend.
        let mut del_req = req("DELETE", "/dav/calendars/cal1/tb-new-1.ics", None, "");
        del_req.headers.push(("if-match".into(), etag2));
        assert_eq!(handle_request(del_req, &ctx).await.status, 204);
        assert_eq!(
            handle_request(
                req("GET", "/dav/calendars/cal1/tb-new-1.ics", None, ""),
                &ctx
            )
            .await
            .status,
            404
        );
        assert!(backend.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn persistent_http_connection_serves_multiple_requests() {
        let backend = Arc::new(FakeCalendarBackend::new(
            vec![sample_calendar("cal1", "Work", false)],
            vec![],
        ));
        let ctx = CalDavContext {
            backend,
            store: Arc::new(CalendarStore::new()),
            user_email: "me@tuta.com".into(),
            password: None,
        };

        let (mut client, server) = tokio::io::duplex(16_384);
        let server_task = tokio::spawn(async move { serve_connection(server, &ctx).await });

        client
            .write_all(
                b"OPTIONS /dav/calendars/cal1/ HTTP/1.1\r\nHost: localhost\r\n\r\n\
                  PROPFIND /dav/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();

        let mut raw_resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut raw_resp)
            .await
            .unwrap();
        server_task.await.unwrap().unwrap();

        let resp_text = String::from_utf8(raw_resp).unwrap();
        assert!(resp_text.contains("HTTP/1.1 200 OK"));
        assert!(resp_text.contains("calendar-access"));
        assert!(resp_text.contains("HTTP/1.1 207 Multi-Status"));
        assert!(resp_text.contains("/dav/principals/user/"));
    }

    #[tokio::test]
    async fn calendar_query_filters_time_range_and_sync_collection_tracks_token() {
        // 2026-06-15 10:00Z..11:00Z (in June range) and 2026-08-01 10:00Z..11:00Z (outside June).
        let june_ev = sample_event(
            "in-june",
            "June Standup",
            1_781_517_600_000,
            1_781_521_200_000,
        );
        let aug_ev = sample_event(
            "in-aug",
            "August Retreat",
            1_785_578_400_000,
            1_785_582_000_000,
        );
        let backend = Arc::new(FakeCalendarBackend::new(
            vec![sample_calendar("cal1", "Work", false)],
            vec![("cal1".into(), june_ev), ("cal1".into(), aug_ev)],
        ));
        let ctx = CalDavContext {
            backend: backend.clone(),
            store: Arc::new(CalendarStore::new()),
            user_email: "me@tuta.com".into(),
            password: None,
        };

        let query = "\
<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
<D:prop><D:getetag/><C:calendar-data/></D:prop>\
<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">\
<C:time-range start=\"20260601T000000Z\" end=\"20260701T000000Z\"/>\
</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>";
        let r = handle_request(req("REPORT", "/dav/calendars/cal1/", None, query), &ctx).await;
        assert_eq!(r.status, 207);
        let body = String::from_utf8(r.body).unwrap();
        assert!(body.contains("June Standup"));
        assert!(!body.contains("August Retreat"));

        // Initial sync-collection returns both items and a sync-token.
        let sync1 = "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token/><D:prop><D:getetag/></D:prop></D:sync-collection>";
        let r1 = handle_request(req("REPORT", "/dav/calendars/cal1/", None, sync1), &ctx).await;
        assert_eq!(r1.status, 207);
        let body1 = String::from_utf8(r1.body).unwrap();
        assert!(body1.contains("in-june.ics") && body1.contains("in-aug.ics"));
        let token_start = body1.find("<D:sync-token>").unwrap() + "<D:sync-token>".len();
        let token_end = body1[token_start..].find("</D:sync-token>").unwrap() + token_start;
        let token = &body1[token_start..token_end];

        // Repeating sync-collection with the same token returns zero responses.
        let sync2 = format!(
            "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token>{token}</D:sync-token><D:prop><D:getetag/></D:prop></D:sync-collection>"
        );
        let r2 = handle_request(req("REPORT", "/dav/calendars/cal1/", None, &sync2), &ctx).await;
        let body2 = String::from_utf8(r2.body).unwrap();
        assert!(!body2.contains("<D:response>"));

        // Simulating a server-side deletion + event-bus dirty invalidation changes
        // the token: a sync with the stale token must get 403 DAV:valid-sync-token
        // so the client does a full resync instead of retaining a ghost event.
        backend
            .events
            .lock()
            .unwrap()
            .retain(|(_, ev)| ev.uid.as_deref() != Some("in-aug"));
        ctx.store.mark_calendar_dirty("cal1");
        let r3 = handle_request(req("REPORT", "/dav/calendars/cal1/", None, &sync2), &ctx).await;
        assert_eq!(r3.status, 403);
        let body3 = String::from_utf8(r3.body).unwrap();
        assert!(body3.contains("<D:valid-sync-token/>"), "{body3}");

        // Client falls back to an empty sync-token and receives only remaining items.
        let r4 = handle_request(req("REPORT", "/dav/calendars/cal1/", None, sync1), &ctx).await;
        assert_eq!(r4.status, 207);
        let body4 = String::from_utf8(r4.body).unwrap();
        assert!(body4.contains("in-june.ics"));
        assert!(!body4.contains("in-aug.ics"));
    }

    #[tokio::test]
    async fn put_and_delete_recurring_series_with_altered_instance() {
        let backend = Arc::new(FakeCalendarBackend::new(
            vec![sample_calendar("cal1", "Personal", false)],
            vec![],
        ));
        let ctx = CalDavContext {
            backend: backend.clone(),
            store: Arc::new(CalendarStore::new()),
            user_email: "me@tuta.com".into(),
            password: None,
        };

        let series_ics = "\
BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
BEGIN:VEVENT\r\n\
UID:series-42\r\n\
SUMMARY:Weekly Sync\r\n\
DTSTART:20260706T090000Z\r\n\
DTEND:20260706T100000Z\r\n\
RRULE:FREQ=WEEKLY;COUNT=4\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:series-42\r\n\
RECURRENCE-ID:20260713T090000Z\r\n\
SUMMARY:Weekly Sync (Moved)\r\n\
DTSTART:20260713T110000Z\r\n\
DTEND:20260713T120000Z\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

        let put = handle_request(
            req("PUT", "/dav/calendars/cal1/series-42.ics", None, series_ics),
            &ctx,
        )
        .await;
        assert_eq!(put.status, 201);
        assert_eq!(backend.events.lock().unwrap().len(), 2);

        let get = handle_request(
            req("GET", "/dav/calendars/cal1/series-42.ics", None, ""),
            &ctx,
        )
        .await;
        assert_eq!(get.status, 200);
        let text = String::from_utf8(get.body).unwrap();
        assert!(text.contains("RRULE:FREQ=WEEKLY;COUNT=4"));
        assert!(text.contains("RECURRENCE-ID:20260713T090000Z"));
        assert!(text.contains("Weekly Sync (Moved)"));

        let del = handle_request(
            req("DELETE", "/dav/calendars/cal1/series-42.ics", None, ""),
            &ctx,
        )
        .await;
        assert_eq!(del.status, 204);
        assert!(backend.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn get_put_get_preserves_and_updates_reminders() {
        let ev = sample_event("rem-1", "Dentist", 1_780_000_000_000, 1_780_003_600_000);
        let ev_id = ev._id.clone().unwrap();
        let mk_alarm = |trigger: &str, ident: &str| UserAlarmInfo {
            _id: None,
            _permissions: GeneratedId::default(),
            _format: 0,
            _ownerGroup: None,
            _ownerEncSessionKey: None,
            _ownerKeyVersion: None,
            _kdfNonce: None,
            alarmInfo: AlarmInfo {
                _id: None,
                trigger: trigger.into(),
                alarmIdentifier: ident.into(),
                calendarRef: CalendarEventRef {
                    _id: None,
                    listId: ev_id.list_id.clone(),
                    elementId: ev_id.element_id.clone(),
                },
                _errors: Default::default(),
            },
            _errors: Default::default(),
        };
        let backend = Arc::new(FakeCalendarBackend::with_alarms(
            vec![sample_calendar("cal1", "Personal", false)],
            vec![("cal1".into(), ev)],
            vec![mk_alarm("15M", "a1"), mk_alarm("1D", "a2")],
        ));
        let ctx = CalDavContext {
            backend: backend.clone(),
            store: Arc::new(CalendarStore::new()),
            user_email: "me@tuta.com".into(),
            password: None,
        };

        // 1. Thunderbird fetches the existing event (with both VALARMs).
        let get1 =
            handle_request(req("GET", "/dav/calendars/cal1/rem-1.ics", None, ""), &ctx).await;
        assert_eq!(get1.status, 200);
        let ics1 = String::from_utf8(get1.body).unwrap();
        assert!(ics1.contains("TRIGGER:-PT15M"), "{ics1}");
        assert!(ics1.contains("TRIGGER:-P1D"), "{ics1}");

        // 2. Thunderbird edits only the summary and sends PUT back.
        let edited_ics = ics1.replace("SUMMARY:Dentist", "SUMMARY:Dentist (Rescheduled)");
        let put = handle_request(
            req("PUT", "/dav/calendars/cal1/rem-1.ics", None, &edited_ics),
            &ctx,
        )
        .await;
        assert_eq!(put.status, 204);

        // 3. Immediate GET preserves both reminders.
        let get2 =
            handle_request(req("GET", "/dav/calendars/cal1/rem-1.ics", None, ""), &ctx).await;
        assert_eq!(get2.status, 200);
        let ics2 = String::from_utf8(get2.body).unwrap();
        assert!(ics2.contains("SUMMARY:Dentist (Rescheduled)"));
        assert!(ics2.contains("TRIGGER:-PT15M"), "{ics2}");
        assert!(ics2.contains("TRIGGER:-P1D"), "{ics2}");

        // 4. Reloading from the backend after cache invalidation ALSO keeps both reminders.
        ctx.store.mark_calendar_dirty("cal1");
        let get3 =
            handle_request(req("GET", "/dav/calendars/cal1/rem-1.ics", None, ""), &ctx).await;
        assert_eq!(get3.status, 200);
        let ics3 = String::from_utf8(get3.body).unwrap();
        assert!(ics3.contains("TRIGGER:-PT15M"), "{ics3}");
        assert!(ics3.contains("TRIGGER:-P1D"), "{ics3}");
        assert_eq!(backend.alarms.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn get_put_get_preserves_recurring_europe_berlin_dst_series() {
        use tutasdk::entities::generated::tutanota::CalendarRepeatRule;
        // 2026-03-22 09:00 Europe/Berlin (CET +01:00 -> 08:00Z), weekly across 2026-03-29 DST.
        let start_ms = 1_774_166_400_000u64; // 2026-03-22T08:00:00Z
        let end_ms = 1_774_170_000_000u64; // 2026-03-22T09:00:00Z
        let mut ev = sample_event("dst-berlin", "Monday Sync", start_ms, end_ms);
        ev.startTimeZone = Some("Europe/Berlin".into());
        ev.endTimeZone = Some("Europe/Berlin".into());
        ev.repeatRule = Some(CalendarRepeatRule {
            _id: None,
            frequency: 1, // WEEKLY
            endType: 0,
            endValue: None,
            interval: 1,
            timeZone: "Europe/Berlin".into(),
            excludedDates: vec![],
            advancedRules: vec![],
            _errors: Default::default(),
        });
        let backend = Arc::new(FakeCalendarBackend::new(
            vec![sample_calendar("cal1", "Work", false)],
            vec![("cal1".into(), ev)],
        ));
        let ctx = CalDavContext {
            backend: backend.clone(),
            store: Arc::new(CalendarStore::new()),
            user_email: "me@tuta.com".into(),
            password: None,
        };

        // 1. Thunderbird GETs the recurring event -> sees VTIMEZONE + TZID=Europe/Berlin at 09:00.
        let get1 = handle_request(
            req("GET", "/dav/calendars/cal1/dst-berlin.ics", None, ""),
            &ctx,
        )
        .await;
        assert_eq!(get1.status, 200);
        let ics1 = String::from_utf8(get1.body).unwrap();
        assert!(ics1.contains("BEGIN:VTIMEZONE"), "{ics1}");
        assert!(
            ics1.contains("DTSTART;TZID=Europe/Berlin:20260322T090000"),
            "{ics1}"
        );

        // 2. Thunderbird edits the summary and sends PUT back.
        let edited = ics1.replace("SUMMARY:Monday Sync", "SUMMARY:Weekly Standup");
        let put = handle_request(
            req("PUT", "/dav/calendars/cal1/dst-berlin.ics", None, &edited),
            &ctx,
        )
        .await;
        assert_eq!(put.status, 204);

        // 3. Backend event kept Europe/Berlin (not UTC) and exact 08:00Z startTime.
        {
            let stored = backend.events.lock().unwrap();
            assert_eq!(stored.len(), 1);
            let saved = &stored[0].1;
            assert_eq!(saved.summary, "Weekly Standup");
            assert_eq!(saved.startTime.as_millis(), start_ms);
            assert_eq!(saved.startTimeZone.as_deref(), Some("Europe/Berlin"));
            assert_eq!(saved.endTimeZone.as_deref(), Some("Europe/Berlin"));
            assert_eq!(saved.repeatRule.as_ref().unwrap().timeZone, "Europe/Berlin");
        }

        // 4. Subsequent GET still exports 09:00 Europe/Berlin with VTIMEZONE.
        let get2 = handle_request(
            req("GET", "/dav/calendars/cal1/dst-berlin.ics", None, ""),
            &ctx,
        )
        .await;
        let ics2 = String::from_utf8(get2.body).unwrap();
        assert!(ics2.contains("BEGIN:VTIMEZONE"), "{ics2}");
        assert!(
            ics2.contains("DTSTART;TZID=Europe/Berlin:20260322T090000"),
            "{ics2}"
        );
    }
}
