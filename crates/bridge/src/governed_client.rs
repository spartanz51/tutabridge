//! Outbound rate governor for all Tuta API traffic.
//!
//! Every SDK request is routed through one [`GovernedRestClient`] so the bridge
//! cannot flood the Tuta API. It enforces three things neither the raw HTTP
//! client nor the SDK's own suspension layer provide:
//!
//! 1. **Bounded concurrency.** At most [`MAX_IN_FLIGHT`] requests run at once,
//!    capping the HTTP/2 stream fan-out at the source (attachment sub-loops,
//!    on-demand IMAP fetches across several client connections, and the syncer
//!    can otherwise stampede in parallel).
//! 2. **Throttle backoff.** On an HTTP 429/503 the governor suspends *all*
//!    outbound traffic. It honors the server's `retry-after` / `suspension-time`
//!    header when present and otherwise applies an escalating default backoff.
//!    The SDK's built-in `SuspendableRestClient` arms nothing when a 429 carries
//!    no header, which let the bridge keep hammering a rate-limited server.
//! 3. **Request deadlines.** A silent server must not hold a permit or
//!    stop the event handler indefinitely.
//!
//! Because a 429 is returned to the caller *and* arms the gate, the existing
//! retry layers (`sync::retry`, attachment retries) become self-correcting:
//! their next attempt blocks on the gate instead of amplifying the flood.
//!
//! Installed in [`crate::tuta`] via `Sdk::new_without_suspension`, replacing the
//! SDK suspension layer so there is exactly one authoritative choke point.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{RwLock, Semaphore};
use tokio::time::Instant;
use tutasdk::bindings::rest_client::{
    HttpMethod, RestClient, RestClientError, RestClientOptions, RestResponse,
};

/// Maximum number of Tuta API requests in flight at once.
const MAX_IN_FLIGHT: usize = 4;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(600);
/// First step of the default backoff, used when the server throttles without
/// telling us how long to wait.
const DEFAULT_BACKOFF_BASE: Duration = Duration::from_secs(2);
/// Ceiling for our own escalating backoff when the server gives no hint.
const MAX_DEFAULT_BACKOFF: Duration = Duration::from_secs(60);
/// Ceiling for a server-requested wait. We honor the server's retry-after, but
/// cap it so a pathological header cannot stall the bridge indefinitely.
const MAX_SERVER_BACKOFF: Duration = Duration::from_secs(300);

/// Response headers Tuta uses to advertise a throttle duration, in seconds.
/// Header names reach us lowercased (see [`RestResponse`]).
const RETRY_AFTER_HEADER: &str = "retry-after";
const SUSPENSION_TIME_HEADER: &str = "suspension-time";

// The SDK buffers the entire response, so we cannot reset a timer per chunk.
// Blob reads and writes carry a token. Draft bodies use the entity and service APIs.
fn request_timeout(url: &str) -> Duration {
    if url.contains("blobAccessToken=")
        || url.contains("/rest/tutanota/MailDetailsDraft/")
        || url.contains("/rest/tutanota/draftservice")
    {
        TRANSFER_TIMEOUT
    } else {
        REQUEST_TIMEOUT
    }
}

/// A [`RestClient`] decorator enforcing concurrency, backoff and request deadlines.
pub struct GovernedRestClient {
    inner: Arc<dyn RestClient>,
    permits: Arc<Semaphore>,
    /// When `Some`, no request proceeds until this instant has passed.
    suspended_until: Arc<RwLock<Option<Instant>>>,
    /// Count of consecutive header-less throttles, for escalating the default
    /// backoff. Reset on any 2xx response or any server-provided delay.
    consecutive_throttles: AtomicU32,
}

impl GovernedRestClient {
    pub fn new(inner: Arc<dyn RestClient>) -> Self {
        Self {
            inner,
            permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            suspended_until: Arc::new(RwLock::new(None)),
            consecutive_throttles: AtomicU32::new(0),
        }
    }

    /// Block until any active suspension has elapsed. Re-checks after each sleep
    /// because a concurrent request may have extended the suspension meanwhile.
    async fn wait_out_suspension(&self) {
        loop {
            let until = *self.suspended_until.read().await;
            match until {
                Some(t) => {
                    let now = Instant::now();
                    if t > now {
                        tokio::time::sleep(t - now).await;
                    } else {
                        return;
                    }
                }
                None => return,
            }
        }
    }

    /// Arm (or extend) the suspension so it lasts at least `backoff` from now.
    /// The longer of the existing and the new deadline wins.
    async fn suspend_for(&self, backoff: Duration) {
        let until = Instant::now() + backoff;
        let mut guard = self.suspended_until.write().await;
        match *guard {
            Some(existing) if existing >= until => {}
            _ => *guard = Some(until),
        }
    }

    /// Backoff for a throttle response: the server's requested seconds when
    /// present (clamped to a sane window, escalation reset), otherwise an
    /// escalating default (2s, 4s, 8s, ...) capped at [`MAX_BACKOFF`].
    fn backoff_for(&self, server_secs: Option<u64>) -> Duration {
        if let Some(secs) = server_secs {
            // Trust the server's requested wait (floored, capped only to avoid a
            // pathological stall).
            self.consecutive_throttles.store(0, Ordering::Relaxed);
            return Duration::from_secs(secs).clamp(DEFAULT_BACKOFF_BASE, MAX_SERVER_BACKOFF);
        }
        // No hint from the server: escalate our own guess, capped tighter.
        let n = self.consecutive_throttles.fetch_add(1, Ordering::Relaxed);
        let factor = 1u32 << n.min(5); // 1, 2, 4, 8, 16, 32
        DEFAULT_BACKOFF_BASE
            .saturating_mul(factor)
            .min(MAX_DEFAULT_BACKOFF)
    }

    fn note_success(&self) {
        self.consecutive_throttles.store(0, Ordering::Relaxed);
    }
}

/// If `resp` is a throttle (429/503), return `Some(server_secs)` where the inner
/// option is the server-advertised delay in seconds, if any. A non-throttle
/// response returns `None`.
fn throttle_delay(resp: &RestResponse) -> Option<Option<u64>> {
    if resp.status == 429 || resp.status == 503 {
        let secs = resp
            .headers
            .get(RETRY_AFTER_HEADER)
            .or_else(|| resp.headers.get(SUSPENSION_TIME_HEADER))
            .and_then(|v| v.trim().parse::<u64>().ok());
        Some(secs)
    } else {
        None
    }
}

#[async_trait]
impl RestClient for GovernedRestClient {
    async fn request_binary(
        &self,
        url: String,
        method: HttpMethod,
        options: RestClientOptions,
    ) -> Result<RestResponse, RestClientError> {
        // Take a concurrency permit first, then wait out any suspension while
        // holding it. This bounds both the number of in-flight requests and the
        // number that fire the instant a suspension lifts.
        let _permit = self
            .permits
            .acquire()
            .await
            .expect("rate governor semaphore is never closed");
        self.wait_out_suspension().await;

        let deadline = request_timeout(&url);
        let result =
            tokio::time::timeout(deadline, self.inner.request_binary(url, method, options))
                .await
                .map_err(|_| {
                    // URLs can contain access tokens.
                    log::warn!("Tuta HTTP request timed out after {deadline:?}");
                    RestClientError::NetworkError
                })?;

        if let Ok(ref resp) = result {
            if let Some(server_secs) = throttle_delay(resp) {
                let backoff = self.backoff_for(server_secs);
                log::warn!(
                    "Tuta throttled us (HTTP {}); pausing all API traffic for {:?}",
                    resp.status,
                    backoff
                );
                self.suspend_for(backoff).await;
            } else if (200..300).contains(&resp.status) {
                self.note_success();
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    fn opts() -> RestClientOptions {
        RestClientOptions {
            headers: HashMap::new(),
            body: None,
            suspension_behavior: None,
        }
    }

    fn resp(status: u32, headers: &[(&str, &str)]) -> RestResponse {
        RestResponse {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: None,
        }
    }

    /// A backend that records the peak number of simultaneous in-flight calls
    /// and replies with a configurable status.
    struct CountingClient {
        in_flight: Arc<AtomicUsize>,
        max_seen: Arc<AtomicUsize>,
        status: u32,
    }

    #[async_trait]
    impl RestClient for CountingClient {
        async fn request_binary(
            &self,
            _url: String,
            _method: HttpMethod,
            _options: RestClientOptions,
        ) -> Result<RestResponse, RestClientError> {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_seen.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(resp(self.status, &[]))
        }
    }

    #[test]
    fn throttle_delay_classifies_responses() {
        assert_eq!(throttle_delay(&resp(200, &[])), None);
        assert_eq!(throttle_delay(&resp(404, &[])), None);
        assert_eq!(throttle_delay(&resp(429, &[])), Some(None));
        assert_eq!(
            throttle_delay(&resp(429, &[("retry-after", "30")])),
            Some(Some(30))
        );
        assert_eq!(
            throttle_delay(&resp(429, &[("suspension-time", "12")])),
            Some(Some(12))
        );
        assert_eq!(
            throttle_delay(&resp(503, &[("retry-after", "5")])),
            Some(Some(5))
        );
        // garbage header value -> treated as "no hint"
        assert_eq!(
            throttle_delay(&resp(429, &[("retry-after", "soon")])),
            Some(None)
        );
    }

    #[test]
    fn backoff_honors_and_clamps_server_seconds() {
        let g = GovernedRestClient::new(Arc::new(CountingClient {
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_seen: Arc::new(AtomicUsize::new(0)),
            status: 200,
        }));
        // Below the floor clamps up to the base; above the ceiling clamps down.
        assert_eq!(g.backoff_for(Some(1)), DEFAULT_BACKOFF_BASE);
        assert_eq!(g.backoff_for(Some(9999)), MAX_SERVER_BACKOFF);
        assert_eq!(g.backoff_for(Some(10)), Duration::from_secs(10));
    }

    #[test]
    fn backoff_escalates_then_caps_without_header() {
        let g = GovernedRestClient::new(Arc::new(CountingClient {
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_seen: Arc::new(AtomicUsize::new(0)),
            status: 200,
        }));
        assert_eq!(g.backoff_for(None), Duration::from_secs(2));
        assert_eq!(g.backoff_for(None), Duration::from_secs(4));
        assert_eq!(g.backoff_for(None), Duration::from_secs(8));
        assert_eq!(g.backoff_for(None), Duration::from_secs(16));
        assert_eq!(g.backoff_for(None), Duration::from_secs(32));
        assert_eq!(g.backoff_for(None), MAX_DEFAULT_BACKOFF); // 64 -> capped at 60
        assert_eq!(g.backoff_for(None), MAX_DEFAULT_BACKOFF);
    }

    #[test]
    fn backoff_escalation_resets_on_server_value() {
        let g = GovernedRestClient::new(Arc::new(CountingClient {
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_seen: Arc::new(AtomicUsize::new(0)),
            status: 200,
        }));
        assert_eq!(g.backoff_for(None), Duration::from_secs(2));
        assert_eq!(g.backoff_for(None), Duration::from_secs(4));
        let _ = g.backoff_for(Some(10)); // server value resets the escalation
        assert_eq!(g.backoff_for(None), Duration::from_secs(2));
    }

    #[tokio::test]
    async fn concurrency_is_bounded() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let client = Arc::new(GovernedRestClient::new(Arc::new(CountingClient {
            in_flight: in_flight.clone(),
            max_seen: max_seen.clone(),
            status: 200,
        })));

        let mut handles = Vec::new();
        for _ in 0..20 {
            let c = client.clone();
            handles.push(tokio::spawn(async move {
                c.request_binary("u".into(), HttpMethod::GET, opts()).await
            }));
        }
        for h in handles {
            h.await.unwrap().unwrap();
        }
        let peak = max_seen.load(Ordering::SeqCst);
        assert!(peak >= 1, "at least one request ran");
        assert!(
            peak <= MAX_IN_FLIGHT,
            "peak in-flight {peak} exceeded cap {MAX_IN_FLIGHT}"
        );
    }

    async fn stalled_http_request(response: &[u8]) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tutasdk::net::native_rest_client::NativeRestClient;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/rest/tutanota/Mail/list/id",
            listener.local_addr().unwrap()
        );
        let client = GovernedRestClient::new(Arc::new(NativeRestClient::try_new().unwrap()));
        let start = Instant::now();
        let mut request = client.request_binary(url, HttpMethod::GET, opts());
        // Keep the connection open. Only switch to virtual time once the
        // request has reached the server, so the clock cannot outrun TCP.
        let _socket = tokio::select! {
            result = &mut request => panic!("request finished early: {result:?}"),
            socket = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut method = [0; 3];
                socket.read_exact(&mut method).await.unwrap();
                assert_eq!(&method, b"GET");
                socket.write_all(response).await.unwrap();
                socket
            } => socket,
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("no HTTP request"),
        };
        assert_eq!(client.permits.available_permits(), MAX_IN_FLIGHT - 1);
        tokio::time::pause();
        let result = tokio::time::timeout(REQUEST_TIMEOUT + Duration::from_secs(1), request)
            .await
            .expect("stalled request held its permit past the deadline");
        assert_eq!(result.unwrap_err(), RestClientError::NetworkError);
        assert!(start.elapsed() >= REQUEST_TIMEOUT);
        assert_eq!(client.permits.available_permits(), MAX_IN_FLIGHT);
    }

    #[tokio::test]
    async fn silent_http_server_releases_permit_on_timeout() {
        stalled_http_request(b"").await;
    }

    #[tokio::test]
    async fn stalled_http_body_releases_permit_on_timeout() {
        stalled_http_request(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na").await;
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_a_permit_and_backoff_does_not_spend_the_request_deadline() {
        let client = GovernedRestClient::new(Arc::new(CountingClient {
            in_flight: Arc::default(),
            max_seen: Arc::default(),
            status: 200,
        }));
        let permits = client
            .permits
            .acquire_many(MAX_IN_FLIGHT as u32)
            .await
            .unwrap();
        let wait = async {
            tokio::time::sleep(REQUEST_TIMEOUT * 2).await;
            client.suspend_for(MAX_SERVER_BACKOFF).await;
            drop(permits);
        };
        let request = client.request_binary("u".into(), HttpMethod::GET, opts());
        let (_, result) = tokio::join!(wait, request);
        assert_eq!(result.unwrap().status, 200);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_bodies_attachments_and_drafts_can_finish() {
        struct SlowClient;
        #[async_trait]
        impl RestClient for SlowClient {
            async fn request_binary(
                &self,
                _url: String,
                _method: HttpMethod,
                _options: RestClientOptions,
            ) -> Result<RestResponse, RestClientError> {
                tokio::time::sleep(REQUEST_TIMEOUT * 2).await;
                Ok(resp(200, &[]))
            }
        }
        let client = GovernedRestClient::new(Arc::new(SlowClient));
        for (method, path) in [
            (
                HttpMethod::GET,
                "/rest/storage/blobservice?blobAccessToken=t",
            ),
            (
                HttpMethod::GET,
                "/rest/tutanota/maildetailsblob/list?ids=id&blobAccessToken=t",
            ),
            (HttpMethod::GET, "/rest/tutanota/MailDetailsDraft/list/id"),
            (HttpMethod::POST, "/rest/tutanota/draftservice"),
        ] {
            let result = client.request_binary(path.into(), method, opts()).await;
            assert_eq!(result.unwrap().status, 200);
        }
    }

    #[tokio::test]
    async fn throttle_response_arms_suspension() {
        let g = GovernedRestClient::new(Arc::new(CountingClient {
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_seen: Arc::new(AtomicUsize::new(0)),
            status: 429, // every response is a throttle
        }));
        // No suspension before the first request.
        assert!(g.suspended_until.read().await.is_none());
        let _ = g
            .request_binary("u".into(), HttpMethod::GET, opts())
            .await
            .unwrap();
        // A 429 (no header) must arm a future suspension.
        let until = *g.suspended_until.read().await;
        assert!(until.is_some());
        assert!(until.unwrap() > Instant::now());
    }

    #[tokio::test]
    async fn wait_out_suspension_blocks_until_elapsed() {
        let g = GovernedRestClient::new(Arc::new(CountingClient {
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_seen: Arc::new(AtomicUsize::new(0)),
            status: 200,
        }));
        g.suspend_for(Duration::from_millis(60)).await;
        let start = Instant::now();
        g.wait_out_suspension().await;
        assert!(
            start.elapsed() >= Duration::from_millis(50),
            "wait returned too early: {:?}",
            start.elapsed()
        );
    }
}
