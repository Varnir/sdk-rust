//! Getting a request to a Varnir host, and reading what the ledger said.
//!
//! Two hosts, not one, and they are not interchangeable:
//!
//! - the GATEWAY is a list. Reads and signed ledger writes both walk it until
//!   one answers, because one gateway being down must not present as "this
//!   identity does not exist" or as a rejected transaction.
//! - the API is scanner-web: a single origin with nothing to fail over to,
//!   serving `/api/...`.
//!
//! [`Transport`] is a trait rather than a concrete HTTP client so that a
//! caller who already has one - an async runtime, a proxy, a test - can supply
//! it, and so the request a method issues can be asserted rather than mocked
//! at the socket. [`HttpTransport`] is the default.

use std::time::Duration;

use crate::errors::LedgerAnswer;
use crate::VarnirError;

/// The HTTP method, spelled as the vectors spell it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Get,
    Post,
    Put,
    Delete,
}

impl Verb {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

/// Which service a request is for.
///
/// Not cosmetic: the two differ in how they fail over and in what
/// authenticates them. Sending an `/api/...` path to a gateway is a 404, and
/// sending a signed header set to a gateway read is at best pointless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    Gateway,
    Api,
}

impl Base {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::Api => "api",
        }
    }
}

/// One request, as the client wants it sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub verb: Verb,
    pub base: Base,
    /// Absolute path including any query string, already percent-encoded.
    pub path: String,
    /// The EXACT body string to send.
    ///
    /// A string rather than a value, because for a signed request these are
    /// the bytes the signature covers. Re-serialising a parsed object is not
    /// guaranteed to reproduce them, and the mismatch surfaces as a 401 that
    /// looks like a bad key.
    pub body: Option<String>,
    pub headers: Vec<(String, String)>,
    /// A per-request timeout, overriding the transport's own default.
    /// `None` - almost every request - uses the default.
    pub timeout: Option<Duration>,
}

impl Request {
    pub fn get(base: Base, path: impl Into<String>) -> Self {
        Self { verb: Verb::Get, base, path: path.into(), body: None, headers: Vec::new(), timeout: None }
    }

    pub fn new(verb: Verb, base: Base, path: impl Into<String>) -> Self {
        Self { verb, base, path: path.into(), body: None, headers: Vec::new(), timeout: None }
    }

    /// Attaches a body and the content type that goes with it.
    ///
    /// `text/plain` is not a mistake where it is used: it keeps a browser's
    /// cross-origin POST a CORS "simple request", so the gateway never has to
    /// answer a preflight. The reference does the same for `/order` and
    /// `/order/prune`.
    pub fn with_body(mut self, body: impl Into<String>, content_type: &str) -> Self {
        self.body = Some(body.into());
        self.headers.push(("content-type".to_string(), content_type.to_string()));
        self
    }

    pub fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    /// Caps how long this one request may take, overriding the transport's
    /// default. A `Transport` that cannot honour it may ignore it.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

/// What a host answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Response {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// How requests reach Varnir.
pub trait Transport: Send + Sync {
    /// Sends one request and returns the first answer.
    ///
    /// An answer includes a 4xx: the ledger reports a refusal inside a 200,
    /// and scanner-web puts the reason for a 403 in the body, so a status is
    /// not by itself an outcome. Only "nobody answered" is an error here.
    fn send(&self, request: &Request) -> Result<Response, VarnirError>;

    /// Sends one request and returns the answer WHATEVER ITS STATUS, a 5xx
    /// included, with its response headers (names lower-cased). Only "nobody
    /// answered" is an error. For the wallet-check API, whose 5xx answers
    /// (`paused`, `busy`) are refusals with a meaning, and whose 429 carries
    /// `retry-after`.
    ///
    /// The DEFAULT returns no headers, so a custom transport written before
    /// this existed keeps working and only loses the retry hint.
    /// [`HttpTransport`] returns the real ones.
    ///
    /// The default returns no headers, so a custom transport that does not
    /// override this loses `Retry-After` (wallet checks then report no retry
    /// delay).
    fn send_with_headers(&self, request: &Request) -> Result<(Response, Vec<(String, String)>), VarnirError> {
        self.send(request).map(|response| (response, Vec::new()))
    }

    /// Sends the same request to EVERY gateway, returning each answer.
    ///
    /// For the three places where the first answer is not the answer: posting
    /// a resting order, pruning one, and claiming a pregenerated wallet. Each
    /// gateway keeps its own book and its own pool watchlist, so an order
    /// posted to one is invisible to a taker reading another, and a gateway
    /// with no wallets left replies 200 with an error body rather than
    /// failing - which means ordinary failover never triggers and the claim
    /// gives up with wallets sitting on the gateway next door.
    ///
    /// The default sends once. An implementation with one host has nothing to
    /// fan out to, and that is the honest answer rather than a pretence.
    fn send_all(&self, request: &Request) -> Vec<Result<Response, VarnirError>> {
        vec![self.send(request)]
    }

    /// Like [`Transport::send_all`], but one gateway at a time, stopping as
    /// soon as `answer` returns false. For a wallet claim: the first wallet
    /// or plan refusal settles it, so the remaining gateways are not asked.
    ///
    /// The default walks `send_all`'s answers, so a transport that only
    /// implements `send_all` still works; [`HttpTransport`] overrides it to
    /// send each request only when the previous answer asked for another.
    fn send_each(&self, request: &Request, answer: &mut dyn FnMut(Result<Response, VarnirError>) -> bool) {
        for result in self.send_all(request) {
            if !answer(result) {
                return;
            }
        }
    }

    /// A GET that needs to tell an HTTP status apart from an ordinary
    /// answer - `Client::send`'s wallet-by-address lookup, which must
    /// distinguish "not a Varnir address" (404) from a real outage.
    ///
    /// Unlike [`Transport::send`], which treats any non-5xx status as an
    /// answer worth returning immediately, this advances to the next
    /// gateway on ANY non-2xx status or a network error, returns on the
    /// first 2xx, and - once every gateway has failed - surfaces the LAST
    /// status seen via [`VarnirError::gateway_status`] (so a 500 then a 404
    /// reports as "not found", not as a generic outage).
    ///
    /// The DEFAULT here has no notion of "more than one gateway" - it is
    /// what a single-host fake (or a caller's own `Transport`) gets for
    /// free, by wrapping whatever [`Transport::send`] already does. Real
    /// per-gateway failover is [`HttpTransport`]'s own override.
    fn get_checked(&self, path: &str) -> Result<Response, VarnirError> {
        let request = Request::get(Base::Gateway, path);
        match self.send(&request) {
            Ok(response) if response.is_success() => Ok(response),
            Ok(response) => Err(VarnirError::gateway_status(
                response.status,
                format!("gateway {path} responded {}", response.status),
            )),
            Err(error) => Err(error),
        }
    }

    /// Submits a signed transaction envelope to the ledger, walking
    /// `Base::Gateway` hosts on a TRANSPORT failure only: a connect error,
    /// timeout, or an unreadable/non-JSON reply.
    ///
    /// Unlike [`Transport::send`], a non-2xx HTTP status whose body IS valid
    /// JSON is still an ANSWER here and does NOT advance to the next host -
    /// Activeledger can report a ledger rejection at any status, and
    /// resubmitting a rejected transaction's bytes to another node is a
    /// known crash hazard. Only a body that fails to parse counts as a
    /// transport failure, whatever the status.
    ///
    /// Returns the answer body together with whether an EARLIER host in
    /// this same call failed at the transport level, for
    /// [`read_ledger_response`] to stamp onto a resulting rejection as
    /// [`VarnirError::after_transport_failure`] - that earlier host may have
    /// committed and only lost the reply.
    ///
    /// The DEFAULT here is a single attempt via [`Transport::send`] -
    /// `after_transport_failure` is always `false`, correct for a
    /// `Transport` with nothing to fail over to. Real per-node failover is
    /// [`HttpTransport`]'s own override.
    fn submit(&self, body: String) -> Result<(String, bool), VarnirError> {
        let request = Request::new(Verb::Post, Base::Gateway, "/").with_body(body, "application/json");
        let response = self.send(&request)?;
        Ok((response.body, false))
    }

    /// Sends one request to ONE named ledger node, with no failover and no
    /// retry: the answer is that node's, or `Err` when it gave none
    /// (refused, timed out). Any HTTP status is an answer.
    ///
    /// For the two things that must address a node rather than "whichever
    /// gateway answers": the quorum reads (`POST /a/stream`, asked of every
    /// node and compared) and a tenant-tagged transfer, which enters at one
    /// chosen node. `node` is the node's base URL, `request.path` its path.
    /// `request.base` is not used.
    ///
    /// The DEFAULT refuses, so a custom transport written before this existed
    /// keeps compiling and fails loudly, naming what to implement, rather than
    /// sending a node-addressed request to a gateway. [`HttpTransport`]
    /// implements it.
    fn send_to_node(&self, node: &str, request: &Request) -> Result<Response, VarnirError> {
        let _ = (node, request);
        Err(VarnirError::validation(
            "this Transport cannot address a ledger node directly - implement \
             Transport::send_to_node to use tenant-tagged transfers and node reads",
        ))
    }
}

/// The `User-Agent` every request carries. Cloudflare, in front of the ledger
/// nodes, answers 403 "error code: 1010" to a request that has none.
pub const USER_AGENT: &str = concat!("varnir-sdk-rust/", env!("CARGO_PKG_VERSION"));

/// Why a capped read failed.
enum Capped {
    Http(reqwest::Error),
    Io(String),
    TooLong,
}

impl std::fmt::Display for Capped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Capped::Http(e) => write!(f, "{e}"),
            Capped::Io(e) => write!(f, "{e}"),
            Capped::TooLong => write!(f, "reply body over 8 MB"),
        }
    }
}

/// The default: blocking HTTP over the configured hosts.
pub struct HttpTransport {
    gateways: Vec<String>,
    api_base_url: Option<String>,
    http: reqwest::blocking::Client,
}

impl HttpTransport {
    pub fn new(gateways: Vec<String>, api_base_url: Option<String>) -> Result<Self, VarnirError> {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            // reqwest sends no User-Agent of its own, and the testnet ledger
            // nodes sit behind Cloudflare, which refuses a request without a
            // normal one (403, "error code: 1010").
            .user_agent(USER_AGENT)
            .build()
            .map_err(|e| VarnirError::validation(format!("building the HTTP client: {e}")))?;
        Ok(Self { gateways, api_base_url, http })
    }

    /// The hosts a request may be offered to, in order.
    fn hosts(&self, base: Base) -> Result<Vec<String>, VarnirError> {
        match base {
            Base::Gateway => {
                if self.gateways.is_empty() {
                    return Err(VarnirError::validation(
                        "no gateway URLs are configured - set ClientOptions::gateways",
                    ));
                }
                Ok(self.gateways.clone())
            }
            Base::Api => match &self.api_base_url {
                Some(url) => Ok(vec![url.clone()]),
                None => Err(VarnirError::validation(
                    "this call goes to Varnir's own API, and no API base URL is \
                     configured - set ClientOptions::api_base_url",
                )),
            },
        }
    }

    fn once(&self, host: &str, request: &Request) -> Result<Response, reqwest::Error> {
        self.once_capped(host, request, None).map_err(|e| match e {
            Capped::Http(e) => e,
            Capped::Io(_) | Capped::TooLong => unreachable!("no cap was set"),
        })
    }

    /// Like `once`, but a body longer than `cap` bytes stops the read, drops
    /// the response (which closes the connection) and is an error. The
    /// request timeout covers the whole exchange, body included, and tears it
    /// down the same way.
    fn once_capped(&self, host: &str, request: &Request, cap: Option<usize>) -> Result<Response, Capped> {
        let response = self.build(host, request).send().map_err(Capped::Http)?;
        Self::read_body(response, cap)
    }

    fn build(&self, host: &str, request: &Request) -> reqwest::blocking::RequestBuilder {
        let url = format!("{}{}", host.trim_end_matches('/'), request.path);
        let mut builder = match request.verb {
            Verb::Get => self.http.get(url),
            Verb::Post => self.http.post(url),
            Verb::Put => self.http.put(url),
            Verb::Delete => self.http.delete(url),
        };
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        if let Some(body) = &request.body {
            builder = builder.body(body.clone());
        }
        if let Some(timeout) = request.timeout {
            builder = builder.timeout(timeout);
        }
        builder
    }

    fn read_body(response: reqwest::blocking::Response, cap: Option<usize>) -> Result<Response, Capped> {
        let status = response.status().as_u16();
        let Some(cap) = cap else {
            return Ok(Response { status, body: response.text().map_err(Capped::Http)? });
        };
        use std::io::Read;
        let mut bytes = Vec::new();
        let mut limited = response.take(cap as u64 + 1);
        if let Err(error) = limited.read_to_end(&mut bytes) {
            return Err(Capped::Io(error.to_string()));
        }
        if bytes.len() > cap {
            return Err(Capped::TooLong); // `limited` drops here: the socket closes
        }
        Ok(Response { status, body: String::from_utf8_lossy(&bytes).into_owned() })
    }
}

impl Transport for HttpTransport {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        let hosts = self.hosts(request.base)?;
        let mut last = String::new();
        for host in &hosts {
            match self.once(host, request) {
                // A 5xx is the host failing rather than Varnir answering, so
                // the next one is worth asking. Anything below that is an
                // answer, including a 404 and a 403.
                Ok(response) if response.status >= 500 => {
                    last = format!("{host} returned {}", response.status);
                }
                Ok(response) => return Ok(response),
                Err(error) => last = format!("{host}: {error}"),
            }
        }
        Err(VarnirError::unreachable(format!(
            "none of the {} hosts answered {} {} ({last}) - this is a transport failure, \
             NOT an answer, and a write may or may not have landed",
            hosts.len(),
            request.verb.as_str(),
            request.path,
        )))
    }

    fn send_with_headers(&self, request: &Request) -> Result<(Response, Vec<(String, String)>), VarnirError> {
        let hosts = self.hosts(request.base)?;
        let mut last = String::new();
        for host in &hosts {
            match self.build(host, request).send() {
                Ok(response) => {
                    let headers: Vec<(String, String)> = response
                        .headers()
                        .iter()
                        .filter_map(|(name, value)| {
                            value.to_str().ok().map(|v| (name.as_str().to_ascii_lowercase(), v.to_string()))
                        })
                        .collect();
                    match Self::read_body(response, None) {
                        Ok(response) => return Ok((response, headers)),
                        Err(error) => last = format!("{host}: {error}"),
                    }
                }
                Err(error) => last = format!("{host}: {error}"),
            }
        }
        Err(VarnirError::unreachable(format!(
            "none of the {} hosts answered {} {} ({last}) - this is a transport failure, \
             NOT an answer, and a write may or may not have landed",
            hosts.len(),
            request.verb.as_str(),
            request.path,
        )))
    }

    fn send_all(&self, request: &Request) -> Vec<Result<Response, VarnirError>> {
        let hosts = match self.hosts(request.base) {
            Ok(hosts) => hosts,
            Err(error) => return vec![Err(error)],
        };
        hosts
            .iter()
            .map(|host| {
                self.once(host, request)
                    .map_err(|error| VarnirError::unreachable(format!("{host}: {error}")))
            })
            .collect()
    }

    fn send_each(&self, request: &Request, answer: &mut dyn FnMut(Result<Response, VarnirError>) -> bool) {
        let hosts = match self.hosts(request.base) {
            Ok(hosts) => hosts,
            Err(error) => {
                answer(Err(error));
                return;
            }
        };
        for host in &hosts {
            let result = self
                .once(host, request)
                .map_err(|error| VarnirError::unreachable(format!("{host}: {error}")));
            if !answer(result) {
                return;
            }
        }
    }

    fn send_to_node(&self, node: &str, request: &Request) -> Result<Response, VarnirError> {
        // A node is untrusted: its body is read through an 8 MB cap, and the
        // request timeout is a total deadline that closes the connection.
        self.once_capped(node, request, Some(crate::tenant::MAX_NODE_REPLY_BYTES))
            .map_err(|error| VarnirError::unreachable(format!("{node}: {error}")))
    }

    /// The real per-gateway failover [`Transport::get_checked`] describes:
    /// walks every configured gateway IN ORDER, advancing past any non-2xx
    /// status or network error, returning on the first 2xx. If every
    /// gateway fails, the error surfaced carries the LAST status seen (or
    /// none, if the last failure was a network error rather than an HTTP
    /// answer) - matching the TypeScript reference's `gatewayGet`.
    fn get_checked(&self, path: &str) -> Result<Response, VarnirError> {
        let hosts = self.hosts(Base::Gateway)?;
        let request = Request::get(Base::Gateway, path);
        let mut last_status: Option<u16> = None;
        let mut last_detail = String::new();
        for host in &hosts {
            match self.once(host, &request) {
                Ok(response) if response.is_success() => return Ok(response),
                Ok(response) => {
                    last_status = Some(response.status);
                    last_detail = format!("{host} responded {}", response.status);
                }
                Err(error) => {
                    last_status = None;
                    last_detail = format!("{host}: {error}");
                }
            }
        }
        let message = format!(
            "None of the {} gateways answered GET {} - Last error: {last_detail}",
            hosts.len(),
            request.path,
        );
        Err(match last_status {
            Some(status) => VarnirError::gateway_status(status, message),
            None => VarnirError::unreachable(message),
        })
    }

    /// The real per-node failover [`Transport::submit`] describes: walks
    /// every configured gateway IN ORDER, reading the body regardless of
    /// HTTP status. A body that parses as JSON is an answer and stops the
    /// walk immediately, whatever its status; only an unreadable/non-JSON
    /// body (or a network error) counts as a transport failure and moves to
    /// the next node.
    fn submit(&self, body: String) -> Result<(String, bool), VarnirError> {
        let hosts = self.hosts(Base::Gateway)?;
        let mut had_transport_failure = false;
        let mut last = String::new();
        for host in &hosts {
            let request = Request::new(Verb::Post, Base::Gateway, "/")
                .with_body(body.clone(), "application/json");
            match self.once(host, &request) {
                Ok(response) => {
                    if serde_json::from_str::<serde_json::Value>(&response.body).is_ok() {
                        return Ok((response.body, had_transport_failure));
                    }
                    had_transport_failure = true;
                    last = format!("{host} returned unreadable JSON (status {})", response.status);
                }
                Err(error) => {
                    had_transport_failure = true;
                    last = format!("{host}: {error}");
                }
            }
        }
        Err(VarnirError::unreachable(format!(
            "none of the {} hosts answered / ({last}) - this is a transport failure, \
             NOT an answer, and a write may or may not have landed",
            hosts.len(),
        ))
        // Any of them may have committed it and lost the reply.
        .repeat_safe(false))
    }
}

/// What the ledger did with a submitted transaction.
#[derive(Debug, Clone)]
pub struct LedgerReceipt {
    pub umid: String,
    /// Stream ids the transaction created. A held treasury proposal arrives
    /// as one of these rather than as an error.
    pub new_streams: Vec<String>,
    pub raw: serde_json::Value,
}

/// The rest of `text` after `prefix`, when the prefix ends at a word boundary.
fn after_word<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.strip_prefix(prefix)
        .filter(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
}

fn is_umid(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_not_confirmed(error: &str) -> bool {
    after_word(error, "Result not confirmed").is_some()
}

/// The entry node's own answers that do not decide the transaction. Anchored:
/// a contract's refusal that merely quotes one of them is still a refusal.
fn is_undecided(error: &str) -> bool {
    is_not_confirmed(error)
        || after_word(error, "Transaction Expired").is_some()
        || after_word(error, "Transaction Exists").is_some()
        || error.strip_prefix("Could not check whether ").is_some_and(|rest| {
            rest.get(..64).is_some_and(is_umid) && after_word(&rest[64..], " was already accepted").is_some()
        })
}

/// The umid an undecided answer names: the one the node resent the
/// transaction under when it says so.
fn umid_named(error: &str) -> Option<String> {
    let resent = error
        .rsplit_once("(resent as ")
        .and_then(|(_, rest)| rest.strip_suffix(')'))
        .filter(|umid| is_umid(umid));
    resent
        .or_else(|| (0..error.len()).find_map(|at| error.get(at..at + 64).filter(|part| is_umid(part))))
        .map(str::to_string)
}

/// The rejection for a node's answer in which nothing committed.
///
/// Every error is read: an undecided one is the message wherever it is in the
/// list, so `code` is never that of the refusal beside it (a caller would act
/// on that). The one exception is onboarding's "Stream Name Exists": that name
/// is taken whatever became of this transaction.
fn rejection_of(parsed: &serde_json::Value, had_transport_failure: bool) -> VarnirError {
    let summary = &parsed["$summary"];
    let mut errors: Vec<String> = summary["errors"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| match item {
                    serde_json::Value::String(text) => text.clone(),
                    serde_json::Value::Null => String::new(),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    let undecided = errors
        .iter()
        .find(|e| is_not_confirmed(e))
        .or_else(|| errors.iter().find(|e| is_undecided(e)))
        .cloned();
    let (message, unknown) = match (&undecided, errors.first()) {
        (Some(undecided), _) => {
            let exists = errors.iter().find(|e| e.to_lowercase().contains("stream name exists"));
            (exists.unwrap_or(undecided).clone(), true)
        }
        (None, Some(first)) => (first.clone(), had_transport_failure),
        (None, None) => {
            let message = if summary.is_object() {
                "the ledger answered no commits and no errors: the outcome is unknown".to_string()
            } else {
                let said: String = parsed.to_string().chars().take(200).collect();
                format!("the node answered without a result ({said}): the outcome is unknown")
            };
            errors.push(message.clone());
            (message, true)
        }
    };
    let mut error = VarnirError::from_rejection_after(message, unknown);
    error.answer = Some(Box::new(LedgerAnswer { umid: undecided.as_deref().and_then(umid_named), errors }));
    error
}

/// Reads a node's answer to a submitted transaction.
///
/// COMMIT DECIDES SUCCESS, NOT ERRORS. `$summary.errors` can be non-empty on a
/// transaction that committed perfectly well - a node that voted late, or
/// disagreed and lost, still lands in that array. Reading it as the failure
/// test makes a successful payment look failed, and the natural next move is
/// to send it again. That double-send has been observed on the live four-node
/// network: same amount, same destination, 0.7s apart. Every Varnir SDK gates
/// on `$summary.commit > 0` for this reason.
///
/// `commit` counts the nodes that committed and is 1 even on a clean success -
/// the response comes back as soon as the origin node commits rather than
/// waiting for the rest - so the test is `> 0`, never `== total`.
///
/// The HTTP status is not the outcome either: Activeledger answers 200 for a
/// transaction it refused.
///
/// `had_transport_failure` is `Client::submit`'s node loop reporting whether
/// an EARLIER node in the same call failed at the transport level before
/// this body was received; it is stamped onto a resulting rejection as
/// [`VarnirError::after_transport_failure`]. An answer that does not say
/// whether the transaction committed is an unknown outcome too, and carries
/// the same flag.
pub fn read_ledger_response(body: &str, had_transport_failure: bool) -> Result<LedgerReceipt, VarnirError> {
    let parsed: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| VarnirError::validation(format!("the node returned unreadable JSON: {e}")))?;
    let summary = &parsed["$summary"];
    let committed = summary["commit"].as_i64().unwrap_or(0) > 0;

    if !committed {
        return Err(rejection_of(&parsed, had_transport_failure));
    }

    let new_streams = parsed["$streams"]["new"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item["id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    Ok(LedgerReceipt {
        umid: parsed["$umid"].as_str().unwrap_or_default().to_string(),
        new_streams,
        raw: parsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    /// The one that matters: a COMMITTED transaction that also carries an
    /// error must read as success. The opposite reading is a double send.
    #[test]
    fn errors_on_a_committed_transaction_are_not_a_failure() {
        let body = r#"{"$summary":{"total":4,"vote":3,"commit":1,"errors":["Input Stream Position Incorrect"]},"$streams":{"new":[{"id":"S1"}]},"$umid":"U1"}"#;
        let receipt = read_ledger_response(body, false).expect("committed");
        assert_eq!(receipt.umid, "U1");
        assert_eq!(receipt.new_streams, vec!["S1".to_string()]);
    }

    #[test]
    fn no_commit_with_an_error_is_the_rejection() {
        let body = r#"{"$summary":{"total":4,"vote":0,"commit":0,"errors":["Balance Too Low"]}}"#;
        let error = read_ledger_response(body, false).unwrap_err();
        assert_eq!(error.code, ErrorCode::InsufficientBalance);
    }

    #[test]
    fn no_commit_and_no_reason_is_refused_rather_than_guessed() {
        let error = read_ledger_response(r#"{"$summary":{"commit":0}}"#, false).unwrap_err();
        assert_eq!(error.code, ErrorCode::ContractRejected);
        assert!(error.after_transport_failure, "an unknown outcome, never a clean refusal");
    }

    /// The anchors and word boundaries the reference's patterns have.
    #[test]
    fn undecided_answers_are_matched_whole() {
        let umid = "a".repeat(64);
        assert!(is_undecided("Transaction Exists"));
        assert!(is_undecided(&format!("Could not check whether {umid} was already accepted, try again shortly")));
        for refusal in [
            "Transaction Existsing".to_string(),
            " Transaction Exists".to_string(),
            "transaction exists".to_string(),
            "Could not check whether that was already accepted".to_string(),
            format!("Could not check whether {}\u{e9} was already accepted", "a".repeat(63)),
        ] {
            assert!(!is_undecided(&refusal), "{refusal}");
        }
        assert_eq!(umid_named(&format!("caf\u{e9} {umid}")), Some(umid));
        assert_eq!(umid_named("Transaction Expired : 1"), None);
    }
}
