//! The router's own answers: plain error pages (no user data), redirects
//! and ACME challenge responses.

use http::header::{self, HeaderName, HeaderValue};
use http::{Response, StatusCode};

use crate::body::RespBody;

/// Carries the machine reason of an error the router answered itself.
pub const X_OXARIUM_ERROR: HeaderName = HeaderName::from_static("x-oxarium-error");
pub const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Why the router answered instead of an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Malformed or ambiguous request.
    BadRequest,
    /// The internal listener does not know the source address.
    UnknownSource,
    /// No route for the hostname.
    UnknownHost,
    /// `Host` does not match the TLS server name of the connection.
    Misdirected,
    /// The request body is over the service's limit.
    BodyTooLarge,
    /// The request line and headers are over the limit.
    HeadTooLarge,
    /// The instance did not wake within the hold time.
    WakingTimeout,
    /// No instance can serve the request (no deployment, or none came up
    /// within the hold time).
    NoUpstream,
    /// The service's environment or project is suspended.
    Suspended,
    /// The service is at its limit of concurrent or held requests.
    TooManyRequests,
    /// The router is at its limit of requests in flight, all or of this client
    /// (fleet-protocol.md "The routers bound themselves").
    Overloaded,
    /// The upstream refused, reset or answered garbage.
    UpstreamFailed,
    /// The port of a sandbox takes no connection.
    NothingListens,
    /// The upstream did not send a response head in time.
    UpstreamTimeout,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::UnknownSource => "unknown_source",
            Self::UnknownHost => "unknown_host",
            Self::Misdirected => "misdirected_request",
            Self::BodyTooLarge => "body_too_large",
            Self::HeadTooLarge => "head_too_large",
            Self::WakingTimeout => "waking_timeout",
            Self::NoUpstream => "no_upstream",
            Self::Suspended => "suspended",
            Self::TooManyRequests => "too_many_requests",
            Self::Overloaded => "overloaded",
            Self::UpstreamFailed => "upstream_failed",
            Self::NothingListens => "nothing_listens",
            Self::UpstreamTimeout => "upstream_timeout",
        }
    }

    pub fn status(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::UnknownSource => StatusCode::FORBIDDEN,
            Self::UnknownHost => StatusCode::NOT_FOUND,
            Self::Misdirected => StatusCode::MISDIRECTED_REQUEST,
            Self::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::HeadTooLarge => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            Self::WakingTimeout | Self::NoUpstream | Self::Suspended | Self::TooManyRequests | Self::Overloaded => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::UpstreamFailed | Self::NothingListens => StatusCode::BAD_GATEWAY,
            Self::UpstreamTimeout => StatusCode::GATEWAY_TIMEOUT,
        }
    }

    /// Whether the client should simply try again shortly (`Retry-After`).
    fn retryable(self) -> bool {
        matches!(self, Self::WakingTimeout | Self::NoUpstream | Self::TooManyRequests | Self::Overloaded)
    }

    fn message(self) -> &'static str {
        match self {
            Self::BadRequest => "The request could not be understood.",
            Self::UnknownSource => "This address is not part of an environment.",
            Self::UnknownHost => "There is no application at this address.",
            Self::Misdirected => "This connection cannot be used for this hostname.",
            Self::BodyTooLarge => "The request body is too large.",
            Self::HeadTooLarge => "The request headers are too large.",
            Self::WakingTimeout => "The application is starting. Try again in a moment.",
            Self::NoUpstream => "The application is not running right now.",
            Self::Suspended => "This application is suspended.",
            Self::TooManyRequests => "The application is busy. Try again in a moment.",
            Self::Overloaded => "Too many requests at once. Try again in a moment.",
            Self::UpstreamFailed => "The application did not answer correctly.",
            Self::NothingListens => {
                "Nothing listens on this port of the sandbox. A program there has to listen on 0.0.0.0, not on 127.0.0.1."
            }
            Self::UpstreamTimeout => "The application took too long to answer.",
        }
    }
}

/// The error page for `reason`. `request_id` is repeated so a user can
/// quote it; `retry_after_s` is sent with the retryable `503`s.
pub fn error(reason: Reason, request_id: Option<&HeaderValue>, retry_after_s: u32) -> Response<RespBody> {
    let status = reason.status();
    let title = status.canonical_reason().unwrap_or("Error");
    let body = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{code} {title}</title></head>\n\
         <body><h1>{code} {title}</h1><p>{message}</p></body></html>\n",
        code = status.as_u16(),
        message = reason.message(),
    );
    let mut response = Response::new(RespBody::full(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_OXARIUM_ERROR, HeaderValue::from_static(reason.code()));
    if reason.retryable() {
        headers.insert(header::RETRY_AFTER, HeaderValue::from(retry_after_s));
    }
    if let Some(id) = request_id {
        headers.insert(X_REQUEST_ID, id.clone());
    }
    response
}

/// `308 Permanent Redirect` to `location`.
pub fn redirect(location: &str) -> Response<RespBody> {
    redirect_with(StatusCode::PERMANENT_REDIRECT, location)
}

/// `307 Temporary Redirect` to `location`, which nothing remembers: a server that moved to other
/// names may move back, and a browser that kept both ways would go round in a circle.
pub fn moved(location: &str) -> Response<RespBody> {
    let mut response = redirect_with(StatusCode::TEMPORARY_REDIRECT, location);
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `303 See Other` to an address without the key that has opened it, which `cookie` says from now on.
pub fn let_in(location: &str, cookie: HeaderValue) -> Response<RespBody> {
    let mut response = redirect_with(StatusCode::SEE_OTHER, location);
    let headers = response.headers_mut();
    headers.insert(header::SET_COOKIE, cookie);
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn redirect_with(status: StatusCode, location: &str) -> Response<RespBody> {
    let Ok(location) = HeaderValue::from_str(location) else {
        return error(Reason::BadRequest, None, 0);
    };
    let mut response = Response::new(RespBody::Empty);
    *response.status_mut() = status;
    response.headers_mut().insert(header::LOCATION, location);
    response.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    response
}

/// A small `text/plain` answer.
pub fn text(status: StatusCode, body: &str) -> Response<RespBody> {
    let mut response = Response::new(RespBody::full(body.to_owned()));
    *response.status_mut() = status;
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    response
}
