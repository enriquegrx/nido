//! The web interface: one page embedded in the binary, served on `GET /` behind the RPC's
//! Basic auth (the browser asks for it). The page reads and changes Nido's state through the
//! same JSON-RPC, so it needs nothing the RPC does not already offer. The logo and favicon are
//! served apart from the page.

use std::sync::Arc;

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};

use crate::rpc;
use crate::state::AppState;

const PAGE: &str = include_str!("ui/index.html");
const LOGO: &[u8] = include_bytes!("ui/logo.png");
const FAVICON: &[u8] = include_bytes!("ui/favicon.png");

/// Nido's logo, open to anyone: the browser asks for it before and outside the page's auth.
pub async fn logo() -> Response {
    png(LOGO)
}

pub async fn favicon() -> Response {
    png(FAVICON)
}

fn png(bytes: &'static [u8]) -> Response {
    ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "max-age=86400")], bytes).into_response()
}

pub async fn index(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !rpc::authorized(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"Nido\", charset=\"UTF-8\"")],
            "401 Unauthorized",
        )
            .into_response();
    }
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            // Everything is inline and nothing loads from elsewhere; no other site may frame it.
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                 img-src 'self'; connect-src 'self'; frame-ancestors 'none'",
            ),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        PAGE,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn state() -> Arc<AppState> {
        Arc::new(AppState::new("regtest", "u", "p", vec![], None, None, None))
    }

    fn basic(creds: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds);
        h.insert(header::AUTHORIZATION, format!("Basic {b64}").parse().unwrap());
        h
    }

    #[tokio::test]
    async fn without_credentials_the_browser_is_asked_for_them() {
        for headers in [HeaderMap::new(), basic("u:wrong")] {
            let r = index(State(state()), headers).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(r.headers()[header::WWW_AUTHENTICATE], "Basic realm=\"Nido\", charset=\"UTF-8\"");
        }
    }

    #[tokio::test]
    async fn with_credentials_it_serves_the_page_that_no_site_can_frame() {
        let r = index(State(state()), basic("u:p")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(r.headers()[header::X_FRAME_OPTIONS], "DENY");
        let csp = r.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("frame-ancestors 'none'") && csp.contains("connect-src 'self'"));
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        assert!(std::str::from_utf8(&body).unwrap().contains("<title>Nido</title>"));
    }

    #[tokio::test]
    async fn the_logo_and_favicon_are_png() {
        for r in [logo().await, favicon().await] {
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.headers()[header::CONTENT_TYPE], "image/png");
            let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
            assert_eq!(&body[..4], b"\x89PNG");
        }
    }
}
