//! The web interface: one page embedded in the binary, served on `GET /` behind the RPC's
//! Basic auth (the browser asks for it) or the desktop app's session cookie. The page reads
//! and changes Nido's state through the same JSON-RPC, so it needs nothing the RPC does not
//! already offer. The logo and favicon are served apart from the page.

use std::sync::Arc;

use axum::{
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::rpc;
use crate::state::AppState;

const PAGE: &str = include_str!("ui/index.html");
const LOGO: &[u8] = include_bytes!("ui/logo.png");
/// The nest with no bird yet: the bar shows it until the first wallet arrives.
const EMPTY_LOGO: &[u8] = include_bytes!("ui/logo-vacio.png");
const FAVICON: &[u8] = include_bytes!("ui/favicon.png");
const EXIT_FLAGS: &[u8] = include_bytes!("ui/exit-flags.png");

/// Nido's logo, open to anyone: the browser asks for it before and outside the page's auth.
pub async fn logo() -> Response {
    png(LOGO)
}

pub async fn empty_logo() -> Response {
    png(EMPTY_LOGO)
}

pub async fn favicon() -> Response {
    png(FAVICON)
}

pub async fn exit_flags() -> Response {
    png(EXIT_FLAGS)
}

// No cache: a new version's logo shows at once instead of a day later.
fn png(bytes: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        bytes,
    )
        .into_response()
}

pub async fn index(
    State(state): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    // The desktop app opens `/?token=<its secret>`: trade it for a session cookie and drop
    // it from the address, so the page and its RPC calls go in without a login prompt.
    let offered = query
        .as_deref()
        .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("token=")));
    if let (Some(offered), Some(token)) = (offered, rpc::ui_token(&state))
        && offered == token
    {
        return (
            StatusCode::SEE_OTHER,
            [
                (header::LOCATION, "/".to_string()),
                (
                    header::SET_COOKIE,
                    format!(
                        "{}={token}; HttpOnly; SameSite=Strict; Path=/",
                        rpc::SESSION_COOKIE
                    ),
                ),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
        )
            .into_response();
    }
    if !rpc::authorized(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                "Basic realm=\"Nido\", charset=\"UTF-8\"",
            )],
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
        h.insert(
            header::AUTHORIZATION,
            format!("Basic {b64}").parse().unwrap(),
        );
        h
    }

    #[tokio::test]
    async fn without_credentials_the_browser_is_asked_for_them() {
        for headers in [HeaderMap::new(), basic("u:wrong")] {
            let r = index(State(state()), RawQuery(None), headers).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                r.headers()[header::WWW_AUTHENTICATE],
                "Basic realm=\"Nido\", charset=\"UTF-8\""
            );
        }
    }

    #[tokio::test]
    async fn with_credentials_it_serves_the_page_that_no_site_can_frame() {
        let r = index(State(state()), RawQuery(None), basic("u:p")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        assert_eq!(r.headers()[header::X_FRAME_OPTIONS], "DENY");
        let csp = r.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.contains("frame-ancestors 'none'") && csp.contains("connect-src 'self'"));
        let body = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("<title>NIDO ++ · NIDO de Semilla Bitcoin</title>")
        );
    }

    fn with_token(token: &str) -> Arc<AppState> {
        let mut s = AppState::new("regtest", "u", "p", vec![], None, None, None);
        s.ui_token = Some(token.to_string());
        Arc::new(s)
    }

    fn cookie(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, value.parse().unwrap());
        h
    }

    #[tokio::test]
    async fn the_apps_token_opens_a_session_without_the_login_prompt() {
        let r = index(
            State(with_token("t0k3n")),
            RawQuery(Some("token=t0k3n".into())),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(r.headers()[header::LOCATION], "/");
        assert_eq!(
            r.headers()[header::SET_COOKIE],
            "nidoplusplus_ui=t0k3n; HttpOnly; SameSite=Strict; Path=/"
        );

        let page = index(
            State(with_token("t0k3n")),
            RawQuery(None),
            cookie("theme=x; nidoplusplus_ui=t0k3n"),
        )
        .await;
        assert_eq!(page.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_wrong_or_missing_token_opens_nothing() {
        for (state, query) in [
            (with_token("t0k3n"), "token=wrong"),
            (state(), "token="),
            (with_token(""), "token="),
        ] {
            let r = index(State(state), RawQuery(Some(query.into())), HeaderMap::new()).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{query}");
            assert!(r.headers().get(header::SET_COOKIE).is_none());
        }
        for (state, value) in [
            (state(), "nidoplusplus_ui="),
            (with_token(""), "nidoplusplus_ui="),
            (with_token("t0k3n"), "nidoplusplus_ui=wrong"),
        ] {
            let r = index(State(state), RawQuery(None), cookie(value)).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{value}");
        }
    }

    #[tokio::test]
    async fn the_logo_and_favicon_are_png() {
        for r in [
            logo().await,
            empty_logo().await,
            favicon().await,
            exit_flags().await,
        ] {
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.headers()[header::CONTENT_TYPE], "image/png");
            assert_eq!(
                r.headers()[header::CACHE_CONTROL],
                "no-cache",
                "a new version's logo shows at once"
            );
            let body = axum::body::to_bytes(r.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(&body[..4], b"\x89PNG");
        }
    }
}
