use std::collections::VecDeque;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::net::TcpStream;

pub const MAX_QUERY_LEN: usize = 200;
pub const MAX_REQUESTS_PER_MINUTE: usize = 10;
pub const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
pub const PROXY_HEALTH_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_RESPONSE_BYTES: usize = 512 * 1024;

pub const DUCKDUCKGO_HTML_URL: &str = "https://html.duckduckgo.com/html/";
pub const DUCKDUCKGO_LITE_URL: &str = "https://lite.duckduckgo.com/lite/";
pub const ALLOWED_SEARCH_URLS: &[&str] = &[DUCKDUCKGO_HTML_URL, DUCKDUCKGO_LITE_URL];

pub const FORBIDDEN_PATTERNS: &[&str] = &[
    "c:\\",
    "d:\\",
    "e:\\",
    "/home/",
    "/etc/",
    "-----begin",
    "api_key",
    "password=",
];

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GuardError {
    #[error(
        "Kill Switch activado: todas las peticiones de red están bloqueadas en esta sesión ({0})"
    )]
    KillSwitchTripped(String),

    #[error("Proxy SOCKS5 inalcanzable en {addr} ({reason}); cero fallback a IP directa")]
    ProxyUnreachable { addr: String, reason: String },

    #[error("La consulta está vacía")]
    EmptyQuery,

    #[error("Consulta demasiado larga: {actual} caracteres (máximo permitido: {max})")]
    QueryTooLong { max: usize, actual: usize },

    #[error("Patrón de posible exfiltración detectado en la consulta: '{pattern}'")]
    ExfiltrationPatternDetected { pattern: String },

    #[error("Límite de tasa excedido: máximo {max} peticiones por minuto")]
    RateLimitExceeded { max: usize },

    #[error("Content-Type no permitido: '{content_type}' (solo se acepta text/html o text/plain)")]
    InvalidContentType { content_type: String },

    #[error("La respuesta excede el límite duro de {max} bytes")]
    ResponseTooLarge { max: usize },

    #[error("URL fuera de la allowlist permitida: '{url}'")]
    UrlNotAllowed { url: String },
}

#[derive(Debug)]
pub struct NetworkGuard {
    proxy_addr: String,
    tripped: Option<String>,
    request_timestamps: VecDeque<Instant>,
    max_query_len: usize,
    max_requests_per_window: usize,
    rate_window: Duration,
    max_response_bytes: usize,
    proxy_timeout: Duration,
}

impl NetworkGuard {
    pub fn new(proxy_addr: impl Into<String>) -> Self {
        Self {
            proxy_addr: proxy_addr.into(),
            tripped: None,
            request_timestamps: VecDeque::new(),
            max_query_len: MAX_QUERY_LEN,
            max_requests_per_window: MAX_REQUESTS_PER_MINUTE,
            rate_window: RATE_LIMIT_WINDOW,
            max_response_bytes: MAX_RESPONSE_BYTES,
            proxy_timeout: PROXY_HEALTH_TIMEOUT,
        }
    }

    pub fn proxy_addr(&self) -> &str {
        &self.proxy_addr
    }

    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.is_some()
    }

    pub fn tripped_reason(&self) -> Option<&str> {
        self.tripped.as_deref()
    }

    pub fn check_not_tripped(&self) -> Result<(), GuardError> {
        if let Some(reason) = &self.tripped {
            return Err(GuardError::KillSwitchTripped(reason.clone()));
        }
        Ok(())
    }

    pub fn trip(&mut self, reason: impl Into<String>) -> GuardError {
        let stored = if let Some(existing) = &self.tripped {
            existing.clone()
        } else {
            let new_reason = reason.into();
            self.tripped = Some(new_reason.clone());
            new_reason
        };
        GuardError::KillSwitchTripped(stored)
    }

    pub fn audit_query(&mut self, query: &str) -> Result<(), GuardError> {
        self.check_not_tripped()?;

        if query.trim().is_empty() {
            return Err(GuardError::EmptyQuery);
        }

        let actual_len = query.chars().count();
        if actual_len > self.max_query_len {
            let err = GuardError::QueryTooLong {
                max: self.max_query_len,
                actual: actual_len,
            };
            self.trip(err.to_string());
            return Err(err);
        }

        let lower = query.to_ascii_lowercase();
        for pattern in FORBIDDEN_PATTERNS {
            if lower.contains(pattern) {
                let err = GuardError::ExfiltrationPatternDetected {
                    pattern: (*pattern).to_string(),
                };
                self.trip(err.to_string());
                return Err(err);
            }
        }

        Ok(())
    }

    pub fn check_rate_limit(&mut self) -> Result<(), GuardError> {
        self.check_rate_limit_at(Instant::now())
    }

    pub(crate) fn check_rate_limit_at(&mut self, now: Instant) -> Result<(), GuardError> {
        self.check_not_tripped()?;

        while let Some(&oldest) = self.request_timestamps.front() {
            if now.saturating_duration_since(oldest) >= self.rate_window {
                self.request_timestamps.pop_front();
            } else {
                break;
            }
        }

        if self.request_timestamps.len() >= self.max_requests_per_window {
            let err = GuardError::RateLimitExceeded {
                max: self.max_requests_per_window,
            };
            self.trip(err.to_string());
            return Err(err);
        }

        self.request_timestamps.push_back(now);
        Ok(())
    }

    pub async fn verify_proxy_alive(&mut self) -> Result<(), GuardError> {
        self.check_not_tripped()?;

        let connect_result =
            tokio::time::timeout(self.proxy_timeout, TcpStream::connect(&self.proxy_addr)).await;

        match connect_result {
            Ok(Ok(_stream)) => Ok(()),
            Ok(Err(err)) => {
                let guard_err = GuardError::ProxyUnreachable {
                    addr: self.proxy_addr.clone(),
                    reason: err.to_string(),
                };
                self.trip(guard_err.to_string());
                Err(guard_err)
            }
            Err(_elapsed) => {
                let guard_err = GuardError::ProxyUnreachable {
                    addr: self.proxy_addr.clone(),
                    reason: format!("timeout tras {}s", self.proxy_timeout.as_secs()),
                };
                self.trip(guard_err.to_string());
                Err(guard_err)
            }
        }
    }

    pub async fn pre_request_check(&mut self, query: &str) -> Result<(), GuardError> {
        self.check_not_tripped()?;
        self.audit_query(query)?;
        self.check_rate_limit()?;
        self.verify_proxy_alive().await?;
        Ok(())
    }

    pub fn validate_url_allowed(&mut self, url: &str) -> Result<(), GuardError> {
        self.check_not_tripped()?;

        let base_url = match url.find(['?', '#']) {
            Some(idx) => &url[..idx],
            None => url,
        };

        if !ALLOWED_SEARCH_URLS.contains(&base_url) {
            let err = GuardError::UrlNotAllowed {
                url: url.to_string(),
            };
            self.trip(err.to_string());
            return Err(err);
        }

        Ok(())
    }

    pub fn validate_content_type(&mut self, content_type: Option<&str>) -> Result<(), GuardError> {
        self.check_not_tripped()?;

        let Some(raw) = content_type else {
            let err = GuardError::InvalidContentType {
                content_type: "(ausente)".to_string(),
            };
            self.trip(err.to_string());
            return Err(err);
        };

        let media_type = match raw.split_once(';') {
            Some((mime, _)) => mime.trim().to_ascii_lowercase(),
            None => raw.trim().to_ascii_lowercase(),
        };

        if media_type == "text/html" || media_type == "text/plain" {
            return Ok(());
        }

        let err = GuardError::InvalidContentType {
            content_type: raw.to_string(),
        };
        self.trip(err.to_string());
        Err(err)
    }

    pub fn validate_chunk_size(
        &mut self,
        accumulated: usize,
        chunk_len: usize,
    ) -> Result<usize, GuardError> {
        self.check_not_tripped()?;

        let Some(new_total) = accumulated.checked_add(chunk_len) else {
            let err = GuardError::ResponseTooLarge {
                max: self.max_response_bytes,
            };
            self.trip(err.to_string());
            return Err(err);
        };

        if new_total > self.max_response_bytes {
            let err = GuardError::ResponseTooLarge {
                max: self.max_response_bytes,
            };
            self.trip(err.to_string());
            return Err(err);
        }

        Ok(new_total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn blocks_all_forbidden_patterns_case_insensitive() {
        let samples = [
            ("leer C:\\Users\\admin\\secrets.txt", "c:\\"),
            ("buscar en D:\\backup", "d:\\"),
            ("archivo E:\\clave.pem", "e:\\"),
            ("ruta /HOME/user/.ssh", "/home/"),
            ("dump /ETC/passwd", "/etc/"),
            ("-----BEGIN PRIVATE KEY-----", "-----begin"),
            ("filtrar API_KEY=123", "api_key"),
            ("user Password=secreto", "password="),
        ];

        for (query, expected_pattern) in samples {
            let mut guard = NetworkGuard::new("127.0.0.1:9050");
            let err = guard.audit_query(query).expect_err("debería bloquear");
            assert_eq!(
                err,
                GuardError::ExfiltrationPatternDetected {
                    pattern: expected_pattern.to_string()
                }
            );
            assert!(guard.is_tripped());
        }
    }

    #[test]
    fn empty_query_is_rejected_without_tripping_kill_switch() {
        let mut guard = NetworkGuard::new("127.0.0.1:9050");
        assert_eq!(guard.audit_query("   "), Err(GuardError::EmptyQuery));
        assert!(!guard.is_tripped());
    }

    #[test]
    fn query_exceeding_max_length_trips_kill_switch() {
        let mut guard = NetworkGuard::new("127.0.0.1:9050");
        let valid_max = "a".repeat(MAX_QUERY_LEN);
        assert!(guard.audit_query(&valid_max).is_ok());

        let too_long = "a".repeat(MAX_QUERY_LEN + 1);
        let err = guard.audit_query(&too_long).expect_err("debería bloquear");
        assert_eq!(
            err,
            GuardError::QueryTooLong {
                max: MAX_QUERY_LEN,
                actual: MAX_QUERY_LEN + 1
            }
        );
        assert!(guard.is_tripped());
    }

    #[test]
    fn kill_switch_remains_permanently_tripped() {
        let mut guard = NetworkGuard::new("127.0.0.1:9050");
        let first_err = guard
            .audit_query("ver /etc/shadow")
            .expect_err("debería disparar kill switch");
        assert!(matches!(
            first_err,
            GuardError::ExfiltrationPatternDetected { .. }
        ));
        assert!(guard.is_tripped());

        let subsequent = guard
            .audit_query("documentacion oficial de rust")
            .expect_err("debería permanecer bloqueado");
        assert!(matches!(subsequent, GuardError::KillSwitchTripped(_)));
        assert!(guard.tripped_reason().is_some());
    }

    #[test]
    fn rate_limit_blocks_eleventh_request_in_window() {
        let mut guard = NetworkGuard::new("127.0.0.1:9050");
        let start = Instant::now();

        for i in 0..MAX_REQUESTS_PER_MINUTE {
            assert!(guard
                .check_rate_limit_at(start + Duration::from_secs(i as u64))
                .is_ok());
        }

        let err = guard
            .check_rate_limit_at(start + Duration::from_secs(30))
            .expect_err("la 11a petición debe fallar");
        assert_eq!(
            err,
            GuardError::RateLimitExceeded {
                max: MAX_REQUESTS_PER_MINUTE
            }
        );
        assert!(guard.is_tripped());
    }

    #[test]
    fn rate_limit_allows_requests_after_sliding_window() {
        let mut guard = NetworkGuard::new("127.0.0.1:9050");
        let start = Instant::now();

        for _ in 0..MAX_REQUESTS_PER_MINUTE {
            assert!(guard.check_rate_limit_at(start).is_ok());
        }

        let after_window = start + Duration::from_secs(61);
        assert!(guard.check_rate_limit_at(after_window).is_ok());
        assert!(!guard.is_tripped());
    }

    #[test]
    fn content_type_validation_accepts_only_html_and_plain_text() {
        let allowed = [
            Some("text/html"),
            Some("text/html; charset=utf-8"),
            Some("text/plain; charset=UTF-8"),
        ];
        for ct in allowed {
            let mut guard = NetworkGuard::new("127.0.0.1:9050");
            assert!(guard.validate_content_type(ct).is_ok());
            assert!(!guard.is_tripped());
        }

        let rejected = [
            Some("application/json"),
            Some("application/octet-stream"),
            None,
        ];
        for ct in rejected {
            let mut guard = NetworkGuard::new("127.0.0.1:9050");
            let err = guard
                .validate_content_type(ct)
                .expect_err("debería rechazar content-type");
            assert!(matches!(err, GuardError::InvalidContentType { .. }));
            assert!(guard.is_tripped());
        }
    }

    #[test]
    fn validate_chunk_size_enforces_hard_limit() {
        let mut guard = NetworkGuard::new("127.0.0.1:9050");
        assert_eq!(
            guard.validate_chunk_size(0, MAX_RESPONSE_BYTES),
            Ok(MAX_RESPONSE_BYTES)
        );
        assert!(!guard.is_tripped());

        let err = guard
            .validate_chunk_size(MAX_RESPONSE_BYTES, 1)
            .expect_err("debería rechazar 512 KB + 1");
        assert_eq!(
            err,
            GuardError::ResponseTooLarge {
                max: MAX_RESPONSE_BYTES
            }
        );
        assert!(guard.is_tripped());
    }

    #[tokio::test]
    async fn verify_proxy_alive_succeeds_for_open_port_and_trips_for_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local debe funcionar");
        let addr = listener.local_addr().expect("debe tener dirección local");

        let mut ok_guard = NetworkGuard::new(addr.to_string());
        assert!(ok_guard.verify_proxy_alive().await.is_ok());
        assert!(!ok_guard.is_tripped());

        drop(listener);

        let mut fail_guard = NetworkGuard::new(addr.to_string());
        let err = fail_guard
            .verify_proxy_alive()
            .await
            .expect_err("puerto cerrado debe fallar");
        assert!(matches!(err, GuardError::ProxyUnreachable { .. }));
        assert!(fail_guard.is_tripped());
    }

    #[test]
    fn validate_url_allowed_permits_only_ddg_html_and_lite() {
        let allowed = [
            "https://html.duckduckgo.com/html/",
            "https://html.duckduckgo.com/html/?q=rust",
            "https://lite.duckduckgo.com/lite/",
            "https://lite.duckduckgo.com/lite/?q=rust",
            "https://lite.duckduckgo.com/lite/#top",
        ];
        for url in allowed {
            let mut guard = NetworkGuard::new("127.0.0.1:9050");
            assert!(
                guard.validate_url_allowed(url).is_ok(),
                "debería permitir {url}"
            );
            assert!(!guard.is_tripped());
        }

        let rejected = [
            "https://evil.example/",
            "http://html.duckduckgo.com/html/",
            "https://duckduckgo.com/",
        ];
        for url in rejected {
            let mut guard = NetworkGuard::new("127.0.0.1:9050");
            let err = guard
                .validate_url_allowed(url)
                .expect_err("debería rechazar URL fuera de allowlist");
            assert_eq!(
                err,
                GuardError::UrlNotAllowed {
                    url: url.to_string()
                }
            );
            assert!(guard.is_tripped());
        }
    }
}
