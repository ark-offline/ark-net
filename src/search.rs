use std::time::Duration;

use clap::ValueEnum;
use reqwest::header::{CONTENT_TYPE, LOCATION};
use reqwest::redirect::Policy;
use thiserror::Error;

use crate::guard::{GuardError, NetworkGuard, DUCKDUCKGO_HTML_URL, DUCKDUCKGO_LITE_URL};
use crate::sanitizer::{sanitize_duckduckgo_html, SanitizerError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SearchEngine {
    DdgHtml,
    DdgLite,
}

impl SearchEngine {
    pub fn endpoint(self) -> &'static str {
        match self {
            Self::DdgHtml => DUCKDUCKGO_HTML_URL,
            Self::DdgLite => DUCKDUCKGO_LITE_URL,
        }
    }
}

impl std::fmt::Display for SearchEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DdgHtml => write!(f, "ddg-html"),
            Self::DdgLite => write!(f, "ddg-lite"),
        }
    }
}

#[derive(Debug, Error)]
pub enum SearchError {
    #[error(transparent)]
    Guard(#[from] GuardError),

    #[error(transparent)]
    Sanitizer(#[from] SanitizerError),

    #[error("Configuración de proxy inválida '{addr}': {reason}")]
    InvalidProxyConfig { addr: String, reason: String },

    #[error("No se pudo construir el cliente HTTP SOCKS5: {0}")]
    ClientBuild(#[source] reqwest::Error),

    #[error("Error de red a través del proxy SOCKS5: {0}")]
    Network(#[source] reqwest::Error),

    #[error("Redirección bloqueada (HTTP {status}) hacia '{location}'")]
    RedirectBlocked { status: u16, location: String },

    #[error("Código HTTP inesperado desde el buscador: {status}")]
    UnexpectedStatus { status: u16 },

    #[error("Error leyendo respuesta en streaming: {0}")]
    StreamRead(#[source] reqwest::Error),
}

#[derive(Debug)]
pub struct SearchClient {
    client: reqwest::Client,
    proxy_uri: String,
    endpoint: String,
}

fn validate_proxy_addr(proxy_addr: &str) -> Result<(), SearchError> {
    if proxy_addr.is_empty() {
        return Err(SearchError::InvalidProxyConfig {
            addr: proxy_addr.to_string(),
            reason: "la dirección no puede estar vacía".to_string(),
        });
    }

    if proxy_addr.contains("://") || proxy_addr.contains('/') {
        return Err(SearchError::InvalidProxyConfig {
            addr: proxy_addr.to_string(),
            reason: "debe tener formato HOST:PORT sin esquema ni ruta".to_string(),
        });
    }

    if proxy_addr.chars().any(char::is_whitespace) {
        return Err(SearchError::InvalidProxyConfig {
            addr: proxy_addr.to_string(),
            reason: "no debe contener espacios".to_string(),
        });
    }

    let Some((host, port_str)) = proxy_addr.rsplit_once(':') else {
        return Err(SearchError::InvalidProxyConfig {
            addr: proxy_addr.to_string(),
            reason: "falta el puerto (formato esperado HOST:PORT)".to_string(),
        });
    };

    if host.is_empty() {
        return Err(SearchError::InvalidProxyConfig {
            addr: proxy_addr.to_string(),
            reason: "el host no puede estar vacío".to_string(),
        });
    }

    let port: u16 = port_str
        .parse()
        .map_err(|_| SearchError::InvalidProxyConfig {
            addr: proxy_addr.to_string(),
            reason: format!("puerto inválido '{port_str}'"),
        })?;

    if port == 0 {
        return Err(SearchError::InvalidProxyConfig {
            addr: proxy_addr.to_string(),
            reason: "el puerto debe ser mayor que 0".to_string(),
        });
    }

    Ok(())
}

impl SearchClient {
    pub fn new(proxy_addr: &str, engine: SearchEngine) -> Result<Self, SearchError> {
        let trimmed = proxy_addr.trim();
        validate_proxy_addr(trimmed)?;

        let proxy_uri = format!("socks5h://{trimmed}");
        let proxy = reqwest::Proxy::all(&proxy_uri).map_err(SearchError::ClientBuild)?;

        let client = reqwest::Client::builder()
            .proxy(proxy)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0")
            .build()
            .map_err(SearchError::ClientBuild)?;

        Ok(Self {
            client,
            proxy_uri,
            endpoint: engine.endpoint().to_string(),
        })
    }

    pub fn proxy_uri(&self) -> &str {
        &self.proxy_uri
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub async fn search(
        &self,
        query: &str,
        max_results: usize,
        guard: &mut NetworkGuard,
    ) -> Result<(String, usize), SearchError> {
        let html = self.search_html(query, guard).await?;
        let sanitized = sanitize_duckduckgo_html(&html, max_results)?;
        Ok(sanitized)
    }

    pub async fn search_html(
        &self,
        query: &str,
        guard: &mut NetworkGuard,
    ) -> Result<String, SearchError> {
        guard.pre_request_check(query).await?;
        guard.validate_url_allowed(&self.endpoint)?;

        let mut response = self
            .client
            .get(&self.endpoint)
            .query(&[("q", query)])
            .send()
            .await
            .map_err(|err| {
                guard.trip(format!("error de red: {err}"));
                SearchError::Network(err)
            })?;

        let status = response.status();
        if status.is_redirection() {
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("(desconocida)")
                .to_string();
            let err = SearchError::RedirectBlocked {
                status: status.as_u16(),
                location,
            };
            guard.trip(err.to_string());
            return Err(err);
        }

        if !status.is_success() {
            let err = SearchError::UnexpectedStatus {
                status: status.as_u16(),
            };
            guard.trip(err.to_string());
            return Err(err);
        }

        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        guard.validate_content_type(content_type)?;

        if let Some(len) = response.content_length() {
            if len > guard.max_response_bytes() as u64 {
                guard.validate_chunk_size(guard.max_response_bytes(), 1)?;
            }
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            guard.trip(format!("error de lectura en streaming: {err}"));
            SearchError::StreamRead(err)
        })? {
            guard.validate_chunk_size(body.len(), chunk.len())?;
            body.extend_from_slice(&chunk);
        }

        Ok(String::from_utf8_lossy(&body).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_strict_socks5h_proxy_uri() {
        let html_client = SearchClient::new("127.0.0.1:9050", SearchEngine::DdgHtml)
            .expect("configuración válida");
        assert_eq!(html_client.proxy_uri(), "socks5h://127.0.0.1:9050");
        assert_eq!(html_client.endpoint(), DUCKDUCKGO_HTML_URL);

        let lite_client = SearchClient::new("127.0.0.1:9050", SearchEngine::DdgLite)
            .expect("configuración válida");
        assert_eq!(lite_client.proxy_uri(), "socks5h://127.0.0.1:9050");
        assert_eq!(lite_client.endpoint(), DUCKDUCKGO_LITE_URL);
    }

    #[test]
    fn rejects_invalid_proxy_configurations() {
        let invalid = [
            "http://127.0.0.1:9050",
            "127.0.0.1",
            "127.0.0.1:0",
            "",
            ":9050",
            "127.0.0.1:abc",
        ];

        for addr in invalid {
            let err = SearchClient::new(addr, SearchEngine::DdgHtml)
                .expect_err("debería rechazar proxy inválido");
            assert!(matches!(err, SearchError::InvalidProxyConfig { .. }));
        }
    }
}
