#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod ark_client;
mod guard;
mod sanitizer;
mod search;
mod ui;

use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use thiserror::Error;
use tokio::io::{stdin, stdout, AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::ark_client::{ArkClient, ArkClientError, DEFAULT_ARK_URL, DEFAULT_MODEL};
use crate::guard::NetworkGuard;
use crate::search::{SearchClient, SearchEngine, SearchError};
use crate::ui::{
    UiConfig, UiProxyPreset, MULLVAD_DEFAULT_PROXY, TOR_BROWSER_DEFAULT_PROXY, TOR_DEFAULT_PROXY,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProxyProfile {
    Tor,
    Mullvad,
    Custom,
}

impl std::fmt::Display for ProxyProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tor => write!(f, "tor"),
            Self::Mullvad => write!(f, "mullvad"),
            Self::Custom => write!(f, "custom"),
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "ark-net",
    version,
    about = "Sidecar de red aislado con proxy SOCKS5 y kill-switch para Ark"
)]
struct Cli {
    /// Perfil del proxy SOCKS5 (tor, mullvad o custom)
    #[arg(long, value_enum, default_value_t = ProxyProfile::Tor)]
    proxy: ProxyProfile,

    /// Dirección HOST:PORT del proxy SOCKS5 (requerida si --proxy custom)
    #[arg(long, value_name = "HOST:PORT")]
    proxy_addr: Option<String>,

    /// URL del endpoint local OpenAI-compatible de Ark
    #[arg(long, default_value = DEFAULT_ARK_URL, value_name = "URL")]
    ark_url: String,

    /// Nombre del modelo configurado en Ark
    #[arg(long, default_value = DEFAULT_MODEL, value_name = "NAME")]
    model: String,

    /// Cantidad máxima de resultados web sanitizados
    #[arg(long, default_value_t = 5, value_name = "N")]
    max_results: usize,

    /// Motor de búsqueda permitido (ddg-html o ddg-lite; default: ddg-lite en GUI, ddg-html en CLI)
    #[arg(long, value_enum)]
    engine: Option<SearchEngine>,

    /// Mostrar los snippets sanitizados antes de enviarlos a Ark
    #[arg(short = 'v', long, default_value_t = false)]
    verbose: bool,

    /// Ejecutar en modo CLI interactivo en lugar de abrir la interfaz gráfica
    #[arg(long, default_value_t = false)]
    cli: bool,
}

#[derive(Debug, Error)]
enum AppError {
    #[error("Configuración CLI inválida: {0}")]
    InvalidCliConfig(String),

    #[error(transparent)]
    Search(#[from] SearchError),

    #[error(transparent)]
    Ark(#[from] ArkClientError),

    #[error("Error de entrada/salida en consola: {0}")]
    Io(#[from] std::io::Error),

    #[error("Error iniciando la interfaz gráfica: {0}")]
    Gui(String),
}

fn resolve_engine(cli: &Cli) -> SearchEngine {
    cli.engine.unwrap_or(if cli.cli {
        SearchEngine::DdgHtml
    } else {
        SearchEngine::DdgLite
    })
}

fn resolve_ui_proxy(cli: &Cli) -> (UiProxyPreset, String) {
    match (cli.proxy, cli.proxy_addr.as_deref()) {
        (ProxyProfile::Tor, None) | (ProxyProfile::Tor, Some(TOR_DEFAULT_PROXY)) => {
            (UiProxyPreset::Tor, String::new())
        }
        (ProxyProfile::Tor, Some(TOR_BROWSER_DEFAULT_PROXY)) => {
            (UiProxyPreset::TorBrowser, String::new())
        }
        (ProxyProfile::Tor, Some(addr)) => (UiProxyPreset::Custom, addr.to_string()),
        (ProxyProfile::Mullvad, None) | (ProxyProfile::Mullvad, Some(MULLVAD_DEFAULT_PROXY)) => {
            (UiProxyPreset::Mullvad, String::new())
        }
        (ProxyProfile::Mullvad, Some(addr)) => (UiProxyPreset::Custom, addr.to_string()),
        (ProxyProfile::Custom, Some(addr)) => (UiProxyPreset::Custom, addr.to_string()),
        (ProxyProfile::Custom, None) => (UiProxyPreset::Custom, String::new()),
    }
}

fn build_ui_config(cli: &Cli) -> UiConfig {
    let (proxy_preset, custom_proxy_addr) = resolve_ui_proxy(cli);
    UiConfig {
        proxy_preset,
        custom_proxy_addr,
        engine: resolve_engine(cli),
        ark_url: cli.ark_url.clone(),
        model: cli.model.clone(),
        max_results: cli.max_results,
        verbose: cli.verbose,
    }
}

fn resolve_proxy_addr(cli: &Cli) -> Result<String, AppError> {
    match cli.proxy {
        ProxyProfile::Tor => Ok(cli
            .proxy_addr
            .clone()
            .unwrap_or_else(|| TOR_DEFAULT_PROXY.to_string())),
        ProxyProfile::Mullvad => Ok(cli
            .proxy_addr
            .clone()
            .unwrap_or_else(|| MULLVAD_DEFAULT_PROXY.to_string())),
        ProxyProfile::Custom => cli.proxy_addr.clone().ok_or_else(|| {
            AppError::InvalidCliConfig(
                "debes especificar --proxy-addr <HOST:PORT> cuando usas --proxy custom".to_string(),
            )
        }),
    }
}

fn is_confirmed(input: &str) -> bool {
    matches!(
        input.trim().to_lowercase().as_str(),
        "" | "s" | "si" | "sí" | "y" | "yes"
    )
}

async fn run_cli(cli: Cli) -> Result<(), AppError> {
    let proxy_addr = resolve_proxy_addr(&cli)?;
    let engine = resolve_engine(&cli);

    let search_client = SearchClient::new(&proxy_addr, engine)?;
    let ark_client = ArkClient::new(&cli.ark_url, &cli.model)?;
    let mut guard = NetworkGuard::new(&proxy_addr);

    println!(
        "ark-net v{} — Sidecar de red aislado",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "  Proxy ({}): {} (DNS remoto forzado)",
        cli.proxy,
        search_client.proxy_uri()
    );
    println!("  Buscador ({}): {}", engine, search_client.endpoint());
    println!(
        "  Kill Switch: verificación TCP en {} (sin fallback directo)",
        guard.proxy_addr()
    );
    println!("  Ark API:  {} (modelo: {})", cli.ark_url, cli.model);
    println!("  Máx. resultados: {}", cli.max_results);
    println!("Escribe tu consulta (o 'salir'/'exit' para terminar).\n");

    let mut reader = BufReader::new(stdin());
    let mut out = stdout();
    let mut line = String::new();

    loop {
        if let Some(reason) = guard.tripped_reason() {
            println!("[KILL SWITCH ACTIVO] Sesión bloqueada: {reason}");
        }

        out.write_all(b"ark-net> ").await?;
        out.flush().await?;

        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            println!();
            break;
        }

        let query = line.trim();
        if query.is_empty() {
            continue;
        }

        if matches!(
            query.to_ascii_lowercase().as_str(),
            "exit" | "quit" | "salir"
        ) {
            println!("Saliendo de ark-net.");
            break;
        }

        if let Err(err) = guard.check_not_tripped() {
            eprintln!("[BLOQUEADO] {err}");
            continue;
        }

        println!(
            "\nConsulta exacta que saldrá por {}:",
            search_client.proxy_uri()
        );
        println!("  Destino ({}): {}", engine, search_client.endpoint());
        println!("  Query:   {query}");
        out.write_all("¿Confirmar envío? [S/n]: ".as_bytes())
            .await?;
        out.flush().await?;

        let mut confirm = String::new();
        let confirm_bytes = reader.read_line(&mut confirm).await?;
        if confirm_bytes == 0 || !is_confirmed(&confirm) {
            println!("Consulta cancelada.\n");
            continue;
        }

        let (sanitized_context, result_count) = match search_client
            .search(query, cli.max_results, &mut guard)
            .await
        {
            Ok(result) => result,
            Err(err) => {
                eprintln!("[ERROR DE BÚSQUEDA] {err}");
                if guard.is_tripped() {
                    eprintln!(
                            "[ALERTA] Kill Switch activado: todas las peticiones posteriores quedan bloqueadas en esta sesión."
                        );
                }
                println!();
                continue;
            }
        };

        println!("[ark-net] Resultados extraídos: {result_count}");

        if result_count == 0 {
            eprintln!(
                "[ark-net] AVISO: El buscador devolvió 0 resultados o un posible bloqueo/CAPTCHA por el nodo de salida de Tor. No se llamará a Ark para evitar respuestas sin contexto real (puedes intentar cambiar de circuito o usar --engine ddg-lite).\n"
            );
            continue;
        }

        if cli.verbose {
            println!("\n--- Contexto sanitizado (verbose) ---\n{sanitized_context}\n-------------------------------------");
        }

        match ark_client
            .ask_with_web_context(query, &sanitized_context)
            .await
        {
            Ok(reply) => {
                println!("\n--- Respuesta de Ark ---\n{reply}\n------------------------\n");
            }
            Err(err) => {
                eprintln!("[ERROR DE ARK] {err}\n");
            }
        }
    }

    Ok(())
}

fn run() -> Result<(), AppError> {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    if cli.cli {
        runtime.block_on(run_cli(cli))
    } else {
        let ui_config = build_ui_config(&cli);
        ui::run_gui(ui_config, runtime).map_err(AppError::Gui)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli_with(proxy: ProxyProfile, proxy_addr: Option<&str>) -> Cli {
        Cli {
            proxy,
            proxy_addr: proxy_addr.map(str::to_string),
            ark_url: DEFAULT_ARK_URL.to_string(),
            model: DEFAULT_MODEL.to_string(),
            max_results: 5,
            engine: None,
            verbose: false,
            cli: true,
        }
    }

    #[test]
    fn parses_engine_cli_and_verbose_flags() {
        let default_gui = Cli::try_parse_from(["ark-net"]).expect("CLI GUI por defecto válida");
        assert!(!default_gui.cli);
        assert_eq!(resolve_engine(&default_gui), SearchEngine::DdgLite);
        assert!(!default_gui.verbose);

        let default_cli = Cli::try_parse_from(["ark-net", "--cli"]).expect("CLI con --cli válida");
        assert!(default_cli.cli);
        assert_eq!(resolve_engine(&default_cli), SearchEngine::DdgHtml);

        let lite_verbose_short =
            Cli::try_parse_from(["ark-net", "--cli", "--engine", "ddg-lite", "-v"])
                .expect("CLI con ddg-lite y -v válida");
        assert_eq!(resolve_engine(&lite_verbose_short), SearchEngine::DdgLite);
        assert!(lite_verbose_short.verbose);

        let html_verbose_long =
            Cli::try_parse_from(["ark-net", "--engine", "ddg-html", "--verbose"])
                .expect("CLI con ddg-html y --verbose válida");
        assert_eq!(resolve_engine(&html_verbose_long), SearchEngine::DdgHtml);
        assert!(html_verbose_long.verbose);
    }

    #[test]
    fn builds_ui_config_with_expected_proxy_presets() {
        let tor_browser = Cli::try_parse_from(["ark-net", "--proxy-addr", "127.0.0.1:9150"])
            .expect("tor browser válido");
        let cfg = build_ui_config(&tor_browser);
        assert_eq!(cfg.proxy_preset, UiProxyPreset::TorBrowser);
        assert_eq!(cfg.engine, SearchEngine::DdgLite);

        let mullvad = Cli::try_parse_from(["ark-net", "--proxy", "mullvad"]).expect("mullvad");
        assert_eq!(
            build_ui_config(&mullvad).proxy_preset,
            UiProxyPreset::Mullvad
        );

        let custom = Cli::try_parse_from([
            "ark-net",
            "--proxy",
            "custom",
            "--proxy-addr",
            "1.2.3.4:1080",
        ])
        .expect("custom válido");
        let custom_cfg = build_ui_config(&custom);
        assert_eq!(custom_cfg.proxy_preset, UiProxyPreset::Custom);
        assert_eq!(custom_cfg.custom_proxy_addr, "1.2.3.4:1080");
    }

    #[test]
    fn resolves_proxy_addr_for_all_profiles() {
        assert_eq!(
            resolve_proxy_addr(&cli_with(ProxyProfile::Tor, None)).expect("tor default"),
            "127.0.0.1:9050"
        );
        assert_eq!(
            resolve_proxy_addr(&cli_with(ProxyProfile::Tor, Some("127.0.0.1:9150")))
                .expect("tor override"),
            "127.0.0.1:9150"
        );
        assert_eq!(
            resolve_proxy_addr(&cli_with(ProxyProfile::Mullvad, None)).expect("mullvad default"),
            "10.64.0.1:1080"
        );
        assert_eq!(
            resolve_proxy_addr(&cli_with(ProxyProfile::Custom, Some("192.168.1.5:1080")))
                .expect("custom válido"),
            "192.168.1.5:1080"
        );
        let err = resolve_proxy_addr(&cli_with(ProxyProfile::Custom, None))
            .expect_err("custom sin addr debe fallar");
        assert!(matches!(err, AppError::InvalidCliConfig(_)));
    }

    #[test]
    fn parses_human_in_the_loop_confirmation() {
        for yes in ["", " ", "s", "S", "si", "SI", "sí", "y", "YES"] {
            assert!(is_confirmed(yes), "debería confirmar '{yes}'");
        }
        for no in ["n", "N", "no", "NO", "cancelar"] {
            assert!(!is_confirmed(no), "debería cancelar '{no}'");
        }
    }
}
