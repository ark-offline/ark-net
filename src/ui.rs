use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use eframe::egui::{self, Color32, CornerRadius, FontId, Margin, RichText, Stroke};
use tokio::runtime::Runtime;
use tokio::sync::Mutex;
use tokio::task::AbortHandle;

use crate::ark_client::ArkClient;
use crate::guard::NetworkGuard;
use crate::search::{SearchClient, SearchEngine};

pub const TOR_DEFAULT_PROXY: &str = "127.0.0.1:9050";
pub const TOR_BROWSER_DEFAULT_PROXY: &str = "127.0.0.1:9150";
pub const MULLVAD_DEFAULT_PROXY: &str = "10.64.0.1:1080";

const MANUAL_KILL_SWITCH_REASON: &str =
    "Activado manualmente por el usuario desde la interfaz gráfica";

// Paleta Dark Mode minimalista estilo Ark
const BG_ROOT: Color32 = Color32::from_rgb(0x0E, 0x0F, 0x12);
const BG_PANEL: Color32 = Color32::from_rgb(0x16, 0x18, 0x1D);
const BG_USER_CARD: Color32 = Color32::from_rgb(0x1C, 0x1F, 0x26);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(0x26, 0x2A, 0x33);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xE6, 0xE8, 0xEC);
const TEXT_MUTED: Color32 = Color32::from_rgb(0x9B, 0xA1, 0xAE);
const ACCENT_GREEN: Color32 = Color32::from_rgb(0x22, 0xC5, 0x5E);
const ACCENT_GREEN_BG: Color32 = Color32::from_rgb(0x13, 0x2A, 0x1C);
const ACCENT_RED: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);
const ACCENT_RED_BG: Color32 = Color32::from_rgb(0x2D, 0x14, 0x16);
const ACCENT_AMBER: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
const ACCENT_AMBER_BG: Color32 = Color32::from_rgb(0x2B, 0x21, 0x10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiProxyPreset {
    Tor,
    TorBrowser,
    Mullvad,
    Custom,
}

impl UiProxyPreset {
    pub const ALL: [Self; 4] = [Self::Tor, Self::TorBrowser, Self::Mullvad, Self::Custom];

    pub fn label(self) -> &'static str {
        match self {
            Self::Tor => "Tor (9050)",
            Self::TorBrowser => "Tor Browser (9150)",
            Self::Mullvad => "Mullvad (1080)",
            Self::Custom => "Custom",
        }
    }

    pub fn fixed_addr(self) -> Option<&'static str> {
        match self {
            Self::Tor => Some(TOR_DEFAULT_PROXY),
            Self::TorBrowser => Some(TOR_BROWSER_DEFAULT_PROXY),
            Self::Mullvad => Some(MULLVAD_DEFAULT_PROXY),
            Self::Custom => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UiConfig {
    pub proxy_preset: UiProxyPreset,
    pub custom_proxy_addr: String,
    pub engine: SearchEngine,
    pub ark_url: String,
    pub model: String,
    pub max_results: usize,
    pub verbose: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingConfirmation {
    pub query: String,
    pub proxy_addr: String,
    pub proxy_uri: String,
    pub engine: SearchEngine,
    pub endpoint: String,
    pub max_results: usize,
    pub ark_url: String,
    pub model: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatEntry {
    User {
        text: String,
    },
    Ark {
        text: String,
        sanitized_context: String,
        result_count: usize,
    },
    Warning {
        title: String,
        body: String,
    },
    Alert {
        title: String,
        body: String,
    },
    System {
        text: String,
    },
}

#[derive(Debug)]
pub(crate) enum WorkerEvent {
    SearchCompleted {
        session_id: u64,
        result_count: usize,
    },
    ZeroResults {
        session_id: u64,
        engine: SearchEngine,
        proxy_uri: String,
    },
    ArkReply {
        session_id: u64,
        reply: String,
        sanitized_context: String,
        result_count: usize,
    },
    SearchError {
        session_id: u64,
        error: String,
        tripped_reason: Option<String>,
    },
    ArkError {
        session_id: u64,
        error: String,
        sanitized_context: String,
        result_count: usize,
    },
}

#[derive(Debug)]
pub(crate) struct UiState {
    pub proxy_preset: UiProxyPreset,
    pub custom_proxy_addr: String,
    pub engine: SearchEngine,
    pub ark_url: String,
    pub model: String,
    pub max_results_input: String,
    pub draft_query: String,
    pub pending_confirmation: Option<PendingConfirmation>,
    pub messages: Vec<ChatEntry>,
    pub in_flight: bool,
    pub status_text: String,
    pub kill_switch_reason: Option<String>,
    pub session_id: u64,
    pub verbose: bool,
}

impl UiState {
    pub(crate) fn new(config: UiConfig) -> Self {
        Self {
            proxy_preset: config.proxy_preset,
            custom_proxy_addr: config.custom_proxy_addr,
            engine: config.engine,
            ark_url: config.ark_url,
            model: config.model,
            max_results_input: config.max_results.to_string(),
            draft_query: String::new(),
            pending_confirmation: None,
            messages: Vec::new(),
            in_flight: false,
            status_text: "Listo. Escribe una consulta para revisarla antes de enviarla."
                .to_string(),
            kill_switch_reason: None,
            session_id: 1,
            verbose: config.verbose,
        }
    }

    pub(crate) fn active_proxy_addr(&self) -> String {
        match self.proxy_preset.fixed_addr() {
            Some(addr) => addr.to_string(),
            None => self.custom_proxy_addr.trim().to_string(),
        }
    }

    pub(crate) fn parsed_max_results(&self) -> Result<usize, String> {
        let trimmed = self.max_results_input.trim();
        let value = trimmed
            .parse::<usize>()
            .map_err(|_| format!("Valor inválido para máx. resultados: '{trimmed}'"))?;
        if value == 0 {
            return Err("Máx. resultados debe ser mayor que 0".to_string());
        }
        Ok(value)
    }

    pub(crate) fn submit_draft(&mut self) -> Result<(), String> {
        if let Some(reason) = &self.kill_switch_reason {
            let msg = format!("Kill Switch activo ({reason}). Reinicia la sesión para continuar.");
            self.status_text = msg.clone();
            return Err(msg);
        }

        if self.in_flight {
            let msg = "Hay una consulta en curso. Espera a que termine o usa el Kill Switch.";
            self.status_text = msg.to_string();
            return Err(msg.to_string());
        }

        let query = self.draft_query.trim().to_string();
        if query.is_empty() {
            return Err("Escribe una consulta antes de enviar.".to_string());
        }

        let proxy_addr = self.active_proxy_addr();
        if proxy_addr.is_empty() {
            let msg = "Debes indicar una dirección HOST:PORT para el proxy Custom.".to_string();
            self.status_text = msg.clone();
            return Err(msg);
        }

        let max_results = match self.parsed_max_results() {
            Ok(val) => val,
            Err(err) => {
                self.status_text = err.clone();
                return Err(err);
            }
        };

        let pending = PendingConfirmation {
            query,
            proxy_uri: format!("socks5h://{proxy_addr}"),
            proxy_addr,
            engine: self.engine,
            endpoint: self.engine.endpoint().to_string(),
            max_results,
            ark_url: self.ark_url.trim().to_string(),
            model: self.model.clone(),
        };

        self.pending_confirmation = Some(pending);
        self.draft_query.clear();
        self.status_text = "Esperando confirmación manual antes de abrir el túnel.".to_string();
        Ok(())
    }

    pub(crate) fn cancel_confirmation(&mut self) {
        self.pending_confirmation = None;
        self.status_text = "Envío cancelado por el usuario.".to_string();
    }

    pub(crate) fn confirm_pending(&mut self) -> Option<PendingConfirmation> {
        if self.in_flight || self.kill_switch_reason.is_some() {
            return None;
        }

        let pending = self.pending_confirmation.take()?;
        self.in_flight = true;
        self.status_text = format!(
            "Buscando a través de {} ({})...",
            pending.proxy_uri, pending.engine
        );
        self.messages.push(ChatEntry::User {
            text: pending.query.clone(),
        });
        Some(pending)
    }

    pub(crate) fn trigger_manual_kill_switch(&mut self) {
        let already_tripped = self.kill_switch_reason.is_some();
        if !already_tripped {
            self.kill_switch_reason = Some(MANUAL_KILL_SWITCH_REASON.to_string());
        }
        self.pending_confirmation = None;
        self.in_flight = false;
        self.status_text = "KILL SWITCH BLOQUEADO: tráfico detenido.".to_string();
        if !already_tripped {
            self.messages.push(ChatEntry::Alert {
                title: "Kill Switch activado".to_string(),
                body: MANUAL_KILL_SWITCH_REASON.to_string(),
            });
        }
    }

    pub(crate) fn reset_session(&mut self) -> String {
        self.session_id = self.session_id.saturating_add(1);
        self.kill_switch_reason = None;
        self.pending_confirmation = None;
        self.in_flight = false;
        let addr = self.active_proxy_addr();
        self.status_text = "Sesión reiniciada. Kill Switch armado.".to_string();
        self.messages.push(ChatEntry::System {
            text: "Sesión reiniciada con un NetworkGuard nuevo y limpio.".to_string(),
        });
        addr
    }

    pub(crate) fn apply_event(&mut self, event: WorkerEvent) {
        let event_session_id = match &event {
            WorkerEvent::SearchCompleted { session_id, .. }
            | WorkerEvent::ZeroResults { session_id, .. }
            | WorkerEvent::ArkReply { session_id, .. }
            | WorkerEvent::SearchError { session_id, .. }
            | WorkerEvent::ArkError { session_id, .. } => *session_id,
        };

        if event_session_id != self.session_id {
            return;
        }

        match event {
            WorkerEvent::SearchCompleted { result_count, .. } => {
                self.status_text = format!(
                    "Resultados extraídos: {result_count}. Consultando a Ark con contexto sanitizado..."
                );
            }
            WorkerEvent::ZeroResults {
                engine, proxy_uri, ..
            } => {
                self.in_flight = false;
                self.status_text =
                    "0 resultados extraídos. No se llamó a Ark (posible CAPTCHA de Tor)."
                        .to_string();
                let suggestion = if engine == SearchEngine::DdgHtml {
                    "Prueba cambiar el motor a ddg-lite o renovar el circuito de Tor."
                } else {
                    "Prueba renovar el circuito de Tor o verificar conectividad del proxy."
                };
                self.messages.push(ChatEntry::Warning {
                    title: "0 resultados / posible bloqueo o CAPTCHA de Tor".to_string(),
                    body: format!(
                        "La búsqueda vía {proxy_uri} ({engine}) no devolvió resultados utilizables. \
                         No se envió ninguna petición a Ark para evitar respuestas alucinadas. {suggestion}"
                    ),
                });
            }
            WorkerEvent::ArkReply {
                reply,
                sanitized_context,
                result_count,
                ..
            } => {
                self.in_flight = false;
                self.status_text =
                    format!("Respuesta recibida de Ark ({result_count} resultados sanitizados).");
                self.messages.push(ChatEntry::Ark {
                    text: reply,
                    sanitized_context,
                    result_count,
                });
            }
            WorkerEvent::SearchError {
                error,
                tripped_reason,
                ..
            } => {
                self.in_flight = false;
                if let Some(reason) = tripped_reason {
                    self.kill_switch_reason = Some(reason.clone());
                    self.status_text = "Kill Switch disparado por anomalía de red.".to_string();
                    self.messages.push(ChatEntry::Alert {
                        title: "Error de búsqueda — Kill Switch BLOQUEADO".to_string(),
                        body: format!("{error}\nMotivo del bloqueo: {reason}"),
                    });
                } else {
                    self.status_text = "Error de búsqueda.".to_string();
                    self.messages.push(ChatEntry::Alert {
                        title: "Error de búsqueda".to_string(),
                        body: error,
                    });
                }
            }
            WorkerEvent::ArkError {
                error,
                sanitized_context,
                result_count,
                ..
            } => {
                self.in_flight = false;
                self.status_text = "Error al comunicarse con Ark.".to_string();
                let body = if sanitized_context.is_empty() {
                    error
                } else {
                    format!("{error}\n(Se obtuvieron {result_count} resultados sanitizados.)")
                };
                self.messages.push(ChatEntry::Alert {
                    title: "Error de Ark".to_string(),
                    body,
                });
            }
        }
    }
}

struct ArkNetApp {
    state: UiState,
    runtime: Runtime,
    guard: Arc<Mutex<NetworkGuard>>,
    event_tx: Sender<WorkerEvent>,
    event_rx: Receiver<WorkerEvent>,
    active_task: Option<AbortHandle>,
}

impl ArkNetApp {
    fn new(config: UiConfig, runtime: Runtime) -> Self {
        let state = UiState::new(config);
        let initial_proxy = state.active_proxy_addr();
        let (event_tx, event_rx) = mpsc::channel();
        Self {
            state,
            runtime,
            guard: Arc::new(Mutex::new(NetworkGuard::new(initial_proxy))),
            event_tx,
            event_rx,
            active_task: None,
        }
    }

    fn spawn_search_task(&mut self, pending: PendingConfirmation, ctx: egui::Context) {
        let tx = self.event_tx.clone();
        let guard_arc = Arc::clone(&self.guard);
        let session_id = self.state.session_id;

        let handle = self.runtime.spawn(async move {
            let search_client = match SearchClient::new(&pending.proxy_addr, pending.engine) {
                Ok(client) => client,
                Err(err) => {
                    let _ = tx.send(WorkerEvent::SearchError {
                        session_id,
                        error: err.to_string(),
                        tripped_reason: None,
                    });
                    ctx.request_repaint();
                    return;
                }
            };

            let ark_client = match ArkClient::new(&pending.ark_url, &pending.model) {
                Ok(client) => client,
                Err(err) => {
                    let _ = tx.send(WorkerEvent::ArkError {
                        session_id,
                        error: err.to_string(),
                        sanitized_context: String::new(),
                        result_count: 0,
                    });
                    ctx.request_repaint();
                    return;
                }
            };

            let search_outcome = {
                let mut guard = guard_arc.lock().await;
                if !guard.is_tripped() && guard.proxy_addr() != pending.proxy_addr {
                    *guard = NetworkGuard::new(&pending.proxy_addr);
                }
                let result = search_client
                    .search(&pending.query, pending.max_results, &mut guard)
                    .await;
                let tripped_reason = guard.tripped_reason().map(str::to_string);
                (result, tripped_reason)
            };

            let (sanitized_context, result_count) = match search_outcome {
                (Ok(data), _) => data,
                (Err(err), tripped_reason) => {
                    let _ = tx.send(WorkerEvent::SearchError {
                        session_id,
                        error: err.to_string(),
                        tripped_reason,
                    });
                    ctx.request_repaint();
                    return;
                }
            };

            if result_count == 0 {
                let _ = tx.send(WorkerEvent::ZeroResults {
                    session_id,
                    engine: pending.engine,
                    proxy_uri: pending.proxy_uri,
                });
                ctx.request_repaint();
                return;
            }

            let _ = tx.send(WorkerEvent::SearchCompleted {
                session_id,
                result_count,
            });
            ctx.request_repaint();

            match ark_client
                .ask_with_web_context(&pending.query, &sanitized_context)
                .await
            {
                Ok(reply) => {
                    let _ = tx.send(WorkerEvent::ArkReply {
                        session_id,
                        reply,
                        sanitized_context,
                        result_count,
                    });
                }
                Err(err) => {
                    let _ = tx.send(WorkerEvent::ArkError {
                        session_id,
                        error: err.to_string(),
                        sanitized_context,
                        result_count,
                    });
                }
            }
            ctx.request_repaint();
        });

        self.active_task = Some(handle.abort_handle());
    }

    fn trigger_manual_kill_switch(&mut self) {
        if let Some(handle) = self.active_task.take() {
            handle.abort();
        }
        self.state.trigger_manual_kill_switch();
        let guard_arc = Arc::clone(&self.guard);
        self.runtime.spawn(async move {
            let mut guard = guard_arc.lock().await;
            guard.trip(MANUAL_KILL_SWITCH_REASON);
        });
    }

    fn reset_session(&mut self) {
        if let Some(handle) = self.active_task.take() {
            handle.abort();
        }
        let addr = self.state.reset_session();
        self.guard = Arc::new(Mutex::new(NetworkGuard::new(addr)));
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            self.state.apply_event(event);
            if !self.state.in_flight {
                self.active_task = None;
            }
        }
    }

    fn render_top_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top_control_panel")
            .frame(
                egui::Frame::new()
                    .fill(BG_PANEL)
                    .inner_margin(Margin::symmetric(14, 10))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                // Fila 1: Título, estado del Kill Switch y controles de seguridad
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("ark-net")
                            .font(FontId::proportional(18.0))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .small()
                            .color(TEXT_MUTED),
                    );

                    ui.add_space(12.0);

                    let is_tripped = self.state.kill_switch_reason.is_some();
                    let (badge_text, badge_fg, badge_bg) = if is_tripped {
                        ("KILL SWITCH: BLOQUEADO", ACCENT_RED, ACCENT_RED_BG)
                    } else {
                        ("KILL SWITCH: ARMADO", ACCENT_GREEN, ACCENT_GREEN_BG)
                    };

                    egui::Frame::new()
                        .fill(badge_bg)
                        .stroke(Stroke::new(1.0_f32, badge_fg))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 4))
                        .show(ui, |ui| {
                            ui.label(RichText::new(badge_text).small().strong().color(badge_fg));
                        });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let reset_btn = egui::Button::new(
                            RichText::new("Reiniciar sesión")
                                .small()
                                .color(TEXT_PRIMARY),
                        )
                        .fill(BG_USER_CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(6));
                        if ui.add(reset_btn).clicked() {
                            self.reset_session();
                        }

                        let kill_btn = egui::Button::new(
                            RichText::new("KILL SWITCH")
                                .small()
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(ACCENT_RED)
                        .corner_radius(CornerRadius::same(6));
                        if ui
                            .add_enabled(!is_tripped, kill_btn)
                            .on_hover_text("Corta el tráfico y bloquea la sesión inmediatamente")
                            .clicked()
                        {
                            self.trigger_manual_kill_switch();
                        }
                    });
                });

                if let Some(reason) = &self.state.kill_switch_reason {
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(ACCENT_RED_BG)
                        .stroke(Stroke::new(1.0_f32, ACCENT_RED))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("Sesión bloqueada: {reason}"))
                                    .small()
                                    .color(ACCENT_RED),
                            );
                        });
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);

                // Fila 2: Proxy, Motor, Ark URL y Máx. resultados
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Proxy:").small().color(TEXT_MUTED));
                    egui::ComboBox::from_id_salt("proxy_preset_combo")
                        .selected_text(self.state.proxy_preset.label())
                        .show_ui(ui, |ui| {
                            for preset in UiProxyPreset::ALL {
                                ui.selectable_value(
                                    &mut self.state.proxy_preset,
                                    preset,
                                    preset.label(),
                                );
                            }
                        });

                    if self.state.proxy_preset == UiProxyPreset::Custom {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.state.custom_proxy_addr)
                                .hint_text("HOST:PORT")
                                .desired_width(135.0),
                        );
                    }

                    ui.add_space(10.0);
                    ui.label(RichText::new("Motor:").small().color(TEXT_MUTED));
                    egui::ComboBox::from_id_salt("engine_combo")
                        .selected_text(self.state.engine.to_string())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.state.engine,
                                SearchEngine::DdgLite,
                                "ddg-lite",
                            );
                            ui.selectable_value(
                                &mut self.state.engine,
                                SearchEngine::DdgHtml,
                                "ddg-html",
                            );
                        });

                    ui.add_space(10.0);
                    ui.label(RichText::new("Ark URL:").small().color(TEXT_MUTED));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.state.ark_url)
                            .hint_text("http://127.0.0.1:8080/v1/chat/completions")
                            .desired_width(255.0),
                    );

                    ui.add_space(10.0);
                    ui.label(RichText::new("Máx.:").small().color(TEXT_MUTED));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.state.max_results_input)
                            .desired_width(42.0),
                    );
                });
            });
    }

    fn render_bottom_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("bottom_input_panel")
            .frame(
                egui::Frame::new()
                    .fill(BG_PANEL)
                    .inner_margin(Margin::symmetric(14, 10))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if self.state.in_flight {
                        ui.spinner();
                    }
                    ui.label(
                        RichText::new(&self.state.status_text)
                            .small()
                            .color(TEXT_MUTED),
                    );
                });

                ui.add_space(6.0);

                let input_enabled = !self.state.in_flight && self.state.kill_switch_reason.is_none();
                ui.horizontal(|ui| {
                    let text_width = (ui.available_width() - 96.0).max(160.0);
                    let response = ui.add_enabled(
                        input_enabled,
                        egui::TextEdit::singleline(&mut self.state.draft_query)
                            .hint_text("Escribe tu consulta (se pedirá confirmación antes de salir por el túnel)...")
                            .desired_width(text_width),
                    );

                    let enter_pressed =
                        response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                    let send_btn = egui::Button::new(
                        RichText::new("Enviar")
                            .strong()
                            .color(Color32::from_rgb(0x0B, 0x16, 0x0F)),
                    )
                    .fill(ACCENT_GREEN)
                    .corner_radius(CornerRadius::same(6))
                    .min_size(egui::vec2(84.0, 28.0));

                    let clicked = ui.add_enabled(input_enabled, send_btn).clicked();
                    if enter_pressed || clicked {
                        let _ = self.state.submit_draft();
                    }
                });
            });
    }

    fn render_central_panel(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_ROOT)
                    .inner_margin(Margin::symmetric(16, 14)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if self.state.messages.is_empty()
                            && self.state.pending_confirmation.is_none()
                        {
                            ui.add_space(28.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("Sidecar de red aislado para Ark")
                                        .size(16.0)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(
                                        "Cada consulta requiere confirmación manual antes de salir \
                                         por socks5h:// hacia la allowlist de DuckDuckGo.",
                                    )
                                    .small()
                                    .color(TEXT_MUTED),
                                );
                            });
                        }

                        for (idx, entry) in self.state.messages.iter().enumerate() {
                            render_chat_entry(ui, idx, entry, self.state.verbose);
                            ui.add_space(10.0);
                        }

                        if let Some(pending) = self.state.pending_confirmation.clone() {
                            render_pending_confirmation(ui, &pending, self, ctx);
                        }
                    });
            });
    }
}

fn render_chat_entry(ui: &mut egui::Ui, idx: usize, entry: &ChatEntry, verbose: bool) {
    match entry {
        ChatEntry::User { text } => {
            egui::Frame::new()
                .fill(BG_USER_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("TÚ").small().strong().color(TEXT_MUTED));
                    ui.add_space(4.0);
                    ui.label(RichText::new(text).color(TEXT_PRIMARY));
                });
        }
        ChatEntry::Ark {
            text,
            sanitized_context,
            result_count,
        } => {
            egui::Frame::new()
                .fill(BG_PANEL)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("ARK").small().strong().color(ACCENT_GREEN));
                    ui.add_space(4.0);
                    ui.label(RichText::new(text).color(TEXT_PRIMARY));
                    ui.add_space(8.0);
                    egui::CollapsingHeader::new(
                        RichText::new(format!("Fuentes sanitizadas ({result_count} resultados)"))
                            .small()
                            .color(TEXT_MUTED),
                    )
                    .id_salt(("sources_header", idx))
                    .default_open(verbose)
                    .show(ui, |ui| {
                        egui::Frame::new()
                            .fill(BG_ROOT)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::same(8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(sanitized_context)
                                        .monospace()
                                        .small()
                                        .color(TEXT_MUTED),
                                );
                            });
                    });
                });
        }
        ChatEntry::Warning { title, body } => {
            egui::Frame::new()
                .fill(ACCENT_AMBER_BG)
                .stroke(Stroke::new(1.0_f32, ACCENT_AMBER))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(title).small().strong().color(ACCENT_AMBER));
                    ui.add_space(4.0);
                    ui.label(RichText::new(body).color(TEXT_PRIMARY));
                });
        }
        ChatEntry::Alert { title, body } => {
            egui::Frame::new()
                .fill(ACCENT_RED_BG)
                .stroke(Stroke::new(1.0_f32, ACCENT_RED))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(title).small().strong().color(ACCENT_RED));
                    ui.add_space(4.0);
                    ui.label(RichText::new(body).color(TEXT_PRIMARY));
                });
        }
        ChatEntry::System { text } => {
            egui::Frame::new()
                .fill(BG_PANEL)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(text).small().italics().color(TEXT_MUTED));
                });
        }
    }
}

fn render_pending_confirmation(
    ui: &mut egui::Ui,
    pending: &PendingConfirmation,
    app: &mut ArkNetApp,
    ctx: &egui::Context,
) {
    let mut should_confirm = false;
    let mut should_cancel = false;

    egui::Frame::new()
        .fill(ACCENT_AMBER_BG)
        .stroke(Stroke::new(1.5_f32, ACCENT_AMBER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Confirmación manual requerida (Human-in-the-loop)")
                    .strong()
                    .color(ACCENT_AMBER),
            );
            ui.add_space(6.0);

            egui::Grid::new("pending_confirmation_grid")
                .num_columns(2)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Proxy:").small().color(TEXT_MUTED));
                    ui.label(
                        RichText::new(&pending.proxy_uri)
                            .monospace()
                            .small()
                            .color(ACCENT_GREEN),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Destino:").small().color(TEXT_MUTED));
                    ui.label(
                        RichText::new(format!("{} ({})", pending.endpoint, pending.engine))
                            .monospace()
                            .small()
                            .color(TEXT_PRIMARY),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Query:").small().color(TEXT_MUTED));
                    ui.label(
                        RichText::new(&pending.query)
                            .monospace()
                            .color(TEXT_PRIMARY),
                    );
                    ui.end_row();
                });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let confirm_btn = egui::Button::new(
                    RichText::new("Confirmar envío")
                        .strong()
                        .color(Color32::from_rgb(0x0B, 0x16, 0x0F)),
                )
                .fill(ACCENT_GREEN)
                .corner_radius(CornerRadius::same(6));
                if ui.add(confirm_btn).clicked() {
                    should_confirm = true;
                }

                let cancel_btn = egui::Button::new(RichText::new("Cancelar").color(TEXT_PRIMARY))
                    .fill(BG_USER_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(6));
                if ui.add(cancel_btn).clicked() {
                    should_cancel = true;
                }
            });
        });

    if should_confirm {
        if let Some(confirmed) = app.state.confirm_pending() {
            app.spawn_search_task(confirmed, ctx.clone());
        }
    } else if should_cancel {
        app.state.cancel_confirmation();
    }
}

impl eframe::App for ArkNetApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.render_top_panel(ctx);
        self.render_bottom_panel(ctx);
        self.render_central_panel(ctx);
    }
}

fn apply_ark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_PANEL;
    visuals.window_fill = BG_PANEL;
    visuals.extreme_bg_color = BG_ROOT;
    visuals.faint_bg_color = BG_USER_CARD;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = Color32::from_rgb(0x1D, 0x4D, 0x31);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_GREEN);

    visuals.widgets.noninteractive.bg_fill = BG_PANEL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = BG_ROOT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = BG_USER_CARD;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, TEXT_MUTED);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = BG_USER_CARD;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_GREEN);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    ctx.set_style(style);
}

pub fn run_gui(config: UiConfig, runtime: Runtime) -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!(
                "ark-net v{} — Sidecar de red aislado",
                env!("CARGO_PKG_VERSION")
            ))
            .with_inner_size([980.0, 720.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };

    eframe::run_native(
        "ark-net",
        options,
        Box::new(move |cc| {
            apply_ark_theme(&cc.egui_ctx);
            Ok(Box::new(ArkNetApp::new(config, runtime)))
        }),
    )
    .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ark_client::{DEFAULT_ARK_URL, DEFAULT_MODEL};

    fn default_ui_config() -> UiConfig {
        UiConfig {
            proxy_preset: UiProxyPreset::Tor,
            custom_proxy_addr: String::new(),
            engine: SearchEngine::DdgLite,
            ark_url: DEFAULT_ARK_URL.to_string(),
            model: DEFAULT_MODEL.to_string(),
            max_results: 5,
            verbose: false,
        }
    }

    #[test]
    fn submit_draft_creates_pending_confirmation_without_starting_search() {
        let mut state = UiState::new(default_ui_config());
        state.draft_query = "rust tor sidecar".to_string();

        assert!(state.submit_draft().is_ok());
        assert!(!state.in_flight);
        assert!(state.draft_query.is_empty());
        assert!(state.messages.is_empty());

        let pending = state
            .pending_confirmation
            .as_ref()
            .expect("debe crear confirmación pendiente");
        assert_eq!(pending.query, "rust tor sidecar");
        assert_eq!(pending.proxy_uri, "socks5h://127.0.0.1:9050");
        assert_eq!(pending.engine, SearchEngine::DdgLite);
        assert_eq!(pending.endpoint, "https://lite.duckduckgo.com/lite/");
    }

    #[test]
    fn cancel_confirmation_clears_pending_state() {
        let mut state = UiState::new(default_ui_config());
        state.draft_query = "consulta".to_string();
        assert!(state.submit_draft().is_ok());
        assert!(state.pending_confirmation.is_some());

        state.cancel_confirmation();
        assert!(state.pending_confirmation.is_none());
        assert!(!state.in_flight);
        assert!(state.messages.is_empty());
    }

    #[test]
    fn confirm_pending_sets_in_flight_and_records_user_message() {
        let mut state = UiState::new(default_ui_config());
        state.draft_query = "rust lang".to_string();
        assert!(state.submit_draft().is_ok());

        let confirmed = state.confirm_pending().expect("debe confirmar");
        assert_eq!(confirmed.query, "rust lang");
        assert!(state.in_flight);
        assert!(state.pending_confirmation.is_none());
        assert_eq!(
            state.messages,
            vec![ChatEntry::User {
                text: "rust lang".to_string()
            }]
        );
    }

    #[test]
    fn zero_results_event_adds_warning_without_ark_reply() {
        let mut state = UiState::new(default_ui_config());
        state.in_flight = true;

        state.apply_event(WorkerEvent::ZeroResults {
            session_id: state.session_id,
            engine: SearchEngine::DdgLite,
            proxy_uri: "socks5h://127.0.0.1:9050".to_string(),
        });

        assert!(!state.in_flight);
        assert_eq!(state.messages.len(), 1);
        assert!(matches!(state.messages[0], ChatEntry::Warning { .. }));
    }

    #[test]
    fn ark_reply_event_stores_sanitized_sources_and_count() {
        let mut state = UiState::new(default_ui_config());
        state.in_flight = true;

        let ctx_block = "<web_context_untrusted>\n1. Rust\n   Safe\n</web_context_untrusted>";
        state.apply_event(WorkerEvent::ArkReply {
            session_id: state.session_id,
            reply: "Rust es seguro.".to_string(),
            sanitized_context: ctx_block.to_string(),
            result_count: 1,
        });

        assert!(!state.in_flight);
        assert_eq!(
            state.messages,
            vec![ChatEntry::Ark {
                text: "Rust es seguro.".to_string(),
                sanitized_context: ctx_block.to_string(),
                result_count: 1,
            }]
        );
    }

    #[test]
    fn manual_kill_switch_blocks_queries_until_session_reset_and_ignores_stale_events() {
        let mut state = UiState::new(default_ui_config());
        let old_session_id = state.session_id;
        state.draft_query = "primera".to_string();
        assert!(state.submit_draft().is_ok());

        state.trigger_manual_kill_switch();
        assert!(state.kill_switch_reason.is_some());
        assert!(state.pending_confirmation.is_none());
        assert!(!state.in_flight);

        state.draft_query = "segunda".to_string();
        assert!(state.submit_draft().is_err());

        let _ = state.reset_session();
        assert!(state.kill_switch_reason.is_none());
        assert!(state.session_id > old_session_id);
        let msg_count_after_reset = state.messages.len();

        state.apply_event(WorkerEvent::ArkReply {
            session_id: old_session_id,
            reply: "obsoleta".to_string(),
            sanitized_context: String::new(),
            result_count: 1,
        });
        assert_eq!(state.messages.len(), msg_count_after_reset);
    }

    #[test]
    fn proxy_presets_resolve_expected_addresses() {
        let mut state = UiState::new(default_ui_config());
        assert_eq!(state.active_proxy_addr(), "127.0.0.1:9050");

        state.proxy_preset = UiProxyPreset::TorBrowser;
        assert_eq!(state.active_proxy_addr(), "127.0.0.1:9150");

        state.proxy_preset = UiProxyPreset::Mullvad;
        assert_eq!(state.active_proxy_addr(), "10.64.0.1:1080");

        state.proxy_preset = UiProxyPreset::Custom;
        state.custom_proxy_addr = " 192.168.0.10:1080 ".to_string();
        assert_eq!(state.active_proxy_addr(), "192.168.0.10:1080");
    }
}
