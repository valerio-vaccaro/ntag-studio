//! Graphical interface.

mod classic;
mod desfire;
mod dna;
mod ntag;

use crate::desfire::Master;
use crate::dna::DnaOp;
use crate::log::{self, Entry, Log};
use crate::ndef::Content;
use crate::ntag::{Page, hex};
use crate::tag::{Creds, Details, Job, Kind, Originality, TagInfo};
use crate::theme::{self, *};
use crate::worker::{Closer, Cmd, Evt, Worker, is_sim};
use eframe::egui::{self, *};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

#[derive(Clone, Copy, PartialEq)]
enum View {
    Read,
    Program,
    Reset,
    Log,
}

/// Write to be confirmed, and then in progress.
#[derive(Clone)]
struct Confirm {
    title: &'static str,
    button: &'static str,
    /// Name of the operation in the log.
    operation: &'static str,
    job: Job,
    /// Template of the URL to write.
    template: Option<String>,
    notes: Vec<(Color32, String)>,
    /// Passwords and keys to write down.
    secrets: Vec<(&'static str, String)>,
    /// Irreversible effects: they ask for an extra confirmation.
    permanent: Vec<&'static str>,
    /// Secrets to use after the write; `None` if they do not change.
    creds_after: Option<String>,
    danger: bool,
}

impl Confirm {
    fn new(title: &'static str, button: &'static str, job: Job) -> Self {
        Self {
            title,
            button,
            operation: "Program",
            job,
            template: None,
            notes: Vec::new(),
            secrets: Vec::new(),
            permanent: Vec::new(),
            creds_after: None,
            danger: false,
        }
    }

    fn reset(job: Job) -> Self {
        let text = "All data on the tag will be erased.";
        Self {
            notes: vec![(WARN, text.into())],
            operation: "Reset",
            danger: true,
            ..Self::new("Reset the tag?", "Reset", job)
        }
    }
}

pub struct App {
    worker: Worker,
    devices: Vec<String>,
    selected: String,
    scanning: bool,
    connecting: bool,
    reader: Option<String>,
    busy: Option<(String, f32)>,
    view: View,
    info: Option<TagInfo>,
    notice: Option<(Color32, String)>,
    current_pwd: String,
    ntag: ntag::Form,
    classic: classic::Form,
    desfire: desfire::Form,
    dna: dna::Form,
    confirm: Option<Confirm>,
    acknowledged: bool,
    pending: Option<Confirm>,
    log: Log,
    /// Confirmation dialog for clearing the log.
    clearing: bool,
    /// Dialog asking whether to export passwords too.
    exporting: bool,
    /// Outcome of the export: `None` if cancelled.
    export: Option<Receiver<Option<Result<PathBuf, String>>>>,
}

impl App {
    pub fn new(ctx: &Context, sim: bool, log_path: Option<PathBuf>) -> Self {
        theme::apply(ctx);
        let repaint = ctx.clone();
        let worker = Worker::spawn(sim, move || repaint.request_repaint());
        worker.send(Cmd::Scan);
        let (log, warning) = Log::load(log_path);
        Self {
            worker,
            devices: Vec::new(),
            selected: String::new(),
            scanning: true,
            connecting: false,
            reader: None,
            busy: None,
            view: View::Read,
            info: None,
            notice: warning.map(|w| (WARN, w)),
            current_pwd: String::new(),
            ntag: Default::default(),
            classic: Default::default(),
            desfire: Default::default(),
            dna: Default::default(),
            confirm: None,
            acknowledged: false,
            pending: None,
            log,
            clearing: false,
            exporting: false,
            export: None,
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn closer(&self) -> Closer {
        self.worker.closer()
    }

    fn handle_events(&mut self) {
        while let Some(evt) = self.worker.poll() {
            match evt {
                Evt::Devices(list) => {
                    self.scanning = false;
                    if !list.contains(&self.selected) {
                        self.selected = list.first().cloned().unwrap_or_default();
                    }
                    self.devices = list;
                }
                Evt::Connected(name) => {
                    self.connecting = false;
                    self.notice = None;
                    self.reader = Some(name);
                }
                Evt::Disconnected => {
                    self.connecting = false;
                    self.reader = None;
                }
                Evt::Lost => {
                    self.reader = None;
                    self.busy = None;
                    self.devices.clear();
                    self.selected.clear();
                    self.notice = Some((
                        WARN,
                        "Reader unplugged. Plug it back in: it will reappear in the list by itself.".into(),
                    ));
                }
                Evt::Progress(msg, v) => self.busy = Some((msg, v)),
                Evt::Done(info, programmed) => {
                    self.busy = None;
                    let (mut operation, mut template) = (log::READ, None);
                    let mut done = "Tag read";
                    let mut job = None;
                    if programmed && let Some(p) = self.pending.take() {
                        job = Some(p.job);
                        done = "Tag programmed and verified";
                        // From now on the tag only accepts the new secrets.
                        if let Some(c) = p.creds_after {
                            self.current_pwd = c;
                        }
                        (operation, template) = (p.operation, p.template);
                    }
                    self.notice = Some((theme::OK, done.into()));
                    let reader = self.reader.as_deref().unwrap_or_default();
                    let secrets = self
                        .log
                        .save_secrets()
                        .then(|| secrets_text(&info, &self.current_pwd, job.as_ref()));
                    let entry = Entry::new(&info, operation, template.as_deref(), reader, secrets);
                    // Operations on the simulator are not written to disk.
                    if let Err(e) = self.log.add(entry, !is_sim(&self.selected)) {
                        self.notice = Some((WARN, format!("{done}, but {e}")));
                    }
                    self.info = Some(*info);
                    self.view = View::Read;
                }
                Evt::Error(e) => {
                    self.busy = None;
                    self.notice = Some((DANGER, e));
                }
            }
        }
    }

    fn start(&mut self, make: impl FnOnce(Creds) -> Cmd) {
        match Creds::parse(&self.current_pwd) {
            Ok(creds) => {
                self.notice = None;
                self.busy = Some(("Starting…".into(), 0.0));
                self.worker.send(make(creds));
            }
            Err(e) => self.notice = Some((DANGER, e)),
        }
    }

    fn ready(&self) -> bool {
        self.reader.is_some() && self.busy.is_none()
    }

    pub fn show(&mut self, ui: &mut Ui) {
        self.handle_events();
        self.handle_export();
        Panel::left("sidebar")
            .exact_size(264.0)
            .resizable(false)
            .frame(Frame::new().fill(SIDEBAR).inner_margin(Margin::same(18)))
            .show(ui, |ui| self.sidebar(ui));
        CentralPanel::default()
            .frame(Frame::new().fill(BG).inner_margin(Margin::same(22)))
            .show(ui, |ui| {
                self.status(ui);
                if self.view == View::Log {
                    // The table scrolls on its own.
                    return self.log_view(ui);
                }
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Room for the scroll bar.
                        ui.set_width(ui.available_width() - 8.0);
                        match self.view {
                            View::Read => self.read_view(ui),
                            View::Program => self.program_view(ui),
                            View::Reset => self.reset_view(ui),
                            View::Log => {}
                        }
                    });
            });
        self.confirm_dialog(ui);
        self.clear_dialog(ui);
        self.export_dialog(ui);
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        ui.label(RichText::new("NTAG Studio").size(22.0).strong());
        ui.label(muted("NTAG · MIFARE Classic · MIFARE DESFire"));
        ui.add_space(14.0);

        for (view, name) in [
            (View::Read, "Read tag"),
            (View::Program, "Configure"),
            (View::Reset, "Reset"),
            (View::Log, "Log"),
        ] {
            let on = self.view == view;
            let text = RichText::new(name).color(if on { ACCENT } else { TEXT });
            let button = Button::new((text, Atom::grow()))
                .fill(if on {
                    ACCENT.gamma_multiply(0.14)
                } else {
                    Color32::TRANSPARENT
                })
                .stroke(Stroke::NONE)
                .min_size(vec2(ui.available_width(), 38.0));
            if ui.add(button).clicked() {
                self.view = view;
            }
        }

        ui.add_space(14.0);
        let title = ui.label(muted("READER"));
        let idle = self.busy.is_none() && !self.connecting && !self.scanning;
        if let Some(name) = &self.reader {
            ui.horizontal_wrapped(|ui| {
                theme::dot(ui, theme::OK);
                ui.label(name);
            });
            if ui.add_enabled(idle, Button::new("Disconnect")).clicked() {
                self.worker.send(Cmd::Disconnect);
            }
        } else {
            if self.devices.is_empty() {
                ui.label(if self.scanning {
                    muted("Searching…")
                } else {
                    muted("No reader found. Plug one in and press Search.")
                });
            } else {
                ComboBox::from_id_salt("reader")
                    .width(ui.available_width())
                    .truncate()
                    .selected_text(&self.selected)
                    .show_ui(ui, |ui| {
                        for d in &self.devices {
                            ui.selectable_value(&mut self.selected, d.clone(), d);
                        }
                    })
                    .response
                    .labelled_by(title.id);
            }
            ui.horizontal(|ui| {
                let can_connect = idle && !self.selected.is_empty();
                if ui
                    .add_enabled(can_connect, filled("Connect", ACCENT))
                    .clicked()
                {
                    self.connecting = true;
                    self.notice = None;
                    self.worker.send(Cmd::Connect(self.selected.clone()));
                }
                let scan = Button::new("Search").min_size(vec2(0.0, 36.0));
                if ui.add_enabled(idle, scan).clicked() {
                    self.scanning = true;
                    self.worker.send(Cmd::Scan);
                }
                if self.connecting || self.scanning {
                    ui.spinner();
                }
            });
        }

        ui.add_space(14.0);
        let (title, hint, help) = match self.info.as_ref().map(TagInfo::kind) {
            Some(Kind::Ntag(_)) => (
                "CURRENT TAG PASSWORD",
                "8 hex digits",
                "Only needed if the tag is already protected.",
            ),
            Some(Kind::Classic(_)) => (
                "SECTOR KEYS",
                "12 hex digits, …",
                "One or more, separated by commas. Public keys are tried automatically.",
            ),
            Some(Kind::Desfire(_)) => (
                "DESFIRE KEYS",
                "32 hex digits, …",
                "Card master key and NDEF application key, separated by commas. Factory keys are tried automatically.",
            ),
            Some(Kind::Dna) => (
                "CURRENT KEY 0",
                "32 hex digits",
                "Empty: the factory key (zeros) is used.",
            ),
            _ => (
                "TAG PASSWORD OR KEY",
                "hex",
                "Only needed if the tag is already protected.",
            ),
        };
        let label = ui.label(muted(title));
        ui.add(
            TextEdit::singleline(&mut self.current_pwd)
                .font(TextStyle::Monospace)
                .margin(Margin::symmetric(10, 7))
                .desired_width(f32::INFINITY)
                .hint_text(hint),
        )
        .labelled_by(label.id);
        ui.label(muted(help));

        ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
            ui.label(muted(format!("libnfc {}", crate::libnfc::version())));
            ui.label(muted(concat!("NTAG Studio ", env!("CARGO_PKG_VERSION"))));
        });
    }

    fn status(&mut self, ui: &mut Ui) {
        if let Some((msg, value)) = &self.busy {
            let mut cancel = false;
            banner(ui, INFO, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(msg);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if *value > 0.0 {
                            ui.add(ProgressBar::new(*value).desired_width(180.0).fill(INFO));
                        } else {
                            cancel = ui.button("Cancel").clicked();
                        }
                    });
                });
            });
            if cancel {
                self.worker.cancel();
            }
            ui.add_space(8.0);
        } else if let Some((color, msg)) = &self.notice {
            let mut close = false;
            banner(ui, *color, |ui| {
                ui.horizontal_top(|ui| {
                    let width = ui.available_width() - 90.0;
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        ui.add(Label::new(RichText::new(msg).color(*color)).wrap());
                    });
                    close = ui.small_button("Close").clicked();
                });
            });
            if close {
                self.notice = None;
            }
            ui.add_space(8.0);
        }
    }

    fn read_view(&mut self, ui: &mut Ui) {
        let ready = self.ready();
        let mut read = false;
        heading(ui, "Read tag", |ui| {
            read = ui
                .add_enabled(ready, filled("Read tag", ACCENT))
                .on_disabled_hover_text("Connect a reader first")
                .clicked();
        });
        if read {
            self.start(Cmd::Read);
        }
        let Some(info) = &self.info else {
            card(ui, "No tag read", |ui| {
                ui.label(
                    RichText::new(
                        "Connect a reader, press “Read tag” and hold a tag near the antenna.",
                    )
                    .color(MUTED),
                );
            });
            return;
        };

        card(ui, "", |ui| {
            ui.label(muted("UID"));
            let uid: Vec<String> = info.target.uid.iter().map(|b| format!("{b:02X}")).collect();
            ui.label(RichText::new(uid.join(" ")).monospace().size(24.0).strong());
            ui.label(muted(format!(
                "ATQA {} · SAK {:02X}",
                hex(&info.target.atqa),
                info.target.sak
            )));
            ui.horizontal_wrapped(|ui| {
                pill(ui, info.kind().label(), ACCENT);
                match &info.details {
                    Details::Ntag(n) => ntag::pills(ui, n),
                    Details::Classic(c) => classic::pills(ui, c),
                    Details::Desfire(d) => desfire::pills(ui, d),
                    Details::Dna(d) => dna::pills(ui, d),
                    Details::Other { .. } => pill(ui, "Read only", MUTED),
                }
            });
        });

        // The form can be prefilled only if the configuration is readable.
        let editable = match &info.details {
            Details::Ntag(n) => n.config.is_some(),
            Details::Dna(d) => d.ndef_settings().is_some(),
            Details::Classic(_) => true,
            Details::Desfire(d) => d.version.configurable(),
            Details::Other { .. } => false,
        };
        let mut load = false;
        card(ui, "Content", |ui| {
            if info.records.is_empty() {
                let hidden = match &info.details {
                    Details::Ntag(n) => n.pages[4].is_none(),
                    Details::Classic(c) => !c.sectors[1].open(),
                    _ => false,
                };
                ui.label(
                    RichText::new(if hidden {
                        "Protected content: enter the password or key and read again."
                    } else {
                        "No NDEF message."
                    })
                    .color(MUTED),
                );
            }
            for r in &info.records {
                match &r.content {
                    Content::Uri(u) => {
                        ui.horizontal_wrapped(|ui| {
                            pill(ui, "URL", INFO);
                            // Tag content is untrusted: only web addresses
                            // can be opened with a click.
                            if u.starts_with("https://") || u.starts_with("http://") {
                                ui.hyperlink(u);
                            } else {
                                ui.label(u);
                            }
                            if ui.small_button("Copy").clicked() {
                                ui.ctx().copy_text(u.clone());
                            }
                        });
                    }
                    Content::Text { lang, text } => {
                        ui.horizontal_wrapped(|ui| {
                            pill(ui, &format!("Text ({lang})"), INFO);
                            ui.label(text);
                        });
                    }
                    Content::Other { kind, size } => {
                        ui.horizontal_wrapped(|ui| {
                            pill(ui, "Other", MUTED);
                            ui.label(format!("{kind} · {size} bytes"));
                        });
                    }
                }
            }
            load = editable && ui.button("Edit in “Configure”").clicked();
        });

        match &info.details {
            Details::Ntag(n) => ntag::read_cards(ui, n),
            Details::Classic(c) => classic::read_cards(ui, c),
            Details::Desfire(d) => desfire::read_cards(ui, d),
            Details::Dna(d) => dna::read_cards(ui, &mut self.dna, d),
            Details::Other { version, pages, .. } => other_cards(ui, version.as_deref(), pages),
        }

        if load {
            match &info.details {
                Details::Ntag(n) => self.ntag.load(n, &info.records),
                Details::Classic(_) => self.classic.load(&info.records),
                Details::Desfire(d) => self.desfire.load(d, &info.records),
                Details::Dna(d) => self.dna.load(d, &info.records),
                Details::Other { .. } => {}
            }
            self.view = View::Program;
        }
    }

    /// Shows only the options for the type of the last tag read.
    fn program_view(&mut self, ui: &mut Ui) {
        let ready = self.ready();
        let Some(info) = &self.info else {
            return self.read_first(ui, "Configure");
        };
        let confirm = match &info.details {
            Details::Ntag(n) => ntag::program_view(ui, &mut self.ntag, n, &info.target.uid, ready),
            Details::Classic(c) => {
                classic::program_view(ui, &mut self.classic, c.size, &self.current_pwd, ready)
            }
            Details::Desfire(d) if d.version.configurable() => {
                let creds = &self.current_pwd;
                desfire::program_view(ui, &mut self.desfire, d.version, creds, ready)
            }
            Details::Dna(_) => dna::program_view(ui, &mut self.dna, ready),
            Details::Desfire(_) | Details::Other { .. } => {
                heading(ui, "Configure", |_| {});
                not_supported(ui, info.kind());
                None
            }
        };
        self.ask(confirm);
    }

    fn ask(&mut self, confirm: Option<Confirm>) {
        if confirm.is_some() {
            self.acknowledged = false;
            self.confirm = confirm;
        }
    }

    fn read_first(&mut self, ui: &mut Ui, title: &str) {
        heading(ui, title, |_| {});
        let mut go = false;
        card(ui, "Read a tag first", |ui| {
            ui.label(RichText::new("The available options depend on the tag type.").color(MUTED));
            go = ui.button("Go to “Read tag”").clicked();
        });
        if go {
            self.view = View::Read;
        }
    }

    fn reset_view(&mut self, ui: &mut Ui) {
        let ready = self.ready();
        let Some(info) = &self.info else {
            return self.read_first(ui, "Reset");
        };
        let kind = info.kind();
        heading(ui, &format!("Reset {}", kind.label()), |_| {});
        let (what, note, confirm) = match kind {
            Kind::Ntag(m) => (
                "Erases all data and turns off mirror, counter and password.",
                "If the tag is protected, its current password is needed. Permanent locks and the counter value remain.",
                ntag::confirm_reset(m),
            ),
            Kind::Classic(s) => (
                "Clears every block and restores the factory keys and access rights of each sector.",
                "The keys of every sector are needed: if one is missing, nothing is written. Block 0, which holds the UID, is left as it is.",
                classic::confirm_reset(s),
            ),
            Kind::Desfire(v) if v.configurable() => (
                "Formats the card: deletes every application and file, and restores the factory master key.",
                "The card master key is needed. On a card issued by others, such as a badge or a ticket, this destroys its content.",
                desfire::confirm_reset(v),
            ),
            Kind::Dna => (
                "Erases the NDEF file, turns off dynamic messages and sets key 0 back to zeros.",
                "Key 0 is needed. Keys 1 to 4 are changed one at a time in “Configure”, because each requires its previous value.",
                dna::confirm_reset(),
            ),
            kind => return not_supported(ui, kind),
        };
        let mut go = false;
        card(ui, "Return the tag to its factory state", |ui| {
            ui.label(what);
            ui.label(RichText::new(note).color(MUTED));
            ui.add_space(4.0);
            go = ui
                .add_enabled(ready, filled("Reset tag", DANGER))
                .on_disabled_hover_text("Connect a reader first")
                .clicked();
        });
        self.ask(go.then_some(confirm));
    }

    fn handle_export(&mut self) {
        let Some(result) = self.export.as_ref().and_then(|rx| rx.try_recv().ok()) else {
            return;
        };
        self.export = None;
        match result {
            Some(Ok(path)) => {
                self.notice = Some((theme::OK, format!("Log exported to {}", path.display())));
            }
            Some(Err(e)) => {
                self.notice = Some((DANGER, format!("Export failed: {e}")));
            }
            None => {}
        }
    }

    fn start_export(&mut self, ctx: &Context, secrets: bool) {
        let data = match self.log.to_csv(secrets) {
            Ok(d) => d,
            Err(e) => {
                self.notice = Some((DANGER, format!("Export failed: {e}")));
                return;
            }
        };
        let (tx, rx) = channel();
        self.export = Some(rx);
        let ctx = ctx.clone();
        let name = chrono::Local::now().format("tag-log-%Y-%m-%d.csv");
        let name = name.to_string();
        // The save dialog blocks: it must be kept off the GUI thread.
        std::thread::spawn(move || {
            let path = rfd::FileDialog::new()
                .set_title("Export log")
                .set_file_name(name)
                .add_filter("CSV", &["csv"])
                .save_file();
            let result = path.map(|p| {
                let written = if secrets {
                    log::write_private(&p, &data)
                } else {
                    std::fs::write(&p, &data)
                };
                written.map(|()| p).map_err(|e| e.to_string())
            });
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }

    fn log_view(&mut self, ui: &mut Ui) {
        let mut export = false;
        ui.horizontal(|ui| {
            ui.heading("Log");
            ui.label(muted(format!("Operations: {}", self.log.entries.len())));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let enabled = self.export.is_none() && !self.log.entries.is_empty();
                export = ui
                    .add_enabled(enabled, filled("Export CSV", ACCENT))
                    .clicked();
                let clear = Button::new("Clear log").min_size(vec2(0.0, 36.0));
                if ui.add_enabled(enabled, clear).clicked() {
                    self.clearing = true;
                }
            });
        });
        if export {
            if self.log.has_secrets() {
                self.exporting = true;
            } else {
                self.start_export(ui.ctx(), false);
            }
        }
        self.secrets_choice(ui);
        ui.add_space(6.0);
        let entries = &self.log.entries;
        if entries.is_empty() {
            card(ui, "No operations", |ui| {
                ui.label(
                    RichText::new(
                        "Tags that were successfully read, programmed or reset appear here.",
                    )
                    .color(MUTED),
                );
            });
            return;
        }
        card(ui, "", |ui| {
            use egui_extras::{Column, TableBuilder};
            TableBuilder::new(ui)
                .striped(true)
                .auto_shrink([false, false])
                .column(Column::exact(120.0))
                .column(Column::exact(112.0))
                .column(Column::exact(128.0))
                .column(Column::exact(120.0))
                .column(Column::remainder().at_least(80.0).clip(true))
                .column(Column::exact(160.0))
                .header(24.0, |mut row| {
                    for title in ["Date", "Operation", "Type", "UID", "URL", "Copy"] {
                        row.col(|ui| {
                            ui.label(muted(title));
                        });
                    }
                })
                .body(|body| {
                    body.rows(28.0, entries.len(), |mut row| {
                        // Most recent first.
                        let e = &entries[entries.len() - 1 - row.index()];
                        let or_dash = |s: &str| if s.is_empty() { "–" } else { s }.to_string();
                        row.col(|ui| {
                            // Seconds are kept in the CSV.
                            ui.label(e.date().get(..16).unwrap_or(e.date()));
                        });
                        row.col(|ui| {
                            ui.label(e.operation());
                        });
                        row.col(|ui| {
                            let label = ui.label(e.kind());
                            if !e.protection().is_empty() {
                                label.on_hover_text(format!("Protection: {}", e.protection()));
                            }
                        });
                        row.col(|ui| {
                            ui.monospace(e.uid());
                        });
                        row.col(|ui| {
                            ui.add(Label::new(or_dash(e.url())).truncate());
                        });
                        row.col(|ui| {
                            // Row height, to align the buttons with the text.
                            ui.spacing_mut().interact_size.y = 18.0;
                            ui.horizontal(|ui| {
                                for (name, text) in [
                                    ("Dump", e.dump().replace(' ', "\n")),
                                    ("Password", e.password().to_owned()),
                                ] {
                                    if !text.is_empty() && ui.small_button(name).clicked() {
                                        ui.ctx().copy_text(text);
                                    }
                                }
                            });
                        });
                    });
                });
        });
    }

    fn secrets_choice(&mut self, ui: &mut Ui) {
        let mut on = self.log.save_secrets();
        let mut result = None;
        ui.horizontal(|ui| {
            if ui
                .checkbox(&mut on, "Also save passwords and keys")
                .changed()
            {
                result = Some(self.log.set_save_secrets(on));
            }
            if on {
                ui.colored_label(WARN, "They are stored in clear text in the log file.");
            } else if self.log.has_secrets() && ui.button("Remove saved ones").clicked() {
                result = Some(self.log.remove_secrets());
            }
        });
        if let Some(Err(e)) = result {
            self.notice = Some((DANGER, format!("Log: {e}")));
        }
    }

    fn export_dialog(&mut self, ui: &mut Ui) {
        if !self.exporting {
            return;
        }
        let (mut choice, mut close) = (None, false);
        let modal = Modal::new(Id::unique("export-log"))
            .frame(Frame::popup(ui.style()).inner_margin(Margin::same(20)))
            .show(ui.ctx(), |ui| {
                ui.set_width(460.0);
                ui.label(RichText::new("Export passwords too?").size(19.0).strong());
                banner(ui, WARN, |ui| {
                    ui.label(
                        "The log contains passwords and keys. Anyone who receives the file with passwords can modify the tags.",
                    );
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add(filled("Without passwords", ACCENT)).clicked() {
                        choice = Some(false);
                    }
                    for (name, value) in [("With passwords", Some(true)), ("Cancel", None)] {
                        let button = Button::new(name).min_size(vec2(0.0, 36.0));
                        if ui.add(button).clicked() {
                            choice = value;
                            close = true;
                        }
                    }
                });
            });
        if choice.is_some() || close || modal.should_close() {
            self.exporting = false;
        }
        if let Some(secrets) = choice {
            self.start_export(ui.ctx(), secrets);
        }
    }

    fn clear_dialog(&mut self, ui: &mut Ui) {
        if !self.clearing {
            return;
        }
        let total = self.log.entries.len();
        let reads = self.log.entries.iter().filter(|e| e.is_read()).count();
        // `Some(true)`: reads only.
        let mut choice = None;
        let mut close = false;
        let modal = Modal::new(Id::unique("clear-log"))
            .frame(Frame::popup(ui.style()).inner_margin(Margin::same(20)))
            .show(ui.ctx(), |ui| {
                ui.set_width(460.0);
                ui.label(RichText::new("Clear the log?").size(19.0).strong());
                banner(ui, WARN, |ui| {
                    ui.label(
                        "Rows and memory dumps will be deleted forever. To keep them, export the CSV first.",
                    );
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let text = format!("Reads only ({reads})");
                    if ui.add_enabled(reads > 0, filled(&text, DANGER)).clicked() {
                        choice = Some(true);
                    }
                    if ui.add(filled(&format!("Everything ({total})"), DANGER)).clicked() {
                        choice = Some(false);
                    }
                    close = ui
                        .add(Button::new("Cancel").min_size(vec2(0.0, 36.0)))
                        .clicked();
                });
            });
        if let Some(only_reads) = choice {
            self.notice = Some(match self.log.clear(only_reads) {
                Ok(()) if only_reads => (theme::OK, "Reads deleted from the log".into()),
                Ok(()) => (theme::OK, "Log cleared".into()),
                Err(e) => (DANGER, format!("Log not cleared: {e}")),
            });
        }
        if choice.is_some() || close || modal.should_close() {
            self.clearing = false;
        }
    }

    fn confirm_dialog(&mut self, ui: &mut Ui) {
        let Some(c) = &self.confirm else {
            return;
        };
        let permanent = !c.permanent.is_empty();
        let (mut go, mut close) = (false, false);
        let modal = Modal::new(Id::unique("confirm"))
            .frame(Frame::popup(ui.style()).inner_margin(Margin::same(20)))
            .show(ui.ctx(), |ui| {
                ui.set_width(440.0);
                ui.label(RichText::new(c.title).size(19.0).strong());
                for (color, note) in &c.notes {
                    banner(ui, *color, |ui| {
                        ui.label(note);
                    });
                }
                for (name, secret) in &c.secrets {
                    ui.label(muted(*name));
                    ui.horizontal(|ui| {
                        let size = if secret.len() > 12 { 14.0 } else { 18.0 };
                        ui.label(RichText::new(secret).monospace().size(size));
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(secret.clone());
                        }
                    });
                }
                if permanent {
                    banner(ui, DANGER, |ui| {
                        for p in &c.permanent {
                            ui.label(*p);
                        }
                        ui.checkbox(
                            &mut self.acknowledged,
                            "I understand that this cannot be undone",
                        );
                    });
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let color = if permanent || c.danger {
                        DANGER
                    } else {
                        ACCENT
                    };
                    go = ui
                        .add_enabled(!permanent || self.acknowledged, filled(c.button, color))
                        .clicked();
                    close = ui
                        .add(Button::new("Cancel").min_size(vec2(0.0, 36.0)))
                        .clicked();
                });
            });
        if go {
            self.pending = self.confirm.take();
            if let Some(job) = self.pending.as_ref().map(|p| p.job.clone()) {
                self.start(|creds| Cmd::Program(Box::new(job), creds));
            }
        } else if close || modal.should_close() {
            self.confirm = None;
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.show(ui);
    }

    /// The window was closed: releases the reader, after completing any write
    /// in progress, which is logged as usual.
    fn on_exit(&mut self) {
        self.worker.closer().close();
        self.handle_events();
    }
}

fn hex_field(text: &mut String, width: f32) -> TextEdit<'_> {
    TextEdit::singleline(text)
        .font(TextStyle::Monospace)
        .margin(Margin::symmetric(10, 7))
        .desired_width(width)
}

/// View title, with the buttons on the right.
fn heading(ui: &mut Ui, title: &str, right: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.heading(title);
        ui.with_layout(Layout::right_to_left(Align::Center), right);
    });
    ui.add_space(6.0);
}

fn not_supported(ui: &mut Ui, kind: Kind) {
    card(ui, kind.label(), |ui| {
        ui.label(RichText::new("This type of tag can be read but not configured.").color(MUTED));
    });
}

fn originality_pill(ui: &mut Ui, originality: Originality) {
    match originality {
        Originality::Genuine => pill(ui, "Valid NXP signature", theme::OK),
        Originality::Invalid => pill(ui, "Invalid NXP signature", WARN),
        Originality::Unavailable => pill(ui, "No NXP signature", WARN),
    }
}

/// Tag passwords and keys accepted in the operation just completed, for the
/// log. Public MIFARE Classic keys are left out.
fn secrets_text(info: &TagInfo, current: &str, job: Option<&Job>) -> String {
    let creds = Creds::parse(current).unwrap_or_default();
    match &info.details {
        Details::Ntag(n) if n.authenticated => creds.pwd.map(|p| hex(&p)).unwrap_or_default(),
        Details::Classic(c) => {
            let mut keys: Vec<String> = Vec::new();
            for k in c.sectors.iter().flat_map(|s| [s.key_a, s.key_b]).flatten() {
                let text = hex(&k);
                if !crate::classic::KNOWN_KEYS.contains(&k) && !keys.contains(&text) {
                    keys.push(text);
                }
            }
            keys.join(", ")
        }
        Details::Desfire(d) => {
            let protected = d.ndef.as_ref().is_some_and(|n| !n.writable);
            if d.master != Master::Known && !protected {
                return String::new();
            }
            let keys: Vec<String> = creds.aes.iter().map(|k| hex(k)).collect();
            keys.join(", ")
        }
        Details::Dna(d) => {
            let mut keys = Vec::new();
            if let Some(k) = creds.aes.first().filter(|_| d.authenticated) {
                keys.push(format!("key 0: {}", hex(k)));
            }
            if let Some(Job::Dna(DnaOp::ChangeKey { number, new, .. })) = job
                && *number != 0
            {
                keys.push(format!("key {number}: {}", hex(new)));
            }
            keys.join(", ")
        }
        _ => String::new(),
    }
}

/// Adds the new keys to those of the sidebar, separated by commas.
fn add_keys(current: &str, new: impl Iterator<Item = String>) -> String {
    let mut keys: Vec<String> = current
        .split(',')
        .map(|k| k.trim().to_owned())
        .filter(|k| !k.is_empty())
        .collect();
    for k in new {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    keys.join(", ")
}

fn row(ui: &mut Ui, name: &str, value: impl Into<String>) {
    ui.label(muted(name));
    ui.label(value.into());
    ui.add_space(2.0);
}

fn random_hex<const N: usize>() -> Option<String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).ok()?;
    Some(hex(&b))
}

/// URL field with the buttons that insert the chip's placeholders.
/// With `exclusive`, a new placeholder replaces the existing one.
fn url_editor(ui: &mut Ui, url: &mut String, tokens: &[(&str, &str)], exclusive: bool) {
    let out = TextEdit::singleline(url)
        .id_salt("url")
        .font(TextStyle::Monospace)
        .margin(Margin::symmetric(12, 10))
        .desired_width(f32::INFINITY)
        .hint_text("https://example.com/")
        .show(ui);
    let cursor_id = Id::unique("url-cursor");
    if let Some(c) = out.cursor_range.map(|c| c.primary.index.0) {
        // Clicking a button takes the focus away: remember the cursor.
        ui.data_mut(|d| d.insert_temp(cursor_id, c));
    }
    if tokens.is_empty() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(muted("Insert from chip:"));
        for (name, token) in tokens {
            let present = !exclusive && url.contains(token);
            if ui
                .add_enabled(!present, Button::new(RichText::new(*name).small()).small())
                .on_hover_text(*token)
                .clicked()
            {
                let at = ui.data(|d| d.get_temp::<usize>(cursor_id));
                // "UID + counter" contains the other two: look for it first.
                let old = tokens.iter().rev().find(|t| url.contains(t.1));
                match old.filter(|_| exclusive) {
                    Some((_, old)) => *url = url.replacen(old, token, 1),
                    None => insert_token(url, token, at),
                }
            }
        }
    });
}

/// Inserts the placeholder at the cursor position (in characters), never
/// inside another placeholder.
fn insert_token(url: &mut String, token: &str, cursor: Option<usize>) {
    let mut at = cursor
        .and_then(|c| url.char_indices().nth(c))
        .map_or(url.len(), |(i, _)| i);
    if let Some(open) = url[..at].rfind('{')
        && !url[open..at].contains('}')
    {
        at = url[open..].find('}').map_or(url.len(), |n| open + n + 1);
    }
    url.insert_str(at, token);
}

fn other_cards(ui: &mut Ui, version: Option<&[u8]>, pages: &[Option<Page>]) {
    if let Some(v) = version {
        card(ui, "Chip version", |ui| {
            ui.monospace(hex(v));
        });
    }
    if !pages.is_empty() {
        card(ui, "Memory", |ui| {
            let title = format!("Show {} pages", pages.len());
            CollapsingHeader::new(title).show(ui, |ui| {
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(dump_text(pages));
                }
                memory_grid(ui, pages, |p, _| if p < 4 { WARN } else { TEXT });
            });
        });
    }
}

fn dump_text(pages: &[Option<Page>]) -> String {
    pages
        .iter()
        .enumerate()
        .map(|(i, p)| match p {
            Some(p) => format!("{i:02X}: {}\n", hex(p)),
            None => format!("{i:02X}: --------\n"),
        })
        .collect()
}

/// Memory row: address, coloured bytes and text.
fn memory_row(
    ui: &mut Ui,
    address: usize,
    bytes: Option<&[u8]>,
    width: usize,
    color: impl Fn(usize) -> Color32,
) {
    let mut job = text::LayoutJob::default();
    let mut put =
        |s: &str, color| job.append(s, 0.0, TextFormat::simple(FontId::monospace(12.5), color));
    put(&format!("{address:02X}  "), MUTED);
    match bytes {
        None => put("·· ".repeat(width).trim_end(), DANGER),
        Some(bytes) => {
            let mut ascii = String::new();
            for (i, &b) in bytes.iter().enumerate() {
                put(&format!("{b:02X} "), color(i));
                let visible = b.is_ascii_graphic() || b == b' ';
                ascii.push(if visible { b as char } else { '·' });
            }
            put(&format!(" {ascii}"), MUTED);
        }
    }
    ui.label(job);
}

fn memory_grid(ui: &mut Ui, pages: &[Option<Page>], color: impl Fn(usize, usize) -> Color32) {
    let columns = if ui.available_width() > 620.0 { 3 } else { 2 };
    let rows = pages.len().div_ceil(columns);
    ui.columns(columns, |cols| {
        for (c, ui) in cols.iter_mut().enumerate() {
            ui.spacing_mut().item_spacing.y = 2.0;
            for (page, bytes) in pages.iter().enumerate().skip(c * rows).take(rows) {
                let bytes = bytes.as_ref().map(<[u8; 4]>::as_slice);
                memory_row(ui, page, bytes, 4, |i| color(page, i));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntag::Config;
    use egui_kittest::{Harness, kittest::Queryable};
    use std::time::Duration;

    fn until(h: &mut Harness<App>, ok: impl Fn(&App) -> bool) {
        // Searching for readers can take several seconds.
        for _ in 0..3000 {
            h.step();
            if ok(h.state()) {
                h.run_steps(3);
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out: {:?}", h.state().notice);
    }

    fn shot(h: &mut Harness<App>, name: &str) {
        // Images are saved only on request (a GPU is needed).
        if let Ok(dir) = std::env::var("NTAG_SHOTS") {
            h.render()
                .unwrap()
                .save(format!("{dir}/{name}.png"))
                .unwrap();
        }
    }

    fn click(h: &mut Harness<App>, label: &str) {
        h.get_by_role_and_label(accesskit::Role::Button, label)
            .click();
        h.run_steps(3);
    }

    fn connect<'a>(device: &str) -> Harness<'a, App> {
        let mut h = Harness::builder()
            .with_size(vec2(1180.0, 820.0))
            .with_render_cursor(false)
            .build_ui_state(
                |ui: &mut Ui, app: &mut App| {
                    // The whole window, without the test harness margin.
                    let full = UiBuilder::new().max_rect(ui.ctx().content_rect());
                    app.show(&mut ui.new_child(full));
                },
                // The final context is applied on the first frame.
                App::new(&Context::default(), true, None),
            );
        theme::apply(&h.ctx);
        until(&mut h, |a| !a.scanning);
        h.state_mut().selected = format!("simulated {device}");
        h.run_steps(2);
        click(&mut h, "Connect");
        until(&mut h, |a| {
            a.reader.is_some() || !a.devices.contains(&a.selected)
        });
        h
    }

    fn read(h: &mut Harness<App>) {
        h.state_mut().view = View::Read;
        h.run_steps(2);
        click_last(h, "Read tag");
        until(h, |a| a.busy.is_none());
        assert_eq!(h.state().notice.as_ref().unwrap().0, theme::OK);
    }

    fn config(h: &Harness<App>) -> (Config, bool) {
        match &h.state().info.as_ref().unwrap().details {
            Details::Ntag(n) => (n.config.unwrap(), n.protected()),
            d => panic!("{d:?}"),
        }
    }

    /// Full walk through the GUI on a simulated NTAG215.
    #[test]
    fn full_flow() {
        let mut h = connect("NTAG215");
        // Without a tag read there are no options to show.
        click(&mut h, "Configure");
        assert!(h.query_by_label("Read a tag first").is_some());
        read(&mut h);

        click(&mut h, "Configure");
        assert!(h.query_by_label("Password protection").is_some());
        assert!(
            h.query_by_label("Keys and access rights of a sector")
                .is_none()
        );
        assert!(h.query_by_label("Dynamic message").is_none());
        h.state_mut().ntag.url = "https://example.com/t?id=".into();
        h.run_steps(2);
        click(&mut h, "UID + counter");
        assert_eq!(h.state().ntag.url, "https://example.com/t?id={UID}x{CNT}");
        h.state_mut().ntag.protect = true;
        h.run_steps(2);
        click(&mut h, "Generate");
        let pwd = h.state().ntag.pwd.clone();
        shot(&mut h, "ntag-configure");
        click(&mut h, "Program tag");
        shot(&mut h, "confirm");
        click(&mut h, "Program");
        until(&mut h, |a| a.busy.is_none());
        shot(&mut h, "ntag-read");
        h.get_by_label("Show all 135 pages").scroll_to_me();
        h.run_steps(30);
        h.get_by_label("Show all 135 pages").click();
        h.run_steps(30);
        h.get_by_label("User data").scroll_to_me();
        h.run_steps(30);
        shot(&mut h, "ntag-memory");

        let info = h.state().info.clone().unwrap();
        let url = crate::ndef::first_url(&info.records).unwrap();
        assert!(url.starts_with("https://example.com/t?id=04A1B2C3D4E5F6x0000"));
        // The original template is rebuilt from the tag.
        h.state_mut().ntag = Default::default();
        h.get_by_label("Edit in “Configure”").scroll_to_me();
        h.run_steps(30);
        h.get_by_label("Edit in “Configure”").click();
        h.run_steps(3);
        assert_eq!(h.state().ntag.url, "https://example.com/t?id={UID}x{CNT}");

        // Reset: refused without the password, successful with the right one.
        assert!(config(&h).1);
        assert_eq!(h.state().current_pwd, pwd);
        h.state_mut().current_pwd.clear();
        h.state_mut().view = View::Reset;
        h.run_steps(2);
        click(&mut h, "Reset tag");
        click_last(&mut h, "Reset");
        until(&mut h, |a| a.busy.is_none());
        assert_eq!(h.state().notice.as_ref().unwrap().0, DANGER);
        h.state_mut().current_pwd = pwd.clone();
        click(&mut h, "Reset tag");
        click_last(&mut h, "Reset");
        until(&mut h, |a| a.busy.is_none());
        assert_eq!(config(&h).0, Config::default());

        // The log holds the read and the two successful writes, without
        // passwords.
        click(&mut h, "Log");
        let log = &h.state().log;
        assert_eq!(log.entries.len(), 3);
        let text = String::from_utf8(log.to_csv(true).unwrap()).unwrap();
        assert!(text.contains("Read,NTAG215,04A1B2C3D4E5F6,,"));
        assert!(
            text.contains("Program,NTAG215,04A1B2C3D4E5F6,https://example.com/t?id={UID}x{CNT}")
        );
        assert!(text.contains("Reset,NTAG215,04A1B2C3D4E5F6,,,"));
        assert!(!text.contains(&pwd));
    }

    #[test]
    fn classic_flow() {
        let mut h = connect("MIFARE Classic 1K");
        read(&mut h);
        click(&mut h, "Configure");
        assert!(h.query_by_label("Password protection").is_none());
        h.state_mut().classic.url = "https://example.com/classic".into();
        h.run_steps(2);
        shot(&mut h, "classic-configure");
        click(&mut h, "Write URL");
        click(&mut h, "Program");
        until(&mut h, |a| a.busy.is_none());
        let info = h.state().info.as_ref().unwrap();
        assert_eq!(
            crate::ndef::first_url(&info.records),
            Some("https://example.com/classic")
        );

        // The new keys are added to those in the sidebar.
        let f = &mut h.state_mut().classic;
        (f.sector, f.key_a, f.key_b) = (5, "010203040506".into(), "A1A2A3A4A5A6".into());
        f.preset = crate::classic::Preset::WriteB;
        h.state_mut().view = View::Program;
        h.run_steps(2);
        click(&mut h, "Change keys");
        click(&mut h, "Program");
        until(&mut h, |a| a.busy.is_none());
        assert_eq!(h.state().current_pwd, "010203040506, A1A2A3A4A5A6");
        shot(&mut h, "classic-read");

        h.state_mut().view = View::Reset;
        h.run_steps(2);
        click(&mut h, "Reset tag");
        click_last(&mut h, "Reset");
        until(&mut h, |a| a.busy.is_none());
        let Details::Classic(c) = &h.state().info.as_ref().unwrap().details else {
            panic!()
        };
        assert!(c.factory_keys());
        assert_eq!(h.state().log.entries.len(), 4);
    }

    #[test]
    fn desfire_flow() {
        let mut h = connect("MIFARE DESFire EV1");
        read(&mut h);
        click(&mut h, "Configure");
        let url = "https://example.com/desfire";
        h.state_mut().desfire.url = url.into();
        h.run_steps(2);
        h.get_by_label("Write only with a key").click();
        h.run_steps(3);
        h.get_all_by_label("Generate").next().unwrap().click();
        h.run_steps(3);
        shot(&mut h, "desfire-configure");
        click(&mut h, "Program tag");
        click(&mut h, "Program");
        until(&mut h, |a| a.busy.is_none());
        assert_eq!(h.state().current_pwd.len(), 32);
        let info = h.state().info.as_ref().unwrap();
        assert_eq!(crate::ndef::first_url(&info.records), Some(url));
        assert!(h.query_by_label("NDEF write protected").is_some());

        click(&mut h, "Configure");
        h.get_all_by_label("Generate").last().unwrap().click();
        h.run_steps(3);
        click(&mut h, "Change key");
        click(&mut h, "Program");
        until(&mut h, |a| a.busy.is_none());
        assert_eq!(h.state().current_pwd.len(), 66);
        assert!(h.query_by_label("Authenticated").is_some());
        shot(&mut h, "desfire-read");

        click(&mut h, "Reset");
        click(&mut h, "Reset tag");
        click_last(&mut h, "Reset");
        until(&mut h, |a| a.busy.is_none());
        assert!(h.query_by_label("Factory master key").is_some());
        assert_eq!(h.state().log.entries.len(), 4);
    }

    #[test]
    fn dna_flow() {
        let mut h = connect("NTAG424 DNA");
        read(&mut h);
        click(&mut h, "Configure");
        h.state_mut().dna.url.template = "https://example.com/v?e=".into();
        h.run_steps(2);
        click(&mut h, "Encrypted UID and counter");
        h.state_mut().dna.url.template += "&c=";
        h.run_steps(2);
        // Without a cursor the placeholder goes at the end.
        click(&mut h, "CMAC");
        let template = "https://example.com/v?e={PICC}&c={CMAC}";
        assert_eq!(h.state().dna.url.template, template);
        shot(&mut h, "dna-configure");
        click(&mut h, "Program tag");
        click(&mut h, "Program");
        until(&mut h, |a| a.busy.is_none());
        assert!(h.query_by_label("Valid CMAC").is_some());
        h.get_by_label("Valid CMAC").scroll_to_me();
        h.run_steps(30);
        shot(&mut h, "dna-read");

        click(&mut h, "Configure");
        click(&mut h, "Generate");
        click(&mut h, "Change key");
        click(&mut h, "Program");
        until(&mut h, |a| a.busy.is_none());
        assert_eq!(h.state().current_pwd.len(), 32);
        read(&mut h);

        // With the option on, passwords end up in the log.
        assert!(!h.state().log.has_secrets());
        click(&mut h, "Log");
        h.get_by_label("Also save passwords and keys").click();
        h.run_steps(3);
        read(&mut h);
        let key = format!("key 0: {}", h.state().current_pwd);
        assert_eq!(h.state().log.entries.last().unwrap().password(), key);
        click(&mut h, "Log");
        click(&mut h, "Export CSV");
        shot(&mut h, "log-export");
        click(&mut h, "Cancel");
        assert!(h.state().export.is_none());

        // Log with tags of different types, for the documentation.
        click(&mut h, "Disconnect");
        until(&mut h, |a| a.reader.is_none());
        for device in ["MIFARE Classic 4K", "NTAG213"] {
            h.state_mut().current_pwd.clear();
            h.state_mut().selected = format!("simulated {device}");
            h.run_steps(2);
            click(&mut h, "Connect");
            until(&mut h, |a| a.reader.is_some());
            read(&mut h);
            click(&mut h, "Disconnect");
            until(&mut h, |a| a.reader.is_none());
        }
        click(&mut h, "Log");
        shot(&mut h, "log");
        assert_eq!(h.state().log.entries.len(), 7);
        assert!(
            h.state()
                .log
                .entries
                .iter()
                .all(|e| !e.dump().is_empty() || e.kind() == "NTAG424 DNA")
        );

        h.get_by_label("Also save passwords and keys").click();
        h.run_steps(3);
        click(&mut h, "Remove saved ones");
        assert!(!h.state().log.has_secrets());

        click(&mut h, "Clear log");
        shot(&mut h, "log-clear");
        click(&mut h, "Cancel");
        assert_eq!(h.state().log.entries.len(), 7);
        click(&mut h, "Clear log");
        click(&mut h, "Reads only (5)");
        assert_eq!(h.state().log.entries.len(), 2);
        click(&mut h, "Clear log");
        click(&mut h, "Everything (2)");
        assert!(h.state().log.entries.is_empty());
    }

    /// If the reader is unplugged the app closes it, goes back to disconnected
    /// and allows a new search.
    #[test]
    fn unplugged_reader_is_released() {
        let mut h = connect("unplugged");
        until(&mut h, |a| a.reader.is_none());
        assert_eq!(h.state().notice.as_ref().unwrap().0, WARN);
        click(&mut h, "Search");
        until(&mut h, |a| !a.scanning);
        assert!(!h.state().devices.is_empty());
    }

    #[test]
    fn tokens_are_never_nested() {
        let mut u = "https://a.it/{PICC}".to_string();
        insert_token(&mut u, "{CMAC}", Some(15));
        assert_eq!(u, "https://a.it/{PICC}{CMAC}");
        insert_token(&mut u, "x", Some(13));
        assert_eq!(u, "https://a.it/x{PICC}{CMAC}");
    }

    /// The button in the confirmation dialog has the same name as the menu
    /// entry: the dialog is drawn last.
    fn click_last(h: &mut Harness<App>, label: &str) {
        h.get_all_by_label(label).last().unwrap().click();
        h.run_steps(3);
    }
}
