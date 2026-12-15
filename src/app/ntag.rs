//! NTAG213/215/216: configuration read and programming form.

use super::{Confirm, dump_text, hex_field, memory_grid, originality_pill, url_editor};
use crate::ndef::{self, Record, TOKEN_BOTH, TOKEN_CNT, TOKEN_UID};
use crate::ntag::*;
use crate::tag::{Job, NtagInfo, Plan};
use crate::theme::{self, *};
use eframe::egui::*;

/// Content of the programming form: describes the final state of the tag.
pub struct Form {
    pub url: String,
    counter: bool,
    counter_protected: bool,
    pub protect: bool,
    protect_read: bool,
    pub pwd: String,
    pack: String,
    auth0: u8,
    auth_limit: u8,
    strong_modulation: bool,
    config_lock: bool,
    lock_memory: bool,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            url: "https://".into(),
            counter: false,
            counter_protected: false,
            protect: false,
            protect_read: false,
            pwd: String::new(),
            pack: "0000".into(),
            auth0: USER_FIRST,
            auth_limit: 0,
            strong_modulation: true,
            config_lock: false,
            lock_memory: false,
        }
    }
}

impl Form {
    fn uses_password(&self) -> bool {
        self.protect || (self.counter && self.counter_protected)
    }

    fn plan(&self, model: Model) -> Result<Plan, String> {
        let msg = ndef::build_url(&self.url, model.ndef_bytes())?;
        let counter = self.counter || msg.mirror.has_counter();
        let counter_protected = counter && self.counter_protected;
        let mut plan = Plan {
            data: msg.data,
            wipe: false,
            lock_memory: self.lock_memory,
            ..Plan::factory(model)
        };
        plan.config = Config {
            mirror: msg.mirror,
            mirror_page: msg.mirror_page,
            mirror_byte: msg.mirror_byte,
            strong_modulation: self.strong_modulation,
            auth0: AUTH0_OFF,
            protect_read: false,
            config_lock: self.config_lock,
            counter,
            counter_protected,
            auth_limit: 0,
        };
        if self.protect || counter_protected {
            plan.pwd = parse_hex(&self.pwd).ok_or("The password must have 8 hexadecimal digits")?;
            plan.pack = parse_hex(&self.pack).ok_or("The PACK must have 4 hexadecimal digits")?;
            if plan.pwd == [0xFF; 4] {
                return Err("FFFFFFFF is the factory password: choose another one".into());
            }
            plan.config.auth_limit = self.auth_limit;
        }
        if self.protect {
            plan.config.auth0 = self.auth0.min(model.cfg0());
            plan.config.protect_read = self.protect_read;
        }
        Ok(plan)
    }

    pub fn load(&mut self, info: &NtagInfo, records: &[Record]) {
        let Some(c) = info.config else { return };
        *self = Self {
            url: records
                .iter()
                .find_map(|r| ndef::url_to_template(r, &c))
                .unwrap_or_else(|| "https://".into()),
            counter: c.counter,
            counter_protected: c.counter_protected,
            protect: info.protected(),
            protect_read: c.protect_read,
            auth0: if info.protected() {
                c.auth0.clamp(USER_FIRST, info.model.cfg0())
            } else {
                USER_FIRST
            },
            auth_limit: c.auth_limit,
            strong_modulation: c.strong_modulation,
            config_lock: c.config_lock,
            ..Self::default()
        };
    }
}

pub fn pills(ui: &mut Ui, info: &NtagInfo) {
    originality_pill(ui, info.originality);
    match info.config {
        None => pill(ui, "Read protected", DANGER),
        Some(_) if info.protected() => pill(ui, "Password protected", INFO),
        Some(_) => pill(ui, "No password", MUTED),
    }
    if info.authenticated {
        pill(ui, "Authenticated", theme::OK);
    }
    if info.locked_pages().is_some_and(|n| n > 0) {
        pill(ui, "Locked pages", WARN);
    }
}

pub fn read_cards(ui: &mut Ui, info: &NtagInfo) {
    card(ui, "Configuration", |ui| {
        let Some(c) = info.config else {
            ui.label(RichText::new("Cannot be read without the password.").color(MUTED));
            return;
        };
        let yes = |b: bool| if b { "Yes" } else { "No" }.to_string();
        let left = [
            (
                "Mirror",
                match c.mirror {
                    Mirror::None => c.mirror.label().into(),
                    m => format!(
                        "{} (page {}, byte {})",
                        m.label(),
                        c.mirror_page,
                        c.mirror_byte
                    ),
                },
            ),
            (
                "NFC counter",
                match (c.counter, info.counter) {
                    (false, _) => "Off".into(),
                    (true, Some(n)) => format!("{n} reads"),
                    (true, None) => "On, protected".into(),
                },
            ),
            ("Password-protected counter", yes(c.counter_protected)),
            ("Strong modulation", yes(c.strong_modulation)),
        ];
        let right = [
            (
                "Protection",
                match (info.protected(), c.protect_read) {
                    (false, _) => "Off".into(),
                    (_, false) => format!("Write, from page {}", c.auth0),
                    (_, true) => format!("Read and write, from page {}", c.auth0),
                },
            ),
            (
                "Wrong attempts allowed",
                match c.auth_limit {
                    0 => "Unlimited".into(),
                    n => n.to_string(),
                },
            ),
            ("Configuration locked", yes(c.config_lock)),
            (
                "Locked pages",
                info.locked_pages().map_or("Not readable".into(), |n| {
                    format!("{n} of {}", info.model.user_pages())
                }),
            ),
        ];
        ui.columns(2, |cols| {
            for (ui, rows) in cols.iter_mut().zip([left, right]) {
                for (k, v) in rows {
                    ui.label(muted(k));
                    ui.label(v);
                    ui.add_space(2.0);
                }
            }
        });
    });

    card(ui, "Memory", |ui| {
        let title = format!("Show all {} pages", info.model.pages());
        CollapsingHeader::new(title).show(ui, |ui| {
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(dump_text(&info.pages));
            }
            ui.horizontal_wrapped(|ui| {
                for (name, color) in [
                    ("System", WARN),
                    ("User data", TEXT),
                    ("Mirror", ACCENT),
                    ("Configuration", INFO),
                ] {
                    theme::dot(ui, color);
                    ui.label(name);
                }
            });
            ui.add_space(4.0);
            let mirror = info.config.map_or(0..0, |c| c.mirror_range());
            memory_grid(ui, &info.pages, |page, i| match page {
                0..=3 => WARN,
                p if p > info.model.user_last() as usize => INFO,
                _ if mirror.contains(&(page * 4 + i)) => ACCENT,
                _ => TEXT,
            });
        });
    });
}

/// Programming form; returns the operation to confirm.
pub fn program_view(
    ui: &mut Ui,
    f: &mut Form,
    info: &NtagInfo,
    uid: &[u8],
    ready: bool,
) -> Option<Confirm> {
    let model = info.model;
    let plan = f.plan(model);
    let mut confirm = None;
    super::heading(ui, &format!("Configure {}", model.label()), |ui| {
        let button = filled("Program tag", ACCENT);
        if ui
            .add_enabled(ready && plan.is_ok(), button)
            .on_disabled_hover_text("A connected reader and a valid form are needed")
            .clicked()
        {
            confirm = plan.ok().map(|p| confirm_plan(p, &f.url));
        }
    });

    let mirror = ndef::build_url(&f.url, model.ndef_bytes()).map(|m| m.mirror);
    let mirror_counter = mirror.as_ref().is_ok_and(|m| m.has_counter());
    url_card(ui, &mut f.url, info, uid);
    if mirror_counter {
        f.counter = true;
    }
    ui.columns(2, |cols| {
        card(&mut cols[0], "Password protection", |ui| {
            ui.checkbox(&mut f.protect, "Protect the memory");
            ui.add_enabled_ui(f.protect, |ui| {
                ui.radio_value(&mut f.protect_read, false, "Writing only");
                ui.radio_value(&mut f.protect_read, true, "Reading and writing");
                ui.horizontal(|ui| {
                    ui.label("From page");
                    ui.add(DragValue::new(&mut f.auth0).range(USER_FIRST..=model.cfg0()));
                });
            });
            if f.protect && f.protect_read {
                ui.colored_label(WARN, "Phones will not be able to open the URL.");
            }
            ui.separator();
            ui.add_enabled_ui(f.uses_password(), |ui| {
                let l = ui.label(muted("Password (8 hex digits)"));
                ui.horizontal(|ui| {
                    ui.add(hex_field(&mut f.pwd, 110.0)).labelled_by(l.id);
                    if ui.button("Generate").clicked() {
                        let mut b = [0u8; 6];
                        if getrandom::fill(&mut b).is_ok() {
                            f.pwd = hex(&b[..4]);
                            f.pack = hex(&b[4..]);
                        }
                    }
                });
                let l = ui.label(muted("PACK, the tag's reply (4 hex digits)"));
                ui.horizontal(|ui| {
                    ui.add(hex_field(&mut f.pack, 110.0)).labelled_by(l.id);
                });
                ui.horizontal(|ui| {
                    ui.label("Wrong attempts");
                    ui.add(
                        DragValue::new(&mut f.auth_limit)
                            .range(0..=7)
                            .custom_formatter(|n, _| match n as u8 {
                                0 => "unlimited".into(),
                                n => n.to_string(),
                            }),
                    );
                });
            });
        });
        card(&mut cols[1], "NFC counter", |ui| {
            ui.add_enabled(
                !mirror_counter,
                Checkbox::new(&mut f.counter, "Count tag reads"),
            );
            ui.add_enabled(
                f.counter,
                Checkbox::new(&mut f.counter_protected, "Readable only with the password"),
            );
            if mirror_counter && f.counter_protected {
                ui.colored_label(
                    WARN,
                    "Without the password the counter will not appear in the URL: phones will see zeros.",
                );
            }
            ui.label(muted(
                "Increases by one on the first read after each power-up. It cannot be reset.",
            ));
        });
        card(&mut cols[1], "Advanced options", |ui| {
            ui.checkbox(&mut f.strong_modulation, "Strong modulation (recommended)");
            ui.checkbox(
                &mut f.config_lock,
                "Lock the configuration forever",
            );
            ui.checkbox(&mut f.lock_memory, "Make the data read-only forever");
            if f.config_lock || f.lock_memory {
                ui.colored_label(DANGER, "Permanent locks cannot be undone.");
            }
        });
    });
    confirm
}

fn url_card(ui: &mut Ui, url: &mut String, info: &NtagInfo, uid: &[u8]) {
    let model = info.model;
    card(ui, "Address", |ui| {
        let tokens = [
            ("UID", TOKEN_UID),
            ("Counter", TOKEN_CNT),
            ("UID + counter", TOKEN_BOTH),
        ];
        url_editor(ui, url, &tokens, true);
        match ndef::build_url(url, model.ndef_bytes()) {
            Err(_) if matches!(url.trim(), "" | "https://") => {
                ui.label(muted("Enter the address to store on the tag."));
            }
            Err(e) => {
                ui.colored_label(DANGER, e);
            }
            Ok(m) => {
                let token = match m.mirror {
                    Mirror::None => "",
                    Mirror::Uid => TOKEN_UID,
                    Mirror::Counter => TOKEN_CNT,
                    Mirror::UidCounter => TOKEN_BOTH,
                };
                let count = info.counter.unwrap_or(0) + 1;
                if !token.is_empty() {
                    ui.label(muted("Example of what a phone will read"));
                    let text = ndef::mirror_text(m.mirror, uid, count);
                    ui.add(
                        Label::new(
                            RichText::new(url.trim().replace(token, &text))
                                .monospace()
                                .color(ACCENT),
                        )
                        .wrap(),
                    );
                }
                let mut note = format!("{} of {} bytes", m.data.len(), model.ndef_bytes());
                if m.mirror != Mirror::None {
                    note += &format!(
                        " · mirror {} at page {}, byte {}",
                        m.mirror.label(),
                        m.mirror_page,
                        m.mirror_byte
                    );
                }
                ui.label(muted(note));
            }
        }
    });
}

/// Summary to confirm before writing.
fn confirm_plan(plan: Plan, url: &str) -> Confirm {
    let c = plan.config;
    let protected = c.protected(plan.model);
    let uses_pwd = protected || c.counter_protected;
    let mut out = Confirm::new("Program the tag?", "Program", Job::Ntag(plan.clone()));
    out.template = Some(url.into());
    let text = "The current content of the tag will be overwritten.";
    out.notes.push((WARN, text.into()));
    out.creds_after = Some(if uses_pwd {
        hex(&plan.pwd)
    } else {
        String::new()
    });
    if uses_pwd {
        let note = if protected {
            "Write down the password: without it you can no longer modify the tag."
        } else {
            "Write down the password: it is needed to read the counter."
        };
        out.notes.push((INFO, note.into()));
        out.secrets.push(("Password", hex(&plan.pwd)));
    }
    if c.auth_limit > 0 {
        out.notes.push((
            WARN,
            format!(
                "After {} wrong attempts the tag will reject every password forever.",
                c.auth_limit
            ),
        ));
    }
    if plan.lock_memory {
        out.permanent
            .push("The data will become read-only forever.");
    }
    if c.config_lock {
        out.permanent
            .push("Mirror, counter and protection can no longer be changed.");
    }
    out
}

pub fn confirm_reset(model: Model) -> Confirm {
    let mut out = Confirm::reset(Job::Ntag(Plan::factory(model)));
    out.creds_after = Some(String::new());
    out
}
