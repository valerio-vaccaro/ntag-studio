//! NTAG424 DNA: files, keys and dynamic messages.

use super::{Confirm, heading, hex_field, originality_pill, random_hex, row, url_editor};
use crate::crypto::Key;
use crate::dna::{
    self, DnaInfo, DnaOp, DnaUrl, FACTORY_KEY, FILE_NAMES, KEYS, TOKEN_CMAC, TOKEN_CNT, TOKEN_PICC,
    TOKEN_UID, access_label,
};
use crate::ndef::Record;
use crate::ntag::{hex, parse_hex};
use crate::tag::Job;
use crate::theme::{self, *};
use eframe::egui::*;

pub struct Form {
    pub url: DnaUrl,
    key_number: u8,
    old_key: String,
    new_key: String,
    /// Keys for verifying the message read; empty = factory.
    check_meta: String,
    check_file: String,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            url: DnaUrl {
                template: "https://".into(),
                meta_key: 1,
                file_key: 2,
                protect: true,
            },
            key_number: 0,
            old_key: String::new(),
            new_key: String::new(),
            check_meta: String::new(),
            check_file: String::new(),
        }
    }
}

impl Form {
    pub fn load(&mut self, info: &DnaInfo, records: &[Record]) {
        let settings = info.ndef_settings();
        if let Some(u) = settings.and_then(|s| DnaUrl::from_tag(records, s)) {
            self.url = u;
        }
    }

    fn key_op(&self) -> Result<DnaOp, String> {
        let new = parse_hex(&self.new_key).ok_or("The new key must have 32 hex digits")?;
        let old = if self.key_number == 0 {
            FACTORY_KEY
        } else {
            or_factory(&self.old_key)?
        };
        Ok(DnaOp::ChangeKey {
            number: self.key_number,
            old,
            new,
        })
    }
}

fn or_factory(text: &str) -> Result<Key, String> {
    if text.trim().is_empty() {
        return Ok(FACTORY_KEY);
    }
    parse_hex(text).ok_or_else(|| "The key must have 32 hex digits".into())
}

pub fn pills(ui: &mut Ui, d: &DnaInfo) {
    originality_pill(ui, d.originality);
    if d.tag_tamper {
        pill(ui, "TagTamper", INFO);
    }
    match d.ndef_settings().map(|s| s.sdm.is_some()) {
        Some(true) => pill(ui, "Dynamic messages on", INFO),
        Some(false) => pill(ui, "Dynamic messages off", MUTED),
        None => {}
    }
    if d.authenticated {
        pill(ui, "Authenticated", theme::OK);
    }
}

pub fn read_cards(ui: &mut Ui, f: &mut Form, d: &DnaInfo) {
    card(ui, "Configuration", |ui| {
        let Some(s) = d.ndef_settings() else {
            ui.label(RichText::new("Settings cannot be read.").color(MUTED));
            return;
        };
        ui.columns(2, |cols| {
            let ui = &mut cols[0];
            let key = |k: u8| format!("key {k}");
            if let Some(m) = &s.sdm {
                let at = |o: Option<usize>| o.map_or("no".into(), |o| format!("at byte {o}"));
                if m.picc.is_some() {
                    let text = format!("{}, {}", key(m.meta_key), at(m.picc));
                    row(ui, "Encrypted UID and counter", text);
                } else {
                    row(ui, "UID in clear text", at(m.uid));
                    row(ui, "Counter in clear text", at(m.counter));
                }
                let mac = match m.mac {
                    Some(_) => format!("{}, {}", key(m.file_key), at(m.mac)),
                    None => "no".into(),
                };
                row(ui, "CMAC", mac);
                if let Some((o, n)) = m.enc {
                    row(ui, "Encrypted data", format!("{n} bytes from byte {o}"));
                }
                if let Some(n) = m.limit {
                    row(ui, "Read limit", n.to_string());
                }
            } else {
                row(ui, "Dynamic messages", "Off");
            }
            let ui = &mut cols[1];
            let versions: Vec<String> = d
                .key_versions
                .iter()
                .map(|v| v.map_or("?".into(), |v| format!("{v:02X}")))
                .collect();
            row(ui, "Versions of keys 0-4", versions.join(" · "));
            row(ui, "Chip", d.version.clone());
        });
        ui.separator();
        Grid::new("files")
            .striped(true)
            .spacing([22.0, 5.0])
            .show(ui, |ui| {
                for t in [
                    "File",
                    "Read",
                    "Write",
                    "Read and write",
                    "Settings",
                    "Communication",
                ] {
                    ui.label(muted(t));
                }
                ui.end_row();
                for (name, file) in FILE_NAMES.iter().zip(&d.files) {
                    ui.label(*name);
                    if let Some(s) = file {
                        for a in [s.read, s.write, s.read_write, s.change] {
                            ui.label(access_label(a));
                        }
                        ui.label(match s.comm {
                            1 => "with MAC",
                            3 => "encrypted",
                            _ => "clear text",
                        });
                    } else {
                        ui.label(muted("not readable"));
                    }
                    ui.end_row();
                }
            });
    });

    let sdm = d.ndef_settings().and_then(|s| s.sdm.as_ref());
    let Some(sdm) = sdm.filter(|s| s.picc.is_some() || s.mac.is_some()) else {
        return;
    };
    card(ui, "Dynamic message check", |ui| {
        ui.label(muted(
            "Checks the last URL read as the server would. Empty field: factory key.",
        ));
        ui.horizontal_wrapped(|ui| {
            for (used, name, number, text) in [
                (sdm.picc, "UID and counter", sdm.meta_key, &mut f.check_meta),
                (sdm.mac, "CMAC", sdm.file_key, &mut f.check_file),
            ] {
                if used.is_some() {
                    ui.vertical(|ui| {
                        let l = ui.label(muted(format!("Key {number} ({name})")));
                        ui.add(hex_field(text, 290.0)).labelled_by(l.id);
                    });
                }
            }
        });
        let result = or_factory(&f.check_meta)
            .and_then(|meta| Ok((meta, or_factory(&f.check_file)?)))
            .and_then(|(meta, file)| dna::check_sun(&d.message, sdm, &meta, &file));
        match result {
            Err(e) => {
                ui.colored_label(WARN, e);
            }
            Ok(sun) => {
                ui.horizontal_wrapped(|ui| {
                    match sun.authentic {
                        Some(true) => pill(ui, "Valid CMAC", theme::OK),
                        Some(false) => pill(ui, "Invalid CMAC", DANGER),
                        None => pill(ui, "No CMAC", WARN),
                    }
                    ui.monospace(format!("UID {} · read {}", hex(&sun.uid), sun.counter));
                });
            }
        }
    });
}

fn key_combo(ui: &mut Ui, label: &str, value: &mut u8) {
    ui.horizontal(|ui| {
        let l = ui.label(label);
        ComboBox::from_id_salt(label)
            .selected_text(format!("Key {value}"))
            .show_ui(ui, |ui| {
                for k in 0..KEYS as u8 {
                    ui.selectable_value(value, k, format!("Key {k}"));
                }
            })
            .response
            .labelled_by(l.id);
    });
}

pub fn program_view(ui: &mut Ui, f: &mut Form, ready: bool) -> Option<Confirm> {
    let mut confirm = None;
    let message = f.url.build();
    heading(ui, "Configure NTAG424 DNA", |ui| {
        if ui
            .add_enabled(ready && message.is_ok(), filled("Program tag", ACCENT))
            .on_disabled_hover_text("A connected reader and a valid form are needed")
            .clicked()
        {
            let job = Job::Dna(DnaOp::Url(f.url.clone()));
            let mut c = Confirm::new("Program the tag?", "Program", job);
            c.template = Some(f.url.template.clone());
            let text = "The current content of the tag will be overwritten.";
            c.notes.push((WARN, text.into()));
            confirm = Some(c);
        }
    });

    card(ui, "Address", |ui| {
        let tokens = [
            ("Encrypted UID and counter", TOKEN_PICC),
            ("CMAC", TOKEN_CMAC),
            ("UID in clear text", TOKEN_UID),
            ("Counter in clear text", TOKEN_CNT),
        ];
        url_editor(ui, &mut f.url.template, &tokens, false);
        match &message {
            Err(_) if matches!(f.url.template.trim(), "" | "https://") => {
                ui.label(muted("Enter the address to store on the tag."));
            }
            Err(e) => {
                ui.colored_label(DANGER, e);
            }
            Ok(m) => {
                let size = format!("{} of {} bytes", m.data.len(), dna::NDEF_FILE);
                ui.label(muted(size));
            }
        }
        ui.label(muted(
            "On every read the chip inserts new values: the CMAC lets the server recognise the genuine tag.",
        ));
    });

    ui.columns(2, |cols| {
        card(&mut cols[0], "Dynamic message", |ui| {
            let picc = f.url.template.contains(TOKEN_PICC);
            let mac = f.url.template.contains(TOKEN_CMAC);
            ui.add_enabled_ui(picc, |ui| {
                key_combo(ui, "Encrypt UID and counter with", &mut f.url.meta_key);
            });
            ui.add_enabled_ui(mac, |ui| {
                key_combo(ui, "Compute the CMAC with", &mut f.url.file_key);
            });
            if picc || mac {
                ui.colored_label(
                    WARN,
                    "With the factory keys anyone can forge messages: change them.",
                );
            }
            ui.checkbox(&mut f.url.protect, "Write only with key 0");
        });
        card(&mut cols[1], "Change a key", |ui| {
            key_combo(ui, "Key to change", &mut f.key_number);
            if f.key_number == 0 {
                ui.label(muted(
                    "The current key 0 is the one entered in the sidebar.",
                ));
            } else {
                let l = ui.label(muted("Current value (empty: factory key)"));
                ui.add(hex_field(&mut f.old_key, f32::INFINITY))
                    .labelled_by(l.id);
            }
            let l = ui.label(muted("New key (32 hex digits)"));
            ui.add(hex_field(&mut f.new_key, f32::INFINITY))
                .labelled_by(l.id);
            ui.horizontal(|ui| {
                if ui.button("Generate").clicked()
                    && let Some(k) = random_hex::<16>()
                {
                    f.new_key = k;
                }
                let op = f.key_op();
                if ui
                    .add_enabled(ready && op.is_ok(), filled("Change key", ACCENT))
                    .on_disabled_hover_text("A connected reader and valid keys are needed")
                    .clicked()
                {
                    confirm = op.ok().map(confirm_key);
                }
            });
        });
    });
    confirm
}

fn confirm_key(op: DnaOp) -> Confirm {
    let mut c = Confirm::new("Change the key?", "Program", Job::Dna(op.clone()));
    c.operation = "Key change";
    if let DnaOp::ChangeKey { number, new, .. } = op {
        let mut note =
            format!("Write down the new key {number}: it cannot be read back from the tag.");
        if number == 0 {
            note += " Without key 0 the tag can no longer be configured.";
            c.creds_after = Some(hex(&new));
        }
        c.notes.push((INFO, note));
        c.secrets.push(("New key", hex(&new)));
    }
    c
}

pub fn confirm_reset() -> Confirm {
    let mut out = Confirm::reset(Job::Dna(DnaOp::Reset));
    out.creds_after = Some(String::new());
    out
}
