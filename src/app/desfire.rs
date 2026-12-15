//! MIFARE DESFire: applications read and write operations.

use super::{Confirm, add_keys, heading, hex_field, random_hex, row, url_editor};
use crate::crypto::Key;
use crate::desfire::{DesfireInfo, DesfireOp, FILE_SIZE, Master, Version};
use crate::dna::access_label;
use crate::ndef::{self, Record};
use crate::ntag::{hex, parse_hex};
use crate::tag::Job;
use crate::theme::{self, *};
use eframe::egui::*;

pub struct Form {
    pub url: String,
    protect: bool,
    url_key: String,
    master_key: String,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            url: "https://".into(),
            protect: false,
            url_key: String::new(),
            master_key: String::new(),
        }
    }
}

impl Form {
    pub fn load(&mut self, info: &DesfireInfo, records: &[Record]) {
        if let Some(u) = ndef::first_url(records) {
            self.url = u.into();
        }
        self.protect = info.ndef.as_ref().is_some_and(|n| !n.writable);
    }

    fn url_op(&self) -> Result<DesfireOp, String> {
        let op = DesfireOp::Url {
            url: self.url.clone(),
            protect: match self.protect {
                true => Some(key(&self.url_key)?),
                false => None,
            },
        };
        op.check()?;
        Ok(op)
    }
}

fn key(text: &str) -> Result<Key, String> {
    match parse_hex::<16>(text) {
        Some(k) if k == [0; 16] => Err("A key of zeros is public: choose another one".into()),
        Some(k) => Ok(k),
        None => Err("The key must have 32 hex digits".into()),
    }
}

pub fn pills(ui: &mut Ui, d: &DesfireInfo) {
    match d.master {
        Master::Factory => pill(ui, "Factory master key", WARN),
        Master::Known => pill(ui, "Authenticated", theme::OK),
        Master::Unknown if d.version.configurable() => pill(ui, "Unknown master key", INFO),
        Master::Unknown => pill(ui, "Read only", MUTED),
    }
    match &d.ndef {
        Some(n) if n.writable => pill(ui, "NDEF writable by anyone", MUTED),
        Some(_) => pill(ui, "NDEF write protected", INFO),
        None => {}
    }
}

pub fn read_cards(ui: &mut Ui, d: &DesfireInfo) {
    card(ui, "Card", |ui| {
        ui.columns(2, |cols| {
            row(&mut cols[0], "Chip", d.chip.clone());
            let free = d
                .free
                .map_or("not readable".into(), |n| format!("{n} bytes"));
            row(&mut cols[0], "Free memory", free);
            let apps = d.apps.as_ref();
            let apps = apps.map_or("not readable".into(), |a| a.len().to_string());
            row(&mut cols[1], "Applications", apps);
            if let Some(n) = &d.ndef {
                let text = format!("{} of {} bytes", n.message.len() + 2, n.size);
                row(&mut cols[1], "NDEF file", text);
            }
        });
    });
    let Some(apps) = &d.apps else {
        card(ui, "Applications", |ui| {
            let text = "The list requires the card master key: enter it and read again.";
            ui.label(RichText::new(text).color(MUTED));
        });
        return;
    };
    for app in apps {
        card(ui, &format!("Application {}", app.name()), |ui| {
            if let Some(keys) = &app.keys {
                ui.label(muted(format!("Keys: {keys}")));
            }
            let Some(files) = &app.files else {
                let text = "The list of files requires the key of this application.";
                ui.label(RichText::new(text).color(MUTED));
                return;
            };
            if files.is_empty() {
                ui.label(muted("No files"));
                return;
            }
            Grid::new(app.name())
                .striped(true)
                .spacing([20.0, 5.0])
                .show(ui, |ui| {
                    for t in [
                        "File",
                        "Type",
                        "Bytes",
                        "Read",
                        "Write",
                        "Read and write",
                        "Settings",
                        "Communication",
                    ] {
                        ui.label(muted(t));
                    }
                    ui.end_row();
                    for (n, file) in files {
                        ui.label(n.to_string());
                        if let Some(f) = file {
                            ui.label(f.kind_label());
                            ui.label(f.size.to_string());
                            for a in f.rights() {
                                ui.label(access_label(a));
                            }
                            ui.label(match f.comm {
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
    }
}

fn key_field(ui: &mut Ui, label: &str, text: &mut String) {
    let l = ui.label(muted(label));
    ui.add(hex_field(text, f32::INFINITY)).labelled_by(l.id);
    let clicked = ui.horizontal(|ui| ui.button("Generate").clicked()).inner;
    if clicked && let Some(k) = random_hex::<16>() {
        *text = k;
    }
}

pub fn program_view(
    ui: &mut Ui,
    f: &mut Form,
    version: Version,
    creds: &str,
    ready: bool,
) -> Option<Confirm> {
    let mut out = None;
    let op = f.url_op();
    heading(ui, &format!("Configure {}", version.label()), |ui| {
        if ui
            .add_enabled(ready && op.is_ok(), filled("Program tag", ACCENT))
            .on_disabled_hover_text("A connected reader and a valid form are needed")
            .clicked()
        {
            out = op.clone().ok();
        }
    });
    card(ui, "Address", |ui| {
        url_editor(ui, &mut f.url, &[], false);
        if matches!(f.url.trim(), "" | "https://") {
            ui.label(muted("Enter the address to store on the tag."));
        } else {
            let url = DesfireOp::Url {
                url: f.url.clone(),
                protect: None,
            };
            match url.check() {
                Ok(n) => ui.label(muted(format!("{n} of {FILE_SIZE} bytes"))),
                Err(e) => ui.colored_label(DANGER, e),
            };
        }
        ui.label(muted(
            "Creates the NDEF application if it is missing. Other applications are not touched.",
        ));
    });
    ui.columns(2, |cols| {
        card(&mut cols[0], "Write protection", |ui| {
            ui.checkbox(&mut f.protect, "Write only with a key");
            ui.add_enabled_ui(f.protect, |ui| {
                key_field(ui, "NDEF application key (32 hex digits)", &mut f.url_key);
            });
            if f.protect {
                if let Err(e) = key(&f.url_key) {
                    ui.colored_label(DANGER, e);
                }
                ui.colored_label(
                    WARN,
                    "Change the card master key too: with the factory one anyone can erase the card.",
                );
            }
        });
        card(&mut cols[1], "Card master key", |ui| {
            ui.label(muted(
                "Needed to format the card. The current one goes in the sidebar, unless it is the factory key.",
            ));
            key_field(ui, "New AES master key (32 hex digits)", &mut f.master_key);
            let new = key(&f.master_key);
            if let Err(e) = &new
                && !f.master_key.is_empty()
            {
                ui.colored_label(DANGER, e);
            }
            let clicked = ui.horizontal(|ui| {
                ui.add_enabled(ready && new.is_ok(), filled("Change key", ACCENT))
                    .on_disabled_hover_text("A connected reader and a valid key are needed")
                    .clicked()
            });
            if clicked.inner {
                out = new.ok().map(DesfireOp::MasterKey);
            }
        });
    });
    out.map(|op| confirm_op(version, op, creds))
}

fn confirm_op(version: Version, op: DesfireOp, creds: &str) -> Confirm {
    let job = Job::Desfire(version, op.clone());
    let mut out = match &op {
        DesfireOp::MasterKey(_) => Confirm::new("Change the key?", "Program", job),
        _ => Confirm::new("Program the tag?", "Program", job),
    };
    match &op {
        DesfireOp::Url { url, protect } => {
            out.template = Some(url.clone());
            let text = "The current NDEF message will be overwritten.";
            out.notes.push((WARN, text.into()));
            if let Some(k) = protect {
                let text =
                    "Write down the key: without it the NDEF message can no longer be changed.";
                out.notes.push((INFO, text.into()));
                out.secrets.push(("NDEF application key", hex(k)));
            }
        }
        DesfireOp::MasterKey(k) => {
            out.operation = "Key change";
            let text = "Write down the key: without it the card can no longer be formatted.";
            out.notes.push((INFO, text.into()));
            out.secrets.push(("Card master key", hex(k)));
        }
        DesfireOp::Reset => {}
    }
    out.creds_after = Some(add_keys(creds, op.new_key().iter().map(|k| hex(k))));
    out
}

pub fn confirm_reset(version: Version) -> Confirm {
    let mut out = Confirm::reset(Job::Desfire(version, DesfireOp::Reset));
    let text = "All applications on the card will be deleted, including those created by others.";
    out.notes = vec![(DANGER, text.into())];
    out.creds_after = Some(String::new());
    out
}
