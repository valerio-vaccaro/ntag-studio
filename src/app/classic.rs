//! MIFARE Classic: sectors read and write operations.

use super::{Confirm, add_keys, heading, hex_field, memory_row, random_hex, url_editor};
use crate::classic::{self, ClassicInfo, ClassicOp, FACTORY_KEY, Preset, Size};
use crate::ndef::{self, Record};
use crate::ntag::{hex, parse_hex};
use crate::tag::Job;
use crate::theme::{self, *};
use eframe::egui::*;

pub struct Form {
    pub url: String,
    url_key: String,
    protect: bool,
    block: usize,
    data: String,
    pub sector: usize,
    pub key_a: String,
    pub key_b: String,
    pub preset: Preset,
}

impl Default for Form {
    fn default() -> Self {
        let factory = hex(&FACTORY_KEY);
        Self {
            url: "https://".into(),
            url_key: factory.clone(),
            protect: false,
            block: 4,
            data: "00".repeat(16),
            sector: 1,
            key_a: factory.clone(),
            key_b: factory,
            preset: Preset::default(),
        }
    }
}

impl Form {
    pub fn load(&mut self, records: &[Record]) {
        if let Some(u) = ndef::first_url(records) {
            self.url = u.into();
        }
    }

    fn url_op(&self) -> Result<ClassicOp, String> {
        Ok(ClassicOp::Url {
            url: self.url.clone(),
            key_b: key(&self.url_key, "B")?,
            protect: self.protect,
        })
    }

    fn block_op(&self) -> Result<ClassicOp, String> {
        Ok(ClassicOp::Block {
            block: self.block,
            data: parse_hex(&self.data).ok_or("32 hexadecimal digits are needed")?,
        })
    }

    fn keys_op(&self) -> Result<ClassicOp, String> {
        Ok(ClassicOp::Keys {
            sector: self.sector,
            key_a: key(&self.key_a, "A")?,
            key_b: key(&self.key_b, "B")?,
            preset: self.preset,
        })
    }
}

fn key(text: &str, name: &str) -> Result<classic::Key, String> {
    parse_hex(text).ok_or_else(|| format!("Key {name} must have 12 hexadecimal digits"))
}

pub fn pills(ui: &mut Ui, c: &ClassicInfo) {
    let (open, all) = (c.open_sectors(), c.sectors.len());
    let color = if open == all { theme::OK } else { WARN };
    pill(ui, &format!("{open} of {all} sectors open"), color);
    if c.factory_keys() {
        pill(ui, "Factory keys", MUTED);
    }
    if !c.ndef_sectors().is_empty() {
        pill(ui, "NDEF formatted", INFO);
    }
}

pub fn read_cards(ui: &mut Ui, c: &ClassicInfo) {
    card(ui, "Sectors", |ui| {
        let show = |k: Option<classic::Key>| k.map_or("unknown".into(), |k| hex(&k));
        Grid::new("sectors")
            .striped(true)
            .num_columns(6)
            .spacing([22.0, 5.0])
            .show(ui, |ui| {
                for t in [
                    "Sector",
                    "Key A",
                    "Key B",
                    "Data: read",
                    "Data: write",
                    "Change keys",
                ] {
                    ui.label(muted(t));
                }
                ui.end_row();
                for (i, s) in c.sectors.iter().enumerate() {
                    ui.label(i.to_string());
                    ui.monospace(show(s.key_a));
                    ui.monospace(show(s.key_b));
                    if let Some(a) = s.access {
                        let data = classic::blocks(i);
                        let data = data.start..data.end - 1;
                        // The blocks of a sector usually share the same
                        // permissions.
                        let same = |f: &dyn Fn(usize) -> &'static str| {
                            let mut all: Vec<_> = data.clone().map(f).collect();
                            all.dedup();
                            all.join(", ")
                        };
                        ui.label(same(&|b| a.read(i, b).label()));
                        ui.label(same(&|b| a.write(i, b).label()));
                        ui.label(a.write_trailer().label());
                    } else {
                        for _ in 0..3 {
                            ui.label(muted("–"));
                        }
                    }
                    ui.end_row();
                }
            });
    });
    card(ui, "Memory", |ui| {
        let title = format!("Show all {} blocks", c.size.blocks());
        CollapsingHeader::new(title).show(ui, |ui| {
            if ui.button("Copy").clicked() {
                let text = c.sectors.iter().flat_map(|s| &s.blocks).enumerate();
                let text = text.map(|(i, b)| match b {
                    Some(b) => format!("{i:02X}: {}\n", hex(b)),
                    None => format!("{i:02X}: {}\n", "-".repeat(32)),
                });
                ui.ctx().copy_text(text.collect());
            }
            ui.horizontal_wrapped(|ui| {
                for (name, color) in [
                    ("Manufacturer", WARN),
                    ("Data", TEXT),
                    ("Keys", ACCENT),
                    ("Access", INFO),
                ] {
                    theme::dot(ui, color);
                    ui.label(name);
                }
            });
            ui.spacing_mut().item_spacing.y = 2.0;
            for (s, sector) in c.sectors.iter().enumerate() {
                ui.add_space(4.0);
                for (n, b) in classic::blocks(s).zip(&sector.blocks) {
                    let bytes = b.as_ref().map(<[u8; 16]>::as_slice);
                    memory_row(ui, n, bytes, 16, |i| match i {
                        _ if n == 0 => WARN,
                        6..=9 if classic::is_trailer(n) => INFO,
                        _ if classic::is_trailer(n) => ACCENT,
                        _ => TEXT,
                    });
                }
            }
        });
    });
}

/// Button for an operation, with the error that prevents it.
fn submit(
    ui: &mut Ui,
    size: Size,
    op: Result<ClassicOp, String>,
    label: &str,
    ready: bool,
) -> Option<ClassicOp> {
    let op = op.and_then(|op| op.check(size).map(|_| op));
    if let Err(e) = &op {
        ui.colored_label(DANGER, e);
    }
    let clicked = ui
        .horizontal(|ui| {
            ui.add_enabled(ready && op.is_ok(), filled(label, ACCENT))
                .on_disabled_hover_text("A connected reader and valid data are needed")
                .clicked()
        })
        .inner;
    op.ok().filter(|_| clicked)
}

fn key_field(ui: &mut Ui, label: &str, text: &mut String) {
    let l = ui.label(muted(label));
    ui.horizontal(|ui| {
        ui.add(hex_field(text, 130.0)).labelled_by(l.id);
        if ui.button("Generate").clicked()
            && let Some(k) = random_hex::<6>()
        {
            *text = k;
        }
    });
}

pub fn program_view(
    ui: &mut Ui,
    f: &mut Form,
    size: Size,
    creds: &str,
    ready: bool,
) -> Option<Confirm> {
    heading(ui, &format!("Configure {}", size.label()), |_| {});
    let mut op = None;

    card(ui, "URL (NDEF)", |ui| {
        url_editor(ui, &mut f.url, &[], false);
        ui.checkbox(&mut f.protect, "Write only with key B");
        key_field(
            ui,
            "Key B of the NDEF sectors (12 hex digits)",
            &mut f.url_key,
        );
        if f.protect && parse_hex(&f.url_key) == Some(FACTORY_KEY) {
            ui.colored_label(
                WARN,
                "The factory key B is public: choose another one to protect the tag.",
            );
        }
        ui.label(muted(
            "Formats as many sectors as needed. iPhones and phones without an NXP chip cannot read MIFARE Classic.",
        ));
        if matches!(f.url.trim(), "" | "https://") {
            ui.label(muted("Enter the address to store on the tag."));
        } else if let Some(o) = submit(ui, size, f.url_op(), "Write URL", ready) {
            op = Some(o);
        }
    });

    ui.columns(2, |cols| {
        card(&mut cols[0], "Keys and access rights of a sector", |ui| {
            ui.horizontal(|ui| {
                ui.label("Sector");
                ui.add(DragValue::new(&mut f.sector).range(0..=size.sectors() - 1));
            });
            key_field(ui, "New key A (12 hex digits)", &mut f.key_a);
            key_field(ui, "New key B (12 hex digits)", &mut f.key_b);
            for p in Preset::ALL {
                ui.radio_value(&mut f.preset, p, p.label());
            }
            op = op
                .take()
                .or(submit(ui, size, f.keys_op(), "Change keys", ready));
        });
        card(&mut cols[1], "Write a block", |ui| {
            ui.horizontal(|ui| {
                ui.label("Block");
                ui.add(DragValue::new(&mut f.block).range(1..=size.blocks() - 1));
                let sector = classic::sector_of(f.block);
                ui.label(muted(format!("sector {sector}")));
            });
            let l = ui.label(muted("Content (32 hex digits)"));
            ui.add(hex_field(&mut f.data, f32::INFINITY))
                .labelled_by(l.id);
            op = op
                .take()
                .or(submit(ui, size, f.block_op(), "Write block", ready));
        });
    });
    op.map(|op| confirm_op(size, op, creds))
}

fn confirm_op(size: Size, op: ClassicOp, creds: &str) -> Confirm {
    let job = Job::Classic(size, op.clone());
    let mut out = Confirm::new("Program the tag?", "Program", job);
    let note = "Write down the keys: without them the sectors can no longer be changed.";
    match &op {
        ClassicOp::Url { url, key_b, .. } => {
            out.template = Some(url.clone());
            let count = op.check(size).unwrap_or_default();
            out.notes.push((
                WARN,
                format!(
                    "Sectors 0 to {} will be overwritten.",
                    count.saturating_sub(1)
                ),
            ));
            if *key_b != FACTORY_KEY {
                out.notes.push((INFO, note.into()));
                out.secrets.push(("Key B", hex(key_b)));
            }
        }
        ClassicOp::Block { block, .. } => {
            out.operation = "Block write";
            let text = format!("The content of block {block} will be overwritten.");
            out.notes.push((WARN, text));
        }
        ClassicOp::Keys {
            sector,
            key_a,
            key_b,
            ..
        } => {
            out.operation = "Key change";
            out.notes.push((INFO, format!("Sector {sector}. {note}")));
            out.secrets.push(("Key A", hex(key_a)));
            out.secrets.push(("Key B", hex(key_b)));
        }
        ClassicOp::Reset => {}
    }
    // The new keys are added: the other sectors still use their own.
    let new = op.new_keys().into_iter().filter(|k| *k != FACTORY_KEY);
    out.creds_after = Some(add_keys(creds, new.map(|k| hex(&k))));
    out
}

pub fn confirm_reset(size: Size) -> Confirm {
    let mut out = Confirm::reset(Job::Classic(size, ClassicOp::Reset));
    out.creds_after = Some(String::new());
    out
}
