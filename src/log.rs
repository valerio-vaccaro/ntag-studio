//! Log of tags read and written, kept on disk in CSV format.

use crate::classic;
use crate::dna::{self, DnaInfo};
use crate::ndef;
use crate::ntag::{Mirror, Page, hex};
use crate::tag::{Details, NtagInfo, TagInfo};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const HEADER: [&str; 13] = [
    "date",
    "operation",
    "type",
    "uid",
    "url_template",
    "url_read",
    "mirror",
    "counter",
    "protection",
    "permanent_locks",
    "reader",
    // Added after the others: earlier logs do not have them.
    "dump",
    "password",
];
const DUMP: usize = 11;
const PASSWORD: usize = 12;
/// Columns of the oldest format.
const OLD_COLUMNS: usize = 11;
/// File whose presence records the choice to save passwords.
const SECRETS_FLAG: &str = "save-passwords";
pub const READ: &str = "Read";

/// A log row. Passwords and keys are present only if requested.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// In the order of [`HEADER`].
    fields: [String; HEADER.len()],
    /// `false` if the row is kept in memory only.
    saved: bool,
}

/// Columns that depend on the tag type.
#[derive(Default)]
struct Summary {
    mirror: String,
    counter: String,
    protection: String,
    locks: String,
}

impl Summary {
    fn new(info: &TagInfo) -> Self {
        match &info.details {
            Details::Ntag(n) => Self::ntag(n),
            Details::Classic(c) => Self {
                protection: match (c.factory_keys(), c.open_sectors()) {
                    (true, _) => String::new(),
                    (_, n) => format!("open sectors: {n} of {}", c.sectors.len()),
                },
                ..Self::default()
            },
            Details::Desfire(d) => Self {
                protection: match &d.ndef {
                    Some(n) if !n.writable => "write".into(),
                    _ => String::new(),
                },
                ..Self::default()
            },
            Details::Dna(d) => Self::dna(d),
            Details::Other { .. } => Self::default(),
        }
    }

    fn ntag(n: &NtagInfo) -> Self {
        let Some(config) = n.config else {
            return Self {
                protection: "read and write".into(),
                ..Self::default()
            };
        };
        let locks = [
            (n.locked_pages() == Some(n.model.user_pages()), "data"),
            (config.config_lock, "configuration"),
        ];
        let locks: Vec<&str> = locks.iter().filter(|l| l.0).map(|l| l.1).collect();
        Self {
            mirror: match config.mirror {
                Mirror::None => String::new(),
                m => m.label().into(),
            },
            counter: n.counter.map(|c| c.to_string()).unwrap_or_default(),
            protection: match (n.protected(), config.protect_read) {
                (false, _) => "",
                (_, false) => "write",
                (_, true) => "read and write",
            }
            .into(),
            locks: locks.join(" + "),
        }
    }

    fn dna(d: &DnaInfo) -> Self {
        let Some(s) = d.ndef_settings() else {
            return Self::default();
        };
        let mirror = s.sdm.as_ref().map(|m| {
            let mut parts = vec![if m.picc.is_some() {
                "encrypted UID + counter"
            } else {
                "UID/counter in clear text"
            }];
            parts.extend(m.mac.map(|_| "CMAC"));
            parts.join(" + ")
        });
        let free = |a, b| a == dna::FREE || b == dna::FREE;
        Self {
            mirror: mirror.unwrap_or_default(),
            protection: match (free(s.write, s.read_write), free(s.read, s.read_write)) {
                (true, _) => "",
                (_, true) => "write",
                (_, false) => "read and write",
            }
            .into(),
            ..Self::default()
        }
    }
}

impl Entry {
    /// `template` is the template of the URL written, if the operation has one.
    /// `secrets` are the passwords and keys to save; `None` to leave them out,
    /// from the dump too.
    pub fn new(
        info: &TagInfo,
        operation: &str,
        template: Option<&str>,
        reader: &str,
        secrets: Option<String>,
    ) -> Self {
        let s = Summary::new(info);
        let fields = [
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            operation.into(),
            info.kind().label().into(),
            hex(&info.target.uid),
            template.unwrap_or_default().trim().into(),
            ndef::first_url(&info.records).unwrap_or_default().into(),
            s.mirror,
            s.counter,
            s.protection,
            s.locks,
            reader.into(),
            dump(info),
            secrets.clone().unwrap_or_default(),
        ];
        let mut out = Self {
            fields,
            saved: false,
        };
        if secrets.is_none() {
            out.redact();
        }
        out
    }

    pub fn date(&self) -> &str {
        &self.fields[0]
    }
    pub fn operation(&self) -> &str {
        &self.fields[1]
    }
    pub fn kind(&self) -> &str {
        &self.fields[2]
    }
    pub fn uid(&self) -> &str {
        &self.fields[3]
    }
    pub fn url(&self) -> &str {
        &self.fields[5]
    }
    pub fn protection(&self) -> &str {
        &self.fields[8]
    }
    /// Memory units (pages, blocks or files) separated by spaces.
    pub fn dump(&self) -> &str {
        &self.fields[DUMP]
    }
    pub fn password(&self) -> &str {
        &self.fields[PASSWORD]
    }

    /// Removes passwords and keys, from MIFARE Classic trailers too.
    fn redact(&mut self) {
        self.fields[PASSWORD].clear();
        if !self.kind().starts_with("MIFARE Classic") {
            return;
        }
        let hidden = |(i, block): (usize, &str)| match (classic::is_trailer(i), block.get(12..20)) {
            (true, Some(access)) => format!("{0}{access}{0}", "-".repeat(12)),
            _ => block.to_owned(),
        };
        let blocks: Vec<String> = self.dump().split(' ').enumerate().map(hidden).collect();
        self.fields[DUMP] = blocks.join(" ");
    }
    pub fn is_read(&self) -> bool {
        self.operation() == READ
    }
}

/// Memory that was read, in hexadecimal: one page (NTAG, Ultralight) or block
/// (MIFARE Classic) per word, or the NDEF message (DESFire, NTAG424
/// DNA).
/// Dashes for the unreadable parts.
fn dump(info: &TagInfo) -> String {
    let pages = |pages: &[Option<Page>]| -> Vec<String> {
        pages
            .iter()
            .map(|p| p.map_or("-".repeat(8), |p| hex(&p)))
            .collect()
    };
    match &info.details {
        Details::Ntag(n) => pages(&n.pages),
        Details::Other { pages: p, .. } => pages(p),
        Details::Dna(d) => vec![hex(&d.message)],
        Details::Desfire(d) => d.ndef.iter().map(|n| hex(&n.message)).collect(),
        Details::Classic(c) => c
            .sectors
            .iter()
            .flat_map(|s| &s.blocks)
            .map(|b| b.map_or("-".repeat(32), |b| hex(&b)))
            .collect(),
    }
    .join(" ")
}

#[derive(Default)]
pub struct Log {
    /// `None`: log kept in memory only.
    path: Option<PathBuf>,
    pub entries: Vec<Entry>,
    /// Also save passwords and keys in new rows.
    save_secrets: bool,
}

/// `$XDG_DATA_HOME/ntag-studio/log.csv`, normally in `~/.local/share`.
pub fn default_path() -> Option<PathBuf> {
    let dir = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| Some(std::env::home_dir()?.join(".local/share")))?;
    Some(dir.join("ntag-studio/log.csv"))
}

impl Log {
    /// Loads the log; an error is only a warning and does not prevent use.
    pub fn load(path: Option<PathBuf>) -> (Self, Option<String>) {
        let mut log = Self {
            path,
            ..Self::default()
        };
        log.save_secrets = log.flag().is_some_and(|f| f.exists());
        let Some(path) = log.path.as_ref().filter(|p| p.exists()) else {
            return (log, None);
        };
        let mut reader = match csv::ReaderBuilder::new().flexible(true).from_path(path) {
            Ok(r) => r,
            Err(e) => return (log, Some(format!("Log cannot be read: {e}"))),
        };
        let header = reader.headers().cloned().unwrap_or_default();
        let old = !header.is_empty() && header != HEADER[..];
        let mut skipped = 0;
        for row in reader.records() {
            let fields: Option<Vec<String>> =
                row.ok().map(|r| r.iter().map(String::from).collect());
            let fields = fields.map(|mut f| {
                if f.len() >= OLD_COLUMNS && f.len() < HEADER.len() {
                    f.resize(HEADER.len(), String::new());
                }
                f
            });
            match fields.and_then(|f| f.try_into().ok()) {
                Some(fields) => log.entries.push(Entry {
                    fields,
                    saved: true,
                }),
                None => skipped += 1,
            }
        }
        // Convert only if nothing is lost.
        if old
            && skipped == 0
            && let Err(e) = log.save()
        {
            return (log, Some(format!("Log not updated: {e}")));
        }
        let warning = (skipped > 0)
            .then(|| format!("Log: {skipped} invalid rows ignored in {}", path.display()));
        (log, warning)
    }

    /// Adds a row; `persist` set to `false` keeps it in memory only.
    pub fn add(&mut self, mut entry: Entry, persist: bool) -> Result<(), String> {
        entry.saved = persist;
        let result = match &self.path {
            Some(path) if persist => {
                append(path, &entry).map_err(|e| format!("the log was not saved to disk: {e}"))
            }
            _ => Ok(()),
        };
        self.entries.push(entry);
        result
    }

    fn flag(&self) -> Option<PathBuf> {
        Some(self.path.as_ref()?.with_file_name(SECRETS_FLAG))
    }

    pub fn save_secrets(&self) -> bool {
        self.save_secrets
    }

    /// Changes the choice for new rows and remembers it for the next start.
    pub fn set_save_secrets(&mut self, on: bool) -> Result<(), String> {
        self.save_secrets = on;
        let Some(flag) = self.flag() else {
            return Ok(());
        };
        let result = if on {
            flag.parent()
                .map_or(Ok(()), fs::create_dir_all)
                .and_then(|()| fs::write(&flag, ""))
        } else if flag.exists() {
            fs::remove_file(&flag)
        } else {
            Ok(())
        };
        result.map_err(|e| format!("choice not remembered: {e}"))
    }

    pub fn has_secrets(&self) -> bool {
        self.entries.iter().any(|e| !e.password().is_empty())
    }

    /// Removes passwords and keys from rows already saved.
    pub fn remove_secrets(&mut self) -> Result<(), String> {
        let old = self.entries.clone();
        self.entries.iter_mut().for_each(Entry::redact);
        let result = self.save();
        if result.is_err() {
            self.entries = old;
        }
        result
    }

    /// Clears the log, or removes only the reads. If the disk reports an error
    /// nothing changes.
    pub fn clear(&mut self, only_reads: bool) -> Result<(), String> {
        let keep = |e: &Entry| only_reads && !e.is_read();
        let (kept, removed) = std::mem::take(&mut self.entries)
            .into_iter()
            .enumerate()
            .partition::<Vec<_>, _>(|(_, e)| keep(e));
        self.entries = kept.iter().map(|(_, e)| e.clone()).collect();
        self.save().inspect_err(|_| {
            let mut all = [kept, removed].concat();
            all.sort_by_key(|(i, _)| *i);
            self.entries = all.into_iter().map(|(_, e)| e).collect();
        })
    }

    /// Rewrites the file. It goes through a temporary file: an interruption does
    /// not leave a half-written log.
    fn save(&self) -> Result<(), String> {
        let Some(path) = self.path.as_ref().filter(|p| p.exists()) else {
            return Ok(());
        };
        let temp = path.with_extension("csv.tmp");
        let data = csv_bytes(self.entries.iter().filter(|e| e.saved))?;
        write_private(&temp, &data)
            .and_then(|()| fs::rename(&temp, path))
            .map_err(|e| e.to_string())
    }

    pub fn to_csv(&self, secrets: bool) -> Result<Vec<u8>, String> {
        let mut entries = self.entries.clone();
        if !secrets {
            entries.iter_mut().for_each(Entry::redact);
        }
        csv_bytes(entries.iter())
    }
}

/// The log may contain passwords: only its owner can read it.
fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

fn restrict(file: &fs::File) -> std::io::Result<()> {
    // `mode` applies only to new files.
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    let mut file = private(options.create(true).write(true).truncate(true)).open(path)?;
    restrict(&file)?;
    file.write_all(data)
}

fn csv_bytes<'a>(entries: impl Iterator<Item = &'a Entry>) -> Result<Vec<u8>, String> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record(HEADER).map_err(|e| e.to_string())?;
    for e in entries {
        w.write_record(&e.fields).map_err(|e| e.to_string())?;
    }
    w.into_inner().map_err(|e| e.to_string())
}

fn append(path: &Path, entry: &Entry) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut options = OpenOptions::new();
    let file = private(options.create(true).append(true)).open(path)?;
    restrict(&file)?;
    let empty = file.metadata()?.len() == 0;
    let mut w = csv::Writer::from_writer(file);
    if empty {
        w.write_record(HEADER)?;
    }
    w.write_record(&entry.fields)?;
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_and_exports() {
        let dir = std::env::temp_dir().join(format!("ntag-studio-test-{}", std::process::id()));
        let path = dir.join("sub/log.csv");
        let mut entry = Entry {
            fields: std::array::from_fn(|i| format!("field {i}")),
            saved: true,
        };
        entry.fields[4] = "https://a.it/?a=1,2&b=\"x\"".into();

        let (mut log, warning) = Log::load(Some(path.clone()));
        assert!(warning.is_none());
        log.add(entry.clone(), true).unwrap();
        log.add(entry.clone(), true).unwrap();
        // Non-persistent rows appear only in the export.
        log.add(entry.clone(), false).unwrap();
        assert_eq!(
            log.to_csv(true)
                .unwrap()
                .iter()
                .filter(|b| **b == b'\n')
                .count(),
            4
        );

        let (loaded, warning) = Log::load(Some(path.clone()));
        assert!(warning.is_none());
        assert_eq!(loaded.entries, [entry.clone(), entry]);
        assert_eq!(loaded.to_csv(true).unwrap(), fs::read(&path).unwrap());

        // A damaged row is reported without losing the others.
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("incomplete,x\n");
        fs::write(&path, text).unwrap();
        let (loaded, warning) = Log::load(Some(path));
        assert_eq!(loaded.entries.len(), 2);
        assert!(warning.is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn converts_and_clears() {
        let dir = std::env::temp_dir().join(format!("ntag-studio-clear-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.csv");
        // Log from the previous version, without the dump.
        let old = HEADER[..OLD_COLUMNS].join(",");
        let row = |op: &str| format!("d,{op},t,u,,,,,,,l");
        fs::write(&path, [old, row(READ), row("Reset"), row(READ)].join("\n")).unwrap();
        let (mut log, warning) = Log::load(Some(path.clone()));
        assert!(warning.is_none());
        assert_eq!(log.entries.len(), 3);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(&HEADER.join(",")));
        assert_eq!(text.lines().count(), 4);

        // In-memory operations never reach the disk, not even on a rewrite.
        let mut sim = log.entries[1].clone();
        sim.fields[3] = "simulated".into();
        log.add(sim, false).unwrap();
        log.clear(true).unwrap();
        assert_eq!(log.entries.len(), 2);
        let (disk, _) = Log::load(Some(path.clone()));
        assert_eq!(disk.entries.len(), 1);
        assert!(!disk.entries[0].is_read());

        log.clear(false).unwrap();
        assert!(log.entries.is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
        log.add(disk.entries[0].clone(), true).unwrap();
        assert_eq!(Log::load(Some(path)).0.entries, disk.entries);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn secrets_are_optional() {
        use crate::classic::{ClassicOp, Preset, Size};
        use crate::sim::SimClassic;
        use crate::tag::{Creds, Job, run};
        let op = ClassicOp::Keys {
            sector: 1,
            key_a: [0xA7; 6],
            key_b: [0xB7; 6],
            preset: Preset::WriteB,
        };
        let job = Job::Classic(Size::K1, op);
        let info = run(&mut SimClassic::new(Size::K1), |s| {
            s.program(&job, &Creds::default())
        })
        .unwrap();
        let hidden = "------------78778869------------";
        let e = Entry::new(&info, "x", None, "l", None);
        assert_eq!(e.dump().split(' ').count(), 64);
        assert!(e.dump().contains(hidden) && e.password().is_empty());
        assert!(!e.dump().contains("A7A7") && !e.dump().contains("FFFFFF"));

        let dir = std::env::temp_dir().join(format!("ntag-studio-secrets-{}", std::process::id()));
        let path = dir.join("log.csv");
        let (mut log, _) = Log::load(Some(path.clone()));
        assert!(!log.save_secrets());
        log.set_save_secrets(true).unwrap();
        let full = Entry::new(&info, "x", None, "l", Some("secret".into()));
        assert!(full.dump().contains("A7A7A7A7A7A778778869B7B7B7B7B7B7"));
        log.add(full, true).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let text = |v: Vec<u8>| String::from_utf8(v).unwrap();
        let with = text(log.to_csv(true).unwrap());
        assert!(with.contains("secret") && with.contains("A7A7"));
        let without = text(log.to_csv(false).unwrap());
        assert!(!without.contains("secret") && !without.contains("A7A7"));
        assert!(without.contains(hidden));

        // The choice survives a restart; saved passwords can be removed.
        let (mut log, _) = Log::load(Some(path.clone()));
        assert!(log.save_secrets() && log.has_secrets());
        log.remove_secrets().unwrap();
        log.set_save_secrets(false).unwrap();
        let disk = fs::read_to_string(&path).unwrap();
        assert!(!disk.contains("secret") && !disk.contains("A7A7"));
        let (log, _) = Log::load(Some(path));
        assert!(!log.save_secrets() && !log.has_secrets());
        fs::remove_dir_all(dir).unwrap();
    }
}
