//! Thread that owns the reader: the GUI never blocks on the hardware.

use crate::classic::Size;
use crate::libnfc::{self, Reader};
use crate::ntag::Model;
use crate::sim::{SimClassic, SimDesfire, SimDna, SimTag};
use crate::tag::{Creds, Job, Session, TagInfo};
use crate::transport::{Framing, Target, Transport};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

const SIM_PREFIX: &str = "simulated ";
/// How often, when idle, to check that the reader is still connected.
const HEARTBEAT: Duration = Duration::from_millis(1500);

pub fn is_sim(device: &str) -> bool {
    device.starts_with(SIM_PREFIX)
}

pub enum Cmd {
    Scan,
    Connect(String),
    Disconnect,
    Read(Creds),
    Program(Box<Job>, Creds),
    Quit,
}

pub enum Evt {
    Devices(Vec<String>),
    Connected(String),
    Disconnected,
    /// The reader was unplugged: the worker looks for it until it comes back.
    Lost,
    Progress(String, f32),
    /// `true` if the tag was programmed, `false` if only read.
    Done(Box<TagInfo>, bool),
    Error(String),
}

#[derive(Default)]
struct Shared {
    cancel: AtomicBool,
    quitting: AtomicBool,
    /// The worker has closed the reader and ended.
    ended: Mutex<bool>,
    end: Condvar,
}

/// Marks the end of the worker, even if it panics.
struct Ended(Arc<Shared>);

impl Drop for Ended {
    fn drop(&mut self) {
        *self.0.ended.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.0.end.notify_all();
    }
}

/// Stops the worker from any thread.
#[derive(Clone)]
pub struct Closer {
    tx: Sender<Cmd>,
    shared: Arc<Shared>,
}

impl Closer {
    /// Closes the reader and waits until it is done. Waiting for a tag and
    /// reading stop at once; a write already started is completed, because
    /// interrupting it would leave the tag half written.
    pub fn close(&self) {
        self.shared.quitting.store(true, Ordering::SeqCst);
        self.shared.cancel.store(true, Ordering::SeqCst);
        let _ = self.tx.send(Cmd::Quit);
        let ended = self.shared.ended.lock().unwrap_or_else(|e| e.into_inner());
        let _ended = self.shared.end.wait_while(ended, |e| !*e);
    }
}

pub struct Worker {
    closer: Closer,
    rx: Receiver<Evt>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.closer.close();
    }
}

impl Worker {
    pub fn spawn(sim: bool, notify: impl Fn() + Send + 'static) -> Self {
        let (tx, cmds) = channel();
        let (evts, rx) = channel();
        let shared = Arc::new(Shared::default());
        let ended = Ended(shared.clone());
        thread::spawn(move || {
            // Dropped last, after the reader.
            let ended = ended;
            let emit = |e| {
                let _ = evts.send(e);
                notify();
            };
            run(cmds, &emit, &ended.0, sim);
        });
        Self {
            closer: Closer { tx, shared },
            rx,
        }
    }

    pub fn send(&self, cmd: Cmd) {
        let shared = &self.closer.shared;
        shared.cancel.store(false, Ordering::SeqCst);
        // `close` may have been called in the meantime from another thread.
        if shared.quitting.load(Ordering::SeqCst) {
            shared.cancel.store(true, Ordering::SeqCst);
        }
        let _ = self.closer.tx.send(cmd);
    }

    /// Stops waiting for a tag; a write already started carries on.
    pub fn cancel(&self) {
        self.closer.shared.cancel.store(true, Ordering::SeqCst);
    }

    pub fn closer(&self) -> Closer {
        self.closer.clone()
    }

    pub fn poll(&self) -> Option<Evt> {
        self.rx.try_recv().ok()
    }
}

/// Reader that stops responding once the operation is cancelled. Used for
/// reads, which can be interrupted at any point.
struct Interruptible<'a> {
    inner: &'a mut dyn Transport,
    cancel: &'a AtomicBool,
}

impl Interruptible<'_> {
    fn check(&self) -> Result<(), String> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err("Operation cancelled".into());
        }
        Ok(())
    }
}

impl Transport for Interruptible<'_> {
    fn field_reset(&mut self) -> Result<(), String> {
        self.check()?;
        self.inner.field_reset()
    }
    fn field_off(&mut self) {
        self.inner.field_off();
    }
    fn select(&mut self) -> Result<Option<Target>, String> {
        self.check()?;
        self.inner.select()
    }
    fn transceive(&mut self, tx: &[u8], framing: Framing) -> Result<Vec<u8>, String> {
        self.check()?;
        self.inner.transceive(tx, framing)
    }
}

/// Simulated tags keep their state from one connection to the next.
struct Sims(Vec<(String, Option<Box<dyn Transport>>)>);

impl Sims {
    fn new() -> Self {
        let mut list: Vec<(&str, Box<dyn Transport>)> = Vec::new();
        for m in [Model::Ntag215, Model::Ntag213, Model::Ntag216] {
            list.push((m.label(), Box::new(SimTag::new(m))));
        }
        for s in [Size::K1, Size::K4] {
            list.push((s.label(), Box::new(SimClassic::new(s))));
        }
        list.push(("MIFARE DESFire EV1", Box::new(SimDesfire::default())));
        list.push(("NTAG424 DNA", Box::new(SimDna::default())));
        #[cfg(test)]
        list.push(("unplugged", Box::new(tests::Unplugged)));
        #[cfg(test)]
        list.push(("empty", Box::new(tests::Empty)));
        Self(
            list.into_iter()
                .map(|(n, t)| (format!("{SIM_PREFIX}{n}"), Some(t)))
                .collect(),
        )
    }

    fn slot(&mut self, id: &str) -> Option<&mut Option<Box<dyn Transport>>> {
        self.0.iter_mut().find(|s| s.0 == id).map(|s| &mut s.1)
    }
}

struct Device {
    id: String,
    transport: Box<dyn Transport>,
}

struct State<'a> {
    sims: Option<Sims>,
    device: Option<Device>,
    /// Unplugged reader, to be found again.
    lost: bool,
    emit: &'a dyn Fn(Evt),
}

impl State<'_> {
    /// Closes the reader: a handle left open would keep the port busy and,
    /// once plugged back in, the reader would have a different name.
    fn close(&mut self) {
        let Some(d) = self.device.take() else { return };
        if let Some(slot) = self.sims.as_mut().and_then(|s| s.slot(&d.id)) {
            *slot = Some(d.transport);
        }
    }

    /// A new context reads the configuration and the devices present again.
    fn scan(&self) -> Result<Vec<String>, String> {
        // Tests do not touch the hardware: libnfc does not allow
        // simultaneous scans from several threads.
        let mut list = if cfg!(test) {
            Vec::new()
        } else {
            libnfc::Context::new()?.list_devices()
        };
        if let Some(sims) = &self.sims {
            list.extend(sims.0.iter().map(|s| s.0.clone()));
        }
        Ok(list)
    }

    fn open(&mut self, id: &str) -> Result<String, String> {
        if let Some(t) = self.sims.as_mut().and_then(|s| s.slot(id)) {
            self.device = t.take().map(|transport| Device {
                id: id.into(),
                transport,
            });
            return Ok(id.into());
        }
        let open = || -> Result<Reader, String> { Rc::new(libnfc::Context::new()?).open(id) };
        // If the app was killed the reader may still hold the answer to an old
        // command, and fail the first time.
        let reader = open().or_else(|_| {
            thread::sleep(Duration::from_millis(200));
            open()
        })?;
        let name = reader.name();
        self.device = Some(Device {
            id: id.into(),
            transport: Box::new(reader),
        });
        Ok(name)
    }

    /// Turns the field off and closes a reader that is still connected.
    fn release(&mut self) {
        if let Some(d) = &mut self.device {
            d.transport.field_off();
        }
        self.close();
    }

    /// Closes the reader and reports it if it no longer responds.
    fn check_alive(&mut self) {
        let alive = self.device.as_mut().is_none_or(|d| d.transport.alive());
        if !alive {
            self.close();
            self.lost = true;
            (self.emit)(Evt::Lost);
        }
    }

    fn idle(&mut self) {
        if self.device.is_some() {
            self.check_alive();
        } else if self.lost
            && let Ok(list) = self.scan()
            && list.iter().any(|d| !is_sim(d))
        {
            self.lost = false;
            (self.emit)(Evt::Devices(list));
        }
    }

    fn session(
        &mut self,
        cancel: &AtomicBool,
        programmed: bool,
        f: impl FnOnce(&mut Session) -> Result<TagInfo, String>,
    ) {
        let emit = self.emit;
        let Some(d) = &mut self.device else {
            return emit(Evt::Error("No reader connected".into()));
        };
        let progress = |msg: &str, v: f32| emit(Evt::Progress(msg.into(), v));
        let result = if programmed {
            f(&mut Session::new(&mut *d.transport, cancel, &progress))
        } else {
            let mut t = Interruptible {
                inner: &mut *d.transport,
                cancel,
            };
            f(&mut Session::new(&mut t, cancel, &progress))
        };
        match result {
            Ok(info) => emit(Evt::Done(Box::new(info), programmed)),
            Err(e) => {
                d.transport.field_off();
                emit(Evt::Error(e));
                self.check_alive();
            }
        }
    }
}

fn run(cmds: Receiver<Cmd>, emit: &dyn Fn(Evt), shared: &Shared, sim: bool) {
    let cancel = &shared.cancel;
    let mut state = State {
        sims: sim.then(Sims::new),
        device: None,
        lost: false,
        emit,
    };
    loop {
        let cmd = match cmds.recv_timeout(HEARTBEAT) {
            Ok(c) => c,
            Err(RecvTimeoutError::Timeout) => {
                state.idle();
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => Cmd::Quit,
        };
        // Commands still queued are dropped when quitting.
        if matches!(cmd, Cmd::Quit) || shared.quitting.load(Ordering::SeqCst) {
            return state.release();
        }
        match cmd {
            Cmd::Quit => {}
            Cmd::Scan => {
                let list = state.scan().unwrap_or_else(|e| {
                    emit(Evt::Error(e));
                    Vec::new()
                });
                emit(Evt::Devices(list));
            }
            Cmd::Connect(id) => {
                // The previous reader must be closed before reopening it.
                state.release();
                state.lost = false;
                match state.open(&id) {
                    Ok(name) => emit(Evt::Connected(name)),
                    Err(e) => {
                        emit(Evt::Disconnected);
                        emit(Evt::Error(e));
                    }
                }
            }
            Cmd::Disconnect => {
                state.release();
                emit(Evt::Disconnected);
            }
            Cmd::Read(creds) => state.session(cancel, false, |s| s.read(&creds)),
            Cmd::Program(job, creds) => state.session(cancel, true, |s| s.program(&job, &creds)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cmd, Evt, Worker};
    use crate::tag::Creds;
    use crate::transport::{Framing, Target, Transport};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    static FIELD: AtomicBool = AtomicBool::new(false);

    /// Reader with no tag, which remembers whether the field is on.
    pub struct Empty;

    impl Transport for Empty {
        fn field_reset(&mut self) -> Result<(), String> {
            FIELD.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn field_off(&mut self) {
            FIELD.store(false, Ordering::SeqCst);
            if std::env::var_os("NTAG_SIGNAL_TEST").is_some() {
                println!("field off");
            }
        }
        fn select(&mut self) -> Result<Option<Target>, String> {
            Ok(None)
        }
        fn transceive(&mut self, _: &[u8], _: Framing) -> Result<Vec<u8>, String> {
            Err("no tag".into())
        }
    }

    /// Closing while waiting for a tag stops at once and releases the reader.
    #[test]
    fn closes_the_reader() {
        let worker = Worker::spawn(true, || {});
        worker.send(Cmd::Connect("simulated empty".into()));
        worker.send(Cmd::Read(Creds::default()));
        let start = Instant::now();
        while !FIELD.load(Ordering::SeqCst) {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        }
        let start = Instant::now();
        worker.closer().close();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(!FIELD.load(Ordering::SeqCst));
        let last = std::iter::from_fn(|| worker.poll()).last();
        assert!(matches!(last, Some(Evt::Error(e)) if e == "Operation cancelled"));
        // Closing again returns at once.
        drop(worker);
    }

    /// Run by `signals_release_the_reader` in another process.
    #[cfg(unix)]
    #[test]
    fn signal_child() {
        if std::env::var_os("NTAG_SIGNAL_TEST").is_none() {
            return;
        }
        let worker = Worker::spawn(true, || {});
        crate::handle_signals(worker.closer()).unwrap();
        worker.send(Cmd::Connect("simulated empty".into()));
        worker.send(Cmd::Read(Creds::default()));
        while !FIELD.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        println!("waiting");
        std::thread::sleep(Duration::from_secs(20));
    }

    #[cfg(unix)]
    #[test]
    fn signals_release_the_reader() {
        use signal_hook::consts::{SIGINT, SIGTERM};
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, Stdio};
        for signal in [SIGTERM, SIGINT] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "worker::tests::signal_child", "--nocapture"])
                .env("NTAG_SIGNAL_TEST", "1")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(child.stdout.take().unwrap())
                .lines()
                .map_while(Result::ok);
            assert!(lines.any(|l| l.ends_with("waiting")));
            let start = Instant::now();
            let pid = child.id().to_string();
            let kill = Command::new("kill")
                .args([format!("-{signal}"), pid])
                .status();
            assert!(kill.unwrap().success());
            assert!(lines.any(|l| l == "field off"));
            assert_eq!(child.wait().unwrap().signal(), Some(signal));
            assert!(start.elapsed() < Duration::from_secs(5));
        }
    }

    /// Reader whose cable was unplugged after connecting.
    pub struct Unplugged;

    impl Transport for Unplugged {
        fn field_reset(&mut self) -> Result<(), String> {
            Err("Input / Output Error".into())
        }
        fn field_off(&mut self) {}
        fn select(&mut self) -> Result<Option<Target>, String> {
            Err("Input / Output Error".into())
        }
        fn transceive(&mut self, _: &[u8], _: Framing) -> Result<Vec<u8>, String> {
            Err("Input / Output Error".into())
        }
        fn alive(&mut self) -> bool {
            false
        }
    }
}
