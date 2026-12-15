//! Minimal bindings to libnfc and implementation of [`Transport`].

use crate::transport::{Framing, Target, Transport};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;
use std::rc::Rc;
use std::thread::sleep;
use std::time::Duration;

const CONNSTRING_LEN: usize = 1024;
const MAX_DEVICES: usize = 16;
/// Formatting a DESFire can take more than a second; with managed exchanges the
/// reader itself reports a missing tag well before this limit.
const MANAGED_TIMEOUT_MS: c_int = 5000;
const RAW_TIMEOUT_MS: c_int = 500;

// enum nfc_property
const NP_ACTIVATE_FIELD: c_int = 5;
const NP_ACTIVATE_CRYPTO1: c_int = 6;
const NP_INFINITE_SELECT: c_int = 7;
const NP_EASY_FRAMING: c_int = 11;

#[repr(C)]
#[derive(Clone, Copy)]
struct Modulation {
    nmt: c_int,
    nbr: c_int,
}

const ISO14443A_106: Modulation = Modulation { nmt: 1, nbr: 1 };

/// `nfc_target` seen as ISO14443A. In C it is a packed union
/// (`#pragma pack(1)`): the tail reserves room for the larger variants.
#[repr(C, packed)]
struct RawTarget {
    atqa: [u8; 2],
    sak: u8,
    uid_len: usize,
    uid: [u8; 10],
    _rest: [u8; 1024],
}

type Connstring = [c_char; CONNSTRING_LEN];

unsafe extern "C" {
    fn nfc_init(context: *mut *mut c_void);
    fn nfc_exit(context: *mut c_void);
    fn nfc_version() -> *const c_char;
    fn nfc_list_devices(context: *mut c_void, out: *mut Connstring, len: usize) -> usize;
    fn nfc_open(context: *mut c_void, connstring: *const c_char) -> *mut c_void;
    fn nfc_close(pnd: *mut c_void);
    fn nfc_device_get_name(pnd: *mut c_void) -> *const c_char;
    fn nfc_strerror(pnd: *const c_void) -> *const c_char;
    fn nfc_device_set_property_bool(pnd: *mut c_void, property: c_int, enable: bool) -> c_int;
    fn nfc_initiator_init(pnd: *mut c_void) -> c_int;
    fn nfc_initiator_select_passive_target(
        pnd: *mut c_void,
        nm: Modulation,
        init_data: *const u8,
        init_len: usize,
        target: *mut RawTarget,
    ) -> c_int;
    fn nfc_initiator_transceive_bytes(
        pnd: *mut c_void,
        tx: *const u8,
        tx_len: usize,
        rx: *mut u8,
        rx_len: usize,
        timeout: c_int,
    ) -> c_int;
}

fn to_string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: libnfc returns valid, NUL-terminated C strings.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

pub fn version() -> String {
    // SAFETY: no preconditions.
    to_string(unsafe { nfc_version() })
}

pub struct Context(*mut c_void);

impl Context {
    pub fn new() -> Result<Self, String> {
        let mut ctx = ptr::null_mut();
        // SAFETY: `ctx` is a valid output pointer.
        unsafe { nfc_init(&mut ctx) };
        if ctx.is_null() {
            return Err("libnfc initialisation failed".into());
        }
        Ok(Self(ctx))
    }

    pub fn list_devices(&self) -> Vec<String> {
        let mut list: Vec<Connstring> = vec![[0; CONNSTRING_LEN]; MAX_DEVICES];
        // SAFETY: `list` holds MAX_DEVICES writable connstrings.
        let n = unsafe { nfc_list_devices(self.0, list.as_mut_ptr(), MAX_DEVICES) };
        list[..n.min(MAX_DEVICES)]
            .iter()
            .map(|c| to_string(c.as_ptr()))
            .collect()
    }

    pub fn open(self: &Rc<Self>, connstring: &str) -> Result<Reader, String> {
        let cs = CString::new(connstring).map_err(|_| "invalid connstring")?;
        // libnfc always copies at most NFC_BUFSIZE_CONNSTRING bytes.
        if cs.as_bytes_with_nul().len() > CONNSTRING_LEN {
            return Err("connstring too long".into());
        }
        // SAFETY: valid context and NUL-terminated string.
        let pnd = unsafe { nfc_open(self.0, cs.as_ptr()) };
        if pnd.is_null() {
            return Err(format!(
                "cannot open {connstring}: check USB permissions and that pcscd is not using the reader"
            ));
        }
        let reader = Reader {
            pnd,
            _ctx: self.clone(),
        };
        // SAFETY: `pnd` is an open device.
        reader.check(unsafe { nfc_initiator_init(pnd) })?;
        // Without this option, select blocks until a tag arrives.
        reader.set(NP_INFINITE_SELECT, false)?;
        Ok(reader)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: every Reader keeps its Context alive: they are already closed.
        unsafe { nfc_exit(self.0) }
    }
}

pub struct Reader {
    pnd: *mut c_void,
    _ctx: Rc<Context>,
}

impl Reader {
    pub fn name(&self) -> String {
        // SAFETY: open device.
        to_string(unsafe { nfc_device_get_name(self.pnd) })
    }

    fn check(&self, code: c_int) -> Result<c_int, String> {
        if code >= 0 {
            return Ok(code);
        }
        // SAFETY: open device.
        let msg = to_string(unsafe { nfc_strerror(self.pnd) });
        Err(format!("{msg} (libnfc {code})"))
    }

    fn set(&self, property: c_int, on: bool) -> Result<(), String> {
        // SAFETY: open device.
        self.check(unsafe { nfc_device_set_property_bool(self.pnd, property, on) })
            .map(drop)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        // SAFETY: open device, closed only once.
        unsafe { nfc_close(self.pnd) }
    }
}

impl Transport for Reader {
    fn field_reset(&mut self) -> Result<(), String> {
        self.set(NP_ACTIVATE_FIELD, false)?;
        // Closes any encrypted session with a MIFARE Classic.
        self.set(NP_ACTIVATE_CRYPTO1, false)?;
        sleep(Duration::from_millis(30));
        self.set(NP_ACTIVATE_FIELD, true)?;
        sleep(Duration::from_millis(20));
        Ok(())
    }

    fn field_off(&mut self) {
        let _ = self.set(NP_ACTIVATE_FIELD, false);
    }

    fn alive(&mut self) -> bool {
        // Turning the field off requires an exchange with the reader; retry
        // once so that a glitch is not mistaken for an unplugged reader.
        (0..2).any(|_| self.set(NP_ACTIVATE_FIELD, false).is_ok())
    }

    fn select(&mut self) -> Result<Option<Target>, String> {
        self.set(NP_EASY_FRAMING, true)?;
        let mut t = RawTarget {
            atqa: [0; 2],
            sak: 0,
            uid_len: 0,
            uid: [0; 10],
            _rest: [0; 1024],
        };
        // SAFETY: `t` is larger than `nfc_target`; a null init_data is allowed.
        let n = unsafe {
            nfc_initiator_select_passive_target(self.pnd, ISO14443A_106, ptr::null(), 0, &mut t)
        };
        // Some drivers report the absence of tags as a timeout/RF error.
        const NFC_ETIMEOUT: c_int = -6;
        const NFC_ERFTRANS: c_int = -20;
        if matches!(n, NFC_ETIMEOUT | NFC_ERFTRANS) || self.check(n)? == 0 {
            return Ok(None);
        }
        let (len, uid) = (t.uid_len, t.uid);
        Ok(Some(Target {
            uid: uid[..len.min(uid.len())].to_vec(),
            atqa: t.atqa,
            sak: t.sak,
        }))
    }

    fn transceive(&mut self, tx: &[u8], framing: Framing) -> Result<Vec<u8>, String> {
        self.set(NP_EASY_FRAMING, framing == Framing::Managed)?;
        let mut rx = [0u8; 264];
        let timeout = match framing {
            Framing::Managed => MANAGED_TIMEOUT_MS,
            Framing::Raw => RAW_TIMEOUT_MS,
        };
        // SAFETY: pointers and lengths refer to valid buffers.
        let n = self.check(unsafe {
            nfc_initiator_transceive_bytes(
                self.pnd,
                tx.as_ptr(),
                tx.len(),
                rx.as_mut_ptr(),
                rx.len(),
                timeout,
            )
        })?;
        Ok(rx[..(n as usize).min(rx.len())].to_vec())
    }
}

#[cfg(test)]
mod tests {
    /// Offsets must match those in nfc-types.h (pack 1).
    #[test]
    fn target_layout() {
        use std::mem::offset_of;
        assert_eq!(offset_of!(super::RawTarget, uid_len), 3);
        assert_eq!(offset_of!(super::RawTarget, uid), 3 + size_of::<usize>());
    }

    /// Searches for real readers several times, as after an unplug. Run it by
    /// hand: `cargo test -- --ignored --nocapture`.
    #[test]
    #[ignore = "uses the connected hardware"]
    fn repeated_scans() {
        for _ in 0..3 {
            let context = std::rc::Rc::new(super::Context::new().unwrap());
            for id in context.list_devices() {
                use crate::transport::Transport;
                let mut reader = context.open(&id).unwrap();
                println!("{id}: {}", reader.name());
                assert!(reader.alive());
            }
        }
    }
}
