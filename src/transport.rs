//! Reader abstraction: implemented by libnfc and by the simulated tags.

#[derive(Clone, Debug)]
pub struct Target {
    pub uid: Vec<u8>,
    pub atqa: [u8; 2],
    pub sak: u8,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Framing {
    /// Exchange handled by the reader (InDataExchange): needed for WRITE,
    /// because the tag replies with an ACK of only 4 bits.
    Managed,
    /// Command forwarded as is (InCommunicateThru): needed for NTAG-specific
    /// commands, unknown to the reader.
    Raw,
}

pub trait Transport {
    /// Turns the RF field off and on again: the tag starts from scratch, loses
    /// authentication and applies the configuration changes.
    fn field_reset(&mut self) -> Result<(), String>;
    fn field_off(&mut self);
    /// Selects an ISO14443A tag, `None` if there are none in the field.
    fn select(&mut self) -> Result<Option<Target>, String>;
    fn transceive(&mut self, tx: &[u8], framing: Framing) -> Result<Vec<u8>, String>;
    /// `false` if the reader no longer responds (cable unplugged). Called
    /// only when idle, with the field off.
    fn alive(&mut self) -> bool {
        true
    }
}
