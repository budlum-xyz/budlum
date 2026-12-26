//! The QR video machine for the circles of this device.

use bud_circle::shelf::Machine;

/// The machine in this process.
#[derive(Debug, Clone, Copy, Default)]
pub struct Films;

impl Machine for Films {
    fn write(&self, content: &[u8], sources: &[Vec<u8>]) -> Option<Vec<u8>> {
        bud_client::machine::write(&content, sources)
    }

    fn play(&self, film: &[u8], sources: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        bud_client::machine::play(film, sources)
    }

    fn traces(&self, content: &[u8]) -> (Vec<String>, Vec<String>) {
        bud_client::machine::traces(&content)
            .map(|t| (t.traces, t.looks))
            .unwrap_or_default()
    }
}
