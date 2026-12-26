//! Hardened strict-allowlist command REPL for `hwca` on Baochip Dabao.
//!
//! Replaces upstream `xous-core/baremetal/src/repl.rs` completely so ZERO debug/memory
//! primitives (`peek`, `poke`, `rram`, `clocks`, `sensor`, `mesh`, `glue`, `actest`,
//! unauthenticated `reset`) exist in the compiled firmware image.
//!
//! Properties:
//! - Fixed static 2048-byte receive line buffer (zero heap allocation during RX/parsing).
//! - Printable ASCII (`0x20..=0x7E`) allowlist only; control/non-ASCII bytes are dropped.
//! - Overlong lines set an overflow latch and return `ERR LineTooLong` cleanly on EOL.
//! - Eagerly initializes `DabaoHwca` at boot (`PB1` `PROD_LOCK`, `ticktimer` uptime, RO-TRNG warmup,
//!   Cold A/B + Hot Ring verification).
//! - Processes strictly ONE command per main-loop iteration via `has_cmd()`.

/// Maximum wire command length (`hwca-tls-sign` with RSA-4096 modulus + multi-SANs is up to
/// ~1750 bytes; 2048 B leaves generous margin while preventing unbounded buffering).
const MAX_LINE_LEN: usize = 2048;

pub struct Error {
    pub message: Option<&'static str>,
}

impl Error {
    pub fn none() -> Self {
        Self { message: None }
    }
}

pub struct Repl {
    buf: [u8; MAX_LINE_LEN],
    len: usize,
    overflow: bool,
    do_cmd: bool,
    #[cfg(feature = "bao1x")]
    hsm: crate::hsm::DabaoHwca,
}

impl Repl {
    pub fn new() -> Self {
        Self {
            buf: [0u8; MAX_LINE_LEN],
            len: 0,
            overflow: false,
            do_cmd: false,
            #[cfg(feature = "bao1x")]
            hsm: crate::hsm::DabaoHwca::new(),
        }
    }

    /// Returns `true` when a complete command line is buffered and awaiting `process()`.
    /// Callers MUST stop draining `USB_RX`/`UART_RX` while `has_cmd()` is `true` so
    /// multiple commands sent back-to-back in one packet are never concatenated.
    #[inline]
    pub fn has_cmd(&self) -> bool {
        self.do_cmd
    }

    pub fn rx_char(&mut self, c: u8) {
        if self.do_cmd {
            return;
        }
        if c == b'\r' || c == b'\n' {
            if self.overflow {
                crate::println!("");
                crate::println!("ERR LineTooLong");
                self.reset_buf();
            } else if self.len > 0 {
                crate::println!("");
                self.do_cmd = true;
            }
        } else if c == b'\x08' || c == b'\x7f' {
            if !self.overflow && self.len > 0 {
                self.len -= 1;
                self.buf[self.len] = 0;
                crate::print!("\u{0008}");
            }
        } else if (0x20..=0x7E).contains(&c) {
            if !self.overflow {
                if self.len < MAX_LINE_LEN {
                    self.buf[self.len] = c;
                    self.len += 1;
                    // Suppress USB CDC echo for `hwca-init-import` so derived SSH CA scalar
                    // hex is never transmitted back out over the wire.
                    let suppress_echo = self.len > 16 && &self.buf[..16] == b"hwca-init-import";
                    if !suppress_echo {
                        crate::print!("{}", c as char);
                    }
                } else {
                    self.overflow = true;
                }
            }
        }
        // Silently ignore all other control bytes and non-ASCII bytes.
    }

    pub fn process(&mut self) -> Result<(), Error> {
        if !self.do_cmd {
            return Err(Error::none());
        }

        // Copy length & parse UTF-8 (guaranteed valid because rx_char accepts only 0x20..=0x7E).
        let line_len = self.len;
        let mut local = [0u8; MAX_LINE_LEN];
        local[..line_len].copy_from_slice(&self.buf[..line_len]);
        self.reset_buf();

        if let Ok(line) = core::str::from_utf8(&local[..line_len]) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                #[cfg(feature = "bao1x")]
                {
                    if !self.hsm.handle_line(trimmed) {
                        crate::println!("ERR UnknownCommand");
                    }
                }
                #[cfg(not(feature = "bao1x"))]
                {
                    crate::println!("ERR UnsupportedTarget");
                }
            }
        } else {
            crate::println!("ERR BadWireCommand");
        }

        // Zeroize stack copy of command line before returning.
        for b in local.iter_mut() {
            *b = 0;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    pub fn abort_cmd(&mut self) {
        self.reset_buf();
    }

    fn reset_buf(&mut self) {
        for b in self.buf[..self.len].iter_mut() {
            *b = 0;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.len = 0;
        self.overflow = false;
        self.do_cmd = false;
    }
}
