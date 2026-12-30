#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Supported ALSA PCM sample formats.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum PcmFormat {
    S16Le,
    S32Le,
    F32Le,
}

impl PcmFormat {
    /// Returns the sample width in bytes for this format.
    #[must_use]
    pub const fn bytes_per_sample(self) -> usize {
        match self {
            Self::S16Le => 2,
            Self::S32Le | Self::F32Le => 4,
        }
    }

    const fn as_u32(self) -> u32 {
        match self {
            Self::S16Le => 1,
            Self::S32Le => 2,
            Self::F32Le => 3,
        }
    }
}

/// Validated ALSA PCM hardware parameters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PcmParams {
    pub sample_rate: u32,
    pub channels: u16,
    pub format: PcmFormat,
    pub period_frames: u32,
    pub buffer_frames: u32,
}

impl PcmParams {
    /// Validates non-zero bounds, `buffer_frames >= period_frames`, and checked byte sizes.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.sample_rate == 0
            || self.channels == 0
            || self.period_frames == 0
            || self.buffer_frames == 0
        {
            return Err(Errno::Einval);
        }
        if self.buffer_frames < self.period_frames {
            return Err(Errno::Einval);
        }
        let _ = self.frame_bytes()?;
        let _ = self.period_bytes()?;
        let _ = self.buffer_bytes()?;
        Ok(())
    }

    /// Returns the byte size of one interleaved frame (`channels * bytes_per_sample`).
    pub fn frame_bytes(&self) -> Result<usize, Errno> {
        (self.channels as usize)
            .checked_mul(self.format.bytes_per_sample())
            .ok_or(Errno::Eoverflow)
    }

    /// Returns the byte size of one period (`period_frames * frame_bytes`).
    pub fn period_bytes(&self) -> Result<usize, Errno> {
        let fb = self.frame_bytes()?;
        (self.period_frames as usize)
            .checked_mul(fb)
            .ok_or(Errno::Eoverflow)
    }

    /// Returns the total ring buffer byte size (`buffer_frames * frame_bytes`).
    pub fn buffer_bytes(&self) -> Result<usize, Errno> {
        let fb = self.frame_bytes()?;
        (self.buffer_frames as usize)
            .checked_mul(fb)
            .ok_or(Errno::Eoverflow)
    }

    fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.sample_rate);
        hasher.write_u32(u32::from(self.channels));
        hasher.write_u32(self.format.as_u32());
        hasher.write_u32(self.period_frames);
        hasher.write_u32(self.buffer_frames);
    }
}

/// ALSA PCM stream lifecycle states.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum PcmState {
    Open,
    Setup,
    Prepared,
    Running,
    Xrun,
    Paused,
    Stopped,
}

impl PcmState {
    const fn as_u32(self) -> u32 {
        match self {
            Self::Open => 0,
            Self::Setup => 1,
            Self::Prepared => 2,
            Self::Running => 3,
            Self::Xrun => 4,
            Self::Paused => 5,
            Self::Stopped => 6,
        }
    }
}

/// Deterministic, zero-allocation ALSA PCM audio ring & state machine.
#[derive(Debug)]
pub struct PcmStream {
    state: PcmState,
    params: Option<PcmParams>,
    queued_frames: u32,
    hw_ptr: u64,
    appl_ptr: u64,
    xrun_count: u64,
}

impl Default for PcmStream {
    fn default() -> Self {
        Self::new()
    }
}

impl PcmStream {
    /// Creates a new PCM stream in `PcmState::Open`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: PcmState::Open,
            params: None,
            queued_frames: 0,
            hw_ptr: 0,
            appl_ptr: 0,
            xrun_count: 0,
        }
    }

    #[must_use]
    pub const fn state(&self) -> PcmState {
        self.state
    }

    #[must_use]
    pub const fn params(&self) -> Option<PcmParams> {
        self.params
    }

    #[must_use]
    pub const fn queued_frames(&self) -> u32 {
        self.queued_frames
    }

    #[must_use]
    pub const fn hw_ptr(&self) -> u64 {
        self.hw_ptr
    }

    #[must_use]
    pub const fn appl_ptr(&self) -> u64 {
        self.appl_ptr
    }

    #[must_use]
    pub const fn xrun_count(&self) -> u64 {
        self.xrun_count
    }

    /// Configures hardware parameters (`Open`/`Setup`/`Prepared`/`Stopped`/`Xrun` -> `Setup`).
    pub fn hw_params(&mut self, params: PcmParams) -> Result<(), Errno> {
        match self.state {
            PcmState::Running | PcmState::Paused => return Err(Errno::Ebusy),
            PcmState::Open
            | PcmState::Setup
            | PcmState::Prepared
            | PcmState::Stopped
            | PcmState::Xrun => {}
        }
        params.validate()?;
        self.params = Some(params);
        self.queued_frames = 0;
        self.state = PcmState::Setup;
        Ok(())
    }

    /// Prepares the stream for playback/capture, resetting pointers and clearing XRUN state.
    pub fn prepare(&mut self) -> Result<(), Errno> {
        match self.state {
            PcmState::Setup | PcmState::Prepared | PcmState::Stopped | PcmState::Xrun => {
                if self.params.is_none() {
                    return Err(Errno::Einval);
                }
                self.queued_frames = 0;
                self.hw_ptr = 0;
                self.appl_ptr = 0;
                self.state = PcmState::Prepared;
                Ok(())
            }
            PcmState::Open | PcmState::Running | PcmState::Paused => Err(Errno::Einval),
        }
    }

    /// Starts streaming (`Prepared` -> `Running`).
    pub fn start(&mut self) -> Result<(), Errno> {
        match self.state {
            PcmState::Prepared => {
                self.state = PcmState::Running;
                Ok(())
            }
            PcmState::Xrun => Err(Errno::Epipe),
            _ => Err(Errno::Einval),
        }
    }

    /// Pauses an active stream (`Running` -> `Paused`).
    pub fn pause(&mut self) -> Result<(), Errno> {
        if self.state != PcmState::Running {
            return Err(Errno::Einval);
        }
        self.state = PcmState::Paused;
        Ok(())
    }

    /// Resumes a paused stream (`Paused` -> `Running`).
    pub fn resume(&mut self) -> Result<(), Errno> {
        if self.state != PcmState::Paused {
            return Err(Errno::Einval);
        }
        self.state = PcmState::Running;
        Ok(())
    }

    /// Stops the stream and discards queued frames.
    pub fn stop(&mut self) -> Result<(), Errno> {
        match self.state {
            PcmState::Running | PcmState::Paused | PcmState::Prepared | PcmState::Xrun => {
                self.queued_frames = 0;
                self.state = PcmState::Stopped;
                Ok(())
            }
            PcmState::Open | PcmState::Setup | PcmState::Stopped => Err(Errno::Einval),
        }
    }

    /// Writes `frames` into the ring buffer (`Prepared` or `Running`).
    ///
    /// Transitions to `PcmState::Xrun` and returns `Errno::Epipe` on buffer overrun.
    pub fn write_frames(&mut self, frames: u32) -> Result<u32, Errno> {
        if self.state == PcmState::Xrun {
            return Err(Errno::Epipe);
        }
        if !matches!(self.state, PcmState::Prepared | PcmState::Running) {
            return Err(Errno::Einval);
        }
        let params = self.params.ok_or(Errno::Einval)?;
        let Some(new_queued) = self.queued_frames.checked_add(frames) else {
            self.enter_xrun();
            return Err(Errno::Epipe);
        };
        if new_queued > params.buffer_frames {
            self.enter_xrun();
            return Err(Errno::Epipe);
        }
        self.queued_frames = new_queued;
        self.appl_ptr = self.appl_ptr.wrapping_add(u64::from(frames));
        Ok(frames)
    }

    /// Consumes `frames` from the ring buffer as hardware DMA advances (`Running`).
    ///
    /// Transitions to `PcmState::Xrun` and returns `Errno::Epipe` on buffer underrun.
    pub fn consume_frames(&mut self, frames: u32) -> Result<u32, Errno> {
        if self.state == PcmState::Xrun {
            return Err(Errno::Epipe);
        }
        if self.state != PcmState::Running {
            return Err(Errno::Einval);
        }
        let Some(new_queued) = self.queued_frames.checked_sub(frames) else {
            self.queued_frames = 0;
            self.enter_xrun();
            return Err(Errno::Epipe);
        };
        self.queued_frames = new_queued;
        self.hw_ptr = self.hw_ptr.wrapping_add(u64::from(frames));
        Ok(frames)
    }

    fn enter_xrun(&mut self) {
        self.state = PcmState::Xrun;
        self.xrun_count = self.xrun_count.saturating_add(1);
    }

    /// Deterministically hashes PCM stream state, parameters, pointers, and XRUN counter.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.state.as_u32());
        match self.params {
            None => hasher.write_u32(0),
            Some(ref p) => {
                hasher.write_u32(1);
                p.hash_state(hasher);
            }
        }
        hasher.write_u32(self.queued_frames);
        hasher.write_u64(self.hw_ptr);
        hasher.write_u64(self.appl_ptr);
        hasher.write_u64(self.xrun_count);
    }
}
