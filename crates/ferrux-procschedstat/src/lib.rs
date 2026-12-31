//! Zero-allocation parser and lookup for Linux `/proc/schedstat`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// Errors returned while parsing `/proc/schedstat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedStatError {
    /// A required header (`version` or `timestamp`) was missing.
    MissingHeader,
    /// A header line was malformed.
    InvalidHeader,
    /// A `cpu<N>` or `domain<N>` row was malformed.
    InvalidRow,
    /// A numeric counter in a row was not a valid base-10 `u64`.
    InvalidCounter,
}

impl fmt::Display for SchedStatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeader => f.write_str("missing /proc/schedstat header line"),
            Self::InvalidHeader => f.write_str("invalid /proc/schedstat header line"),
            Self::InvalidRow => f.write_str("invalid /proc/schedstat row"),
            Self::InvalidCounter => f.write_str("invalid /proc/schedstat counter value"),
        }
    }
}

/// A parsed `/proc/schedstat` document borrowing the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedStat<'a> {
    version: u32,
    timestamp: u64,
    body: &'a str,
}

impl<'a> SchedStat<'a> {
    /// Parses the `version` and `timestamp` headers and prepares lazy iteration over records.
    pub fn new(input: &'a str) -> Result<Self, SchedStatError> {
        let mut rest = input;
        let ver_line = next_nonempty_line(&mut rest).ok_or(SchedStatError::MissingHeader)?;
        let version = ver_line
            .strip_prefix("version ")
            .ok_or(SchedStatError::InvalidHeader)?
            .trim()
            .parse::<u32>()
            .map_err(|_| SchedStatError::InvalidHeader)?;

        let ts_line = next_nonempty_line(&mut rest).ok_or(SchedStatError::MissingHeader)?;
        let timestamp = ts_line
            .strip_prefix("timestamp ")
            .ok_or(SchedStatError::InvalidHeader)?
            .trim()
            .parse::<u64>()
            .map_err(|_| SchedStatError::InvalidHeader)?;

        Ok(Self {
            version,
            timestamp,
            body: rest,
        })
    }

    /// Returns the schedstat format version (typically 15 or 16).
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the schedstat timestamp value.
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Returns a lazy iterator over all `cpu<N>` and `domain<N>` records in order.
    pub fn records(&self) -> RecordIter<'a> {
        RecordIter {
            rest: self.body,
            current_cpu: None,
        }
    }

    /// Looks up a `cpu<N>` row by CPU index.
    pub fn find_cpu(&self, cpu: u32) -> Result<Option<CpuStat<'a>>, SchedStatError> {
        for item in self.records() {
            if let SchedRecord::Cpu(stat) = item?
                && stat.cpu == cpu
            {
                return Ok(Some(stat));
            }
        }
        Ok(None)
    }

    /// Looks up the first `domain<N>` row matching `domain` index.
    pub fn find_domain(&self, domain: u32) -> Result<Option<DomainStat<'a>>, SchedStatError> {
        for item in self.records() {
            if let SchedRecord::Domain(stat) = item?
                && stat.domain == domain
            {
                return Ok(Some(stat));
            }
        }
        Ok(None)
    }

    /// Looks up a `domain<N>` row belonging to the specified `cpu<M>` section.
    pub fn find_cpu_domain(
        &self,
        cpu: u32,
        domain: u32,
    ) -> Result<Option<DomainStat<'a>>, SchedStatError> {
        for item in self.records() {
            if let SchedRecord::Domain(stat) = item?
                && stat.cpu == Some(cpu)
                && stat.domain == domain
            {
                return Ok(Some(stat));
            }
        }
        Ok(None)
    }
}

/// A parsed record from the body of `/proc/schedstat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedRecord<'a> {
    /// A `cpu<N>` statistics row.
    Cpu(CpuStat<'a>),
    /// A `domain<N>` scheduling domain row.
    Domain(DomainStat<'a>),
}

/// Lazy iterator over [`SchedRecord`] entries in a [`SchedStat`] document.
#[derive(Debug, Clone)]
pub struct RecordIter<'a> {
    rest: &'a str,
    current_cpu: Option<u32>,
}

impl<'a> Iterator for RecordIter<'a> {
    type Item = Result<SchedRecord<'a>, SchedStatError>;

    fn next(&mut self) -> Option<Self::Item> {
        let line = next_nonempty_line(&mut self.rest)?;
        if let Some(after) = line.strip_prefix("cpu") {
            match parse_cpu(after) {
                Ok(stat) => {
                    self.current_cpu = Some(stat.cpu);
                    Some(Ok(SchedRecord::Cpu(stat)))
                }
                Err(err) => Some(Err(err)),
            }
        } else if let Some(after) = line.strip_prefix("domain") {
            Some(parse_domain(after, self.current_cpu).map(SchedRecord::Domain))
        } else {
            Some(Err(SchedStatError::InvalidRow))
        }
    }
}

/// Parsed per-CPU schedstat row (`cpu<N> <counters...>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuStat<'a> {
    /// CPU index parsed from `cpu<N>`.
    pub cpu: u32,
    /// Raw whitespace-separated counters slice.
    counters_raw: &'a str,
}

impl<'a> CpuStat<'a> {
    /// Returns a zero-allocation iterator over all counters in this row.
    pub fn counters(&self) -> Counters<'a> {
        Counters {
            iter: self.counters_raw.split_ascii_whitespace(),
        }
    }

    /// Returns the counter at `index`, or `None` if out of range.
    pub fn counter(&self, index: usize) -> Option<u64> {
        self.counters().nth(index)
    }

    /// `sched_yield()` calls (field 0).
    pub fn yld_count(&self) -> Option<u64> {
        self.counter(0)
    }

    /// Total `schedule()` invocations (field 2 in v15/v16).
    pub fn sched_count(&self) -> Option<u64> {
        self.counter(2)
    }

    /// `schedule()` calls leaving the CPU idle (field 3 in v15/v16).
    pub fn sched_goidle(&self) -> Option<u64> {
        self.counter(3)
    }

    /// `try_to_wake_up()` calls (field 4 in v15/v16).
    pub fn ttwu_count(&self) -> Option<u64> {
        self.counter(4)
    }

    /// Local `try_to_wake_up()` calls (field 5 in v15/v16).
    pub fn ttwu_local(&self) -> Option<u64> {
        self.counter(5)
    }

    /// Total time spent running tasks on this CPU in nanoseconds (field 6 in v15/v16).
    pub fn rq_cpu_time(&self) -> Option<u64> {
        self.counter(6)
    }

    /// Total time spent waiting on the run queue in nanoseconds (field 7 in v15/v16).
    pub fn run_delay(&self) -> Option<u64> {
        self.counter(7)
    }

    /// Total number of timeslices run on this CPU (field 8 in v15/v16).
    pub fn pcount(&self) -> Option<u64> {
        self.counter(8)
    }
}

/// Parsed scheduling domain row (`domain<N> <cpumask> <counters...>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainStat<'a> {
    /// Preceding CPU index, if any.
    pub cpu: Option<u32>,
    /// Domain index parsed from `domain<N>`.
    pub domain: u32,
    /// Raw hexadecimal CPU mask string (may include commas on large systems).
    pub cpumask: &'a str,
    counters_raw: &'a str,
}

impl<'a> DomainStat<'a> {
    /// Returns a zero-allocation iterator over all load-balance counters in this domain row.
    pub fn counters(&self) -> Counters<'a> {
        Counters {
            iter: self.counters_raw.split_ascii_whitespace(),
        }
    }

    /// Returns the load-balance counter at `index`, or `None` if out of range.
    pub fn counter(&self, index: usize) -> Option<u64> {
        self.counters().nth(index)
    }
}

/// Zero-allocation iterator over validated `u64` counters in a schedstat row.
#[derive(Debug, Clone)]
pub struct Counters<'a> {
    iter: core::str::SplitAsciiWhitespace<'a>,
}

impl Iterator for Counters<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next()?.parse::<u64>().ok()
    }
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn next_nonempty_line<'a>(rest: &mut &'a str) -> Option<&'a str> {
    loop {
        if rest.is_empty() {
            return None;
        }
        let (raw_line, next_rest) = match rest.split_once('\n') {
            Some((l, r)) => (l, r),
            None => (*rest, ""),
        };
        *rest = next_rest;
        let line = strip_cr(raw_line).trim();
        if !line.is_empty() {
            return Some(line);
        }
    }
}

fn validate_counters(raw: &str) -> Result<usize, SchedStatError> {
    let mut count: usize = 0;
    for tok in raw.split_ascii_whitespace() {
        let _ = tok
            .parse::<u64>()
            .map_err(|_| SchedStatError::InvalidCounter)?;
        count = count
            .checked_add(1)
            .ok_or(SchedStatError::InvalidCounter)?;
    }
    Ok(count)
}

fn parse_cpu(after_prefix: &str) -> Result<CpuStat<'_>, SchedStatError> {
    let (id_raw, rest) = after_prefix
        .split_once(|c: char| c.is_ascii_whitespace())
        .ok_or(SchedStatError::InvalidRow)?;
    let cpu = id_raw
        .parse::<u32>()
        .map_err(|_| SchedStatError::InvalidRow)?;
    let counters_raw = rest.trim();
    if validate_counters(counters_raw)? == 0 {
        return Err(SchedStatError::InvalidRow);
    }
    Ok(CpuStat { cpu, counters_raw })
}

fn parse_domain(after_prefix: &str, cpu: Option<u32>) -> Result<DomainStat<'_>, SchedStatError> {
    let (id_raw, after_id) = after_prefix
        .split_once(|c: char| c.is_ascii_whitespace())
        .ok_or(SchedStatError::InvalidRow)?;
    let domain = id_raw
        .parse::<u32>()
        .map_err(|_| SchedStatError::InvalidRow)?;

    let trimmed = after_id.trim_start();
    let (cpumask, raw_counters) = trimmed
        .split_once(|c: char| c.is_ascii_whitespace())
        .ok_or(SchedStatError::InvalidRow)?;
    if cpumask.is_empty()
        || !cpumask
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ',')
    {
        return Err(SchedStatError::InvalidRow);
    }
    let counters_raw = raw_counters.trim();
    if validate_counters(counters_raw)? == 0 {
        return Err(SchedStatError::InvalidRow);
    }

    Ok(DomainStat {
        cpu,
        domain,
        cpumask,
        counters_raw,
    })
}
