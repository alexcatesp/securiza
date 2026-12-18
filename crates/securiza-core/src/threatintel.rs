//! Reputación de conexiones: cruza las IP remotas con listas públicas de infraestructura
//! maliciosa (servidores de control de botnets, redes de atacantes).
//!
//! - Es opcional: solo descarga si el usuario lo activa (las listas se piden a abuse.ch y GitHub).
//! - Solo se descargan listas públicas; nunca se envía nada del equipo (ni IP ni conexiones).
//! - Solo IPv4 por ahora: las listas de FireHOL level1 y Feodo son IPv4.
//! - Las listas se guardan en caché en disco para funcionar sin conexión y no repetir descargas.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// Una lista pública de IP maliciosas.
pub struct Feed {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
}

pub const FEEDS: &[Feed] = &[
    Feed {
        id: "feodo",
        name: "abuse.ch Feodo Tracker",
        url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    },
    Feed {
        id: "firehol1",
        name: "FireHOL level 1",
        url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    },
];

/// Las listas se consideran vigentes durante este tiempo.
const MAX_AGE: Duration = Duration::from_secs(12 * 3600);
/// Tamaño máximo aceptado por lista, para no llenar memoria con una respuesta absurda.
const MAX_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedStatus {
    pub id: String,
    pub name: String,
    pub url: String,
    /// Rangos IPv4 cargados (tras fusionar solapes).
    pub entries: usize,
    pub updated_at: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ThreatStatus {
    pub feeds: Vec<FeedStatus>,
}

struct Loaded {
    status: FeedStatus,
    /// Rangos [inicio, fin] ordenados y sin solapes.
    ranges: Vec<(u32, u32)>,
}

#[derive(Default)]
pub struct ThreatDb {
    feeds: Vec<Loaded>,
}

/// Interpreta una lista: una IP o CIDR por línea, `#` empieza un comentario. Ignora IPv6 y
/// líneas mal formadas. Devuelve rangos ordenados y fusionados.
pub fn parse_feed(text: &str) -> Vec<(u32, u32)> {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        // Algunas listas añaden columnas tras la IP (p. ej. "1.2.3.0/24 ; SBL123").
        let token = line.split([' ', '\t', ';', ',']).next().unwrap_or("");
        let (addr, bits) = match token.split_once('/') {
            Some((a, b)) => match b.parse::<u32>() {
                Ok(b) if b <= 32 => (a, b),
                _ => continue,
            },
            None => (token, 32),
        };
        let Ok(ip) = addr.parse::<Ipv4Addr>() else { continue };
        let ip = u32::from(ip);
        let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
        let start = ip & mask;
        ranges.push((start, start | !mask));
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        match merged.last_mut() {
            Some(last) if s <= last.1.saturating_add(1) => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    merged
}

fn contains(ranges: &[(u32, u32)], ip: u32) -> bool {
    // Primer rango cuyo inicio es mayor que la IP; el anterior es el único candidato.
    let i = ranges.partition_point(|r| r.0 <= ip);
    i > 0 && ranges[i - 1].1 >= ip
}

impl ThreatDb {
    /// Identificadores de las listas que contienen esta IP (vacío si ninguna o si es IPv6).
    pub fn lookup(&self, ip: &IpAddr) -> Vec<String> {
        let v4 = match ip {
            IpAddr::V4(v4) => *v4,
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(m) => m,
                None => return Vec::new(),
            },
        };
        let n = u32::from(v4);
        self.feeds
            .iter()
            .filter(|f| contains(&f.ranges, n))
            .map(|f| f.status.id.clone())
            .collect()
    }

    pub fn status(&self) -> ThreatStatus {
        ThreatStatus { feeds: self.feeds.iter().map(|f| f.status.clone()).collect() }
    }

    pub fn is_empty(&self) -> bool {
        self.feeds.iter().all(|f| f.ranges.is_empty())
    }
}

fn cache_path(dir: &Path, feed: &Feed) -> std::path::PathBuf {
    dir.join(format!("threat-{}.txt", feed.id))
}

fn fetch(url: &str) -> Result<String, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .user_agent("securiza")
        .build();
    let resp = agent.get(url).call().map_err(|e| e.to_string())?;
    let mut body = String::new();
    resp.into_reader()
        .take(MAX_BYTES)
        .read_to_string(&mut body)
        .map_err(|e| e.to_string())?;
    Ok(body)
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

fn load_feed(dir: Option<&Path>, feed: &Feed, force: bool, download: bool) -> Loaded {
    let cache = dir.map(|d| cache_path(d, feed));
    let cached_at = cache.as_deref().and_then(modified);
    let fresh = cached_at
        .and_then(|t| t.elapsed().ok())
        .map(|age| age < MAX_AGE)
        .unwrap_or(false);

    let mut error = None;
    let mut text: Option<String> = None;
    let mut updated = cached_at;
    if download && (force || !fresh) {
        match fetch(feed.url) {
            Ok(body) => {
                if let Some(c) = &cache {
                    if let Some(parent) = c.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::write(c, &body);
                }
                updated = Some(SystemTime::now());
                text = Some(body);
            }
            Err(e) => error = Some(e),
        }
    }
    if text.is_none() {
        text = cache.as_deref().and_then(|c| std::fs::read_to_string(c).ok());
    }
    let ranges = text.as_deref().map(parse_feed).unwrap_or_default();
    Loaded {
        status: FeedStatus {
            id: feed.id.into(),
            name: feed.name.into(),
            url: feed.url.into(),
            entries: ranges.len(),
            updated_at: updated.map(|t| chrono::DateTime::<chrono::Local>::from(t).to_rfc3339()),
            error,
        },
        ranges,
    }
}

/// Carga las listas. `download = false` usa solo la caché (arranque sin red); con `force`
/// se descargan aunque la caché sea reciente.
pub fn load(cache_dir: Option<&Path>, force: bool, download: bool) -> ThreatDb {
    ThreatDb { feeds: FEEDS.iter().map(|f| load_feed(cache_dir, f, force, download)).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ips_cidrs_and_comments() {
        let r = parse_feed("# c\n1.2.3.4\n10.0.0.0/8 ; SBL1\n  \nbasura\n2001:db8::/32\n1.2.3.5 # x\n");
        // 1.2.3.4 y 1.2.3.5 son contiguos: se fusionan.
        assert_eq!(r, vec![(0x0102_0304, 0x0102_0305), (0x0a00_0000, 0x0aff_ffff)]);
    }

    #[test]
    fn lookup_finds_ranges_and_edges() {
        let db = ThreatDb {
            feeds: vec![Loaded {
                status: FeedStatus {
                    id: "t".into(),
                    name: "t".into(),
                    url: String::new(),
                    entries: 2,
                    updated_at: None,
                    error: None,
                },
                ranges: parse_feed("5.5.5.0/24\n9.9.9.9\n"),
            }],
        };
        let hit = |s: &str| db.lookup(&s.parse().unwrap());
        assert_eq!(hit("5.5.5.0"), vec!["t"]);
        assert_eq!(hit("5.5.5.255"), vec!["t"]);
        assert!(hit("5.5.6.0").is_empty());
        assert!(hit("5.5.4.255").is_empty());
        assert_eq!(hit("9.9.9.9"), vec!["t"]);
        assert!(hit("9.9.9.10").is_empty());
        assert_eq!(hit("::ffff:9.9.9.9"), vec!["t"]);
        assert!(hit("2001:db8::1").is_empty());
    }

    #[test]
    fn slash_zero_and_overlaps() {
        assert_eq!(parse_feed("0.0.0.0/0"), vec![(0, u32::MAX)]);
        assert_eq!(parse_feed("1.0.0.0/8\n1.2.0.0/16\n"), vec![(0x0100_0000, 0x01ff_ffff)]);
    }
}
