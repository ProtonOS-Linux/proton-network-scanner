//! Offline vulnerability database ("pack"), for computers without internet.
//!
//! **How it works**
//! 1. On a computer with internet, *Database → Download / update* asks NVD for
//!    every CVE of every product the scanner can recognise (OpenSSH, Apache,
//!    nginx, OpenSSL, MySQL, Redis… — see [`PRODUCTS`]), all versions, with the
//!    exact version ranges each CVE affects, plus EPSS scores from FIRST and the
//!    CISA KEV flag. That is a few thousand CVEs, about 1–3 MB compressed.
//! 2. The pack is installed in the user's data folder and can be **exported**
//!    to a file (`proton-vulndb-YYYYMMDD-HHMMSS.json.gz`), copied to the
//!    offline computer (USB stick, file share) and **imported** there.
//! 3. When the scan's CVE source is *Offline database* — or *Online* but NVD
//!    cannot be reached — detected versions are matched against the pack's
//!    version ranges locally ([`super::nvd::CpeRule::matches`]). Nothing is
//!    sent anywhere.
//!
//! Update the pack regularly (weekly is a good habit): new CVEs appear daily,
//! and EPSS scores change every day.
//!
//! Security: an imported pack may come from anywhere, so it is treated as
//! untrusted input — size-limited (32 MB compressed, 128 MB unpacked), read
//! one record at a time so a crafted file can't fill the memory, and every field is validated exactly like data from NVD
//! (CVE id format, scores clamped, text cleaned and capped, only http(s)
//! links). The installed copy is written atomically (new file + rename).

use std::cell::Cell;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};

use super::detect::clean;
use super::nvd::{CpeRule, CveRecord, VulnDb, is_cve_id};
use super::score::{Cvss, Epss};

/// Every (NVD vendor, NVD product) the service detector can report.
pub const PRODUCTS: &[(&str, &str)] = &[
    ("openbsd", "openssh"),
    ("dropbear_ssh_project", "dropbear_ssh"),
    ("apache", "http_server"),
    ("f5", "nginx"),
    ("nginx", "nginx"),
    ("lighttpd", "lighttpd"),
    ("microsoft", "internet_information_services"),
    ("openssl", "openssl"),
    ("php", "php"),
    ("webmin", "webmin"),
    ("eclipse", "jetty"),
    ("openresty", "openresty"),
    ("gunicorn", "gunicorn"),
    ("palletsprojects", "werkzeug"),
    ("beasts", "vsftpd"),
    ("proftpd", "proftpd"),
    ("filezilla-project", "filezilla_server"),
    ("exim", "exim"),
    ("sendmail", "sendmail"),
    ("mariadb", "mariadb"),
    ("oracle", "mysql"),
    ("redis", "redis"),
    ("memcached", "memcached"),
    ("elastic", "elasticsearch"),
    ("mobyproject", "moby"),
];

/// NVD lists some products under two vendors over time (nginx moved to F5).
pub fn aliases(vendor: &str, product: &str) -> Vec<(String, String)> {
    let mut v = vec![(vendor.to_string(), product.to_string())];
    if (vendor, product) == ("f5", "nginx") {
        v.push(("nginx".into(), "nginx".into()));
    }
    v
}

/// Marker every database file must carry.
const FORMAT: &str = "proton-vulndb";
/// Largest compressed file accepted.
const MAX_PACKED: u64 = 32 * 1024 * 1024;
/// Largest unpacked size accepted (gzip-bomb protection).
const MAX_UNPACKED: u64 = 128 * 1024 * 1024;
/// Most CVEs in a database (a real one has a few thousand).
const MAX_CVES: usize = 100_000;
/// Most version rules in a whole database.
const MAX_RULES: usize = 1_000_000;
/// Most JSON values in one CVE record (about 11,000 version rules).
const MAX_RECORD_VALUES: usize = 100_000;
/// Error text for a file over one of these limits.
const TOO_BIG: &str = "the database file is too large";

/// A loaded offline database.
pub struct OfflineDb {
    /// When it was downloaded (Unix seconds).
    pub created: u64,
    pub cves: Vec<CveRecord>,
}

/// Short description of the installed database (kept in a small side file,
/// so the app can show it without loading the whole pack).
#[derive(Clone, Debug, PartialEq)]
pub struct DbInfo {
    pub created: u64,
    pub cves: usize,
}

impl DbInfo {
    /// "3 634 CVEs · updated 2026-11-04".
    pub fn label(&self) -> String {
        format!("{} CVEs, updated {}", self.cves, date(self.created))
    }
    /// Hours since the database was downloaded.
    pub fn age_hours(&self) -> u64 {
        now().saturating_sub(self.created) / 3_600
    }
    /// Days since the database was downloaded.
    pub fn age_days(&self) -> u64 {
        now().saturating_sub(self.created) / 86_400
    }
}

/// The app's data folder (holds the installed database).
pub fn data_dir() -> Option<PathBuf> {
    dirs::data_local_dir().map(|d| d.join("proton-ip-scanner"))
}

/// Path of the installed database file.
pub fn installed_path() -> Option<PathBuf> {
    data_dir().map(|d| d.join("vulndb.json.gz"))
}

/// Path of the small file describing the installed database.
fn info_path() -> Option<PathBuf> {
    data_dir().map(|d| d.join("vulndb-info.json"))
}

/// Information about the installed database, if there is one.
pub fn installed_info() -> Option<DbInfo> {
    let v: Value = serde_json::from_slice(&fs::read(info_path()?).ok()?).ok()?;
    Some(DbInfo { created: v["created"].as_u64()?, cves: v["cves"].as_u64()? as usize })
}

impl OfflineDb {
    /// Load the installed database (`Ok(None)` if none is installed).
    pub fn load_installed() -> Result<Option<OfflineDb>, String> {
        let Some(p) = installed_path().filter(|p| p.exists()) else { return Ok(None) };
        OfflineDb::load_file(&p).map(Some)
    }

    /// Load and validate a pack file (installed or to be imported).
    pub fn load_file(path: &Path) -> Result<OfflineDb, String> {
        let meta = fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if meta.len() > MAX_PACKED {
            return Err("the file is too large to be a Proton vulnerability database".into());
        }
        let packed = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        OfflineDb::from_bytes(&packed)
    }

    /// Unpack and validate a database file (untrusted input: every record is checked).
    pub fn from_bytes(packed: &[u8]) -> Result<OfflineDb, String> {
        // Unpacked and read as a stream: the whole text is never in memory.
        let text = std::io::BufReader::new(flate2::read::GzDecoder::new(packed).take(MAX_UNPACKED));
        let mut json = serde_json::Deserializer::from_reader(text);
        let pack = PackReader.deserialize(&mut json).map_err(|e| {
            if e.is_io() {
                "not a Proton vulnerability database (bad gzip data)".to_string()
            } else if e.to_string().starts_with(TOO_BIG) {
                TOO_BIG.to_string()
            } else {
                "the database file is damaged (bad JSON)".to_string()
            }
        })?;
        if pack.format != FORMAT || pack.version != 1 {
            return Err("not a Proton vulnerability database (wrong format)".into());
        }
        let created = pack.created.as_u64().ok_or("the database has no creation date")?;
        let cves = pack.cves;
        if cves.is_empty() {
            return Err("the database contains no CVEs".into());
        }
        Ok(OfflineDb { created, cves })
    }

    /// Compressed pack bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let doc = json!({
            "format": FORMAT,
            "version": 1,
            "created": self.created,
            "generator": concat!("Proton IP Scanner ", env!("CARGO_PKG_VERSION")),
            "cves": self.cves.iter().map(record_to_json).collect::<Vec<_>>(),
        });
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let _ = std::io::Write::write_all(&mut enc, doc.to_string().as_bytes());
        enc.finish().unwrap_or_default()
    }

    /// Summary (creation date, number of CVEs) of this database.
    pub fn info(&self) -> DbInfo {
        DbInfo { created: self.created, cves: self.cves.len() }
    }

    /// Make this the installed database (atomic replace).
    pub fn install(&self) -> Result<DbInfo, String> {
        let dir = data_dir().ok_or("no data folder for this user")?;
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let bytes = self.to_bytes();
        write_atomic(&dir.join("vulndb.json.gz"), &bytes)?;
        let info = self.info();
        write_atomic(
            &dir.join("vulndb-info.json"),
            json!({"created": info.created, "cves": info.cves}).to_string().as_bytes(),
        )?;
        Ok(info)
    }

    /// A CVE by id, if the database has it.
    pub fn by_id(&self, id: &str) -> Option<CveRecord> {
        self.cves.iter().find(|c| c.id == id).cloned()
    }

    /// CVEs whose version rules cover this product CPE
    /// (`cpe:2.3:a:vendor:product:version:update:…`).
    pub fn lookup(&self, cpe: &str) -> Vec<CveRecord> {
        let p: Vec<&str> = cpe.split(':').collect();
        let (Some(v), Some(pr), Some(ver), Some(upd)) = (p.get(3), p.get(4), p.get(5), p.get(6)) else { return vec![] };
        let names = aliases(v, pr);
        self.cves
            .iter()
            .filter(|c| c.rules.iter().any(|r| names.iter().any(|(nv, np)| r.matches(nv, np, ver, upd))))
            .cloned()
            .collect()
    }
}

impl OfflineDb {
    /// CVEs that could affect some version of these major families of a
    /// product (only an approximate version is known).
    pub fn lookup_family(&self, vendor: &str, product: &str, families: &[u64]) -> Vec<CveRecord> {
        let names = aliases(vendor, product);
        self.cves
            .iter()
            .filter(|c| c.rules.iter().any(|r| names.iter().any(|(nv, np)| r.may_match_family(nv, np, families))))
            .cloned()
            .collect()
    }
}

/// Delete the installed database.
pub fn uninstall() {
    for p in [installed_path(), info_path()].into_iter().flatten() {
        let _ = fs::remove_file(p);
    }
}

/// Download a fresh database from NVD + FIRST. `progress(done, total, label)`
/// is called before each product. Takes ~3 minutes without an NVD API key
/// (NVD's rate limit), well under a minute with one.
pub fn build(
    api_key: Option<String>,
    cancel: &AtomicBool,
    progress: &dyn Fn(usize, usize, &str),
) -> Result<OfflineDb, String> {
    let mut db = VulnDb::new(api_key);
    let mut by_id: HashMap<String, CveRecord> = HashMap::new();
    let total = PRODUCTS.len() + 1;
    for (i, (vendor, product)) in PRODUCTS.iter().enumerate() {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("stopped".into());
        }
        progress(i, total, &format!("NVD: {vendor} {product}"));
        for r in db.cves_for_product(vendor, product, cancel)? {
            // Keep only the rules that concern products we can detect.
            let rules: Vec<CpeRule> = r
                .rules
                .iter()
                .filter(|x| PRODUCTS.iter().any(|(v, p)| x.vendor == *v && x.product == *p))
                .cloned()
                .collect();
            if rules.is_empty() {
                continue;
            }
            let entry = by_id.entry(r.id.clone()).or_insert_with(|| CveRecord { rules: Vec::new(), ..r.clone() });
            for rule in rules {
                if !entry.rules.contains(&rule) {
                    entry.rules.push(rule);
                }
            }
        }
    }
    progress(PRODUCTS.len(), total, "FIRST: EPSS scores");
    let mut ids: Vec<String> = by_id.keys().cloned().collect();
    ids.sort();
    let epss = db.epss(&ids, cancel)?;
    let mut cves: Vec<CveRecord> = by_id.into_values().collect();
    for c in &mut cves {
        c.epss = epss.get(&c.id).copied();
    }
    cves.sort_by(|a, b| a.id.cmp(&b.id));
    if cves.is_empty() {
        return Err("NVD returned no CVEs".into());
    }
    Ok(OfflineDb { created: now(), cves })
}

/// Pack files the user may want to import: `proton-vulndb-*.json.gz` in the
/// Documents and Downloads folders, newest first.
pub fn import_candidates() -> Vec<PathBuf> {
    let mut out: Vec<(SystemTime, PathBuf)> = Vec::new();
    for dir in [dirs::document_dir(), dirs::download_dir(), dirs::home_dir()].into_iter().flatten() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("proton-vulndb")
                && name.ends_with(".json.gz")
                && e.file_type().is_ok_and(|t| t.is_file())
            {
                let t = e.metadata().and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH);
                out.push((t, e.path()));
            }
        }
    }
    out.sort_by_key(|e| std::cmp::Reverse(e.0));
    out.dedup_by(|a, b| a.1 == b.1);
    out.into_iter().map(|(_, p)| p).take(20).collect()
}

/// Copy the installed database to the Documents folder for another computer.
pub fn export_installed() -> Result<PathBuf, String> {
    let p = installed_path().filter(|p| p.exists()).ok_or("no offline database is installed yet")?;
    let bytes = fs::read(p).map_err(|e| e.to_string())?;
    crate::export::save_bytes("proton-vulndb", "json.gz", &bytes).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Serialisation (compact field names keep the file small)
// ---------------------------------------------------------------------------

/// The parts of a database file, as read (not validated yet, except the records).
#[derive(Default)]
struct Pack {
    format: Value,
    version: Value,
    created: Value,
    cves: Vec<CveRecord>,
}

/// Reads the outer object of a database file.
struct PackReader;

impl<'de> DeserializeSeed<'de> for PackReader {
    type Value = Pack;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Pack, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for PackReader {
    type Value = Pack;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a vulnerability database")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Pack, A::Error> {
        let mut pack = Pack::default();
        let few = Cell::new(100);
        while let Some(key) = m.next_key::<String>()? {
            match key.as_str() {
                "format" => pack.format = m.next_value_seed(LimitedValue(&few))?,
                "version" => pack.version = m.next_value_seed(LimitedValue(&few))?,
                "created" => pack.created = m.next_value_seed(LimitedValue(&few))?,
                "cves" => pack.cves = m.next_value_seed(RecordsReader)?,
                _ => {
                    m.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(pack)
    }
}

/// Reads the list of CVEs, checking and shrinking each record before the next one is read.
struct RecordsReader;

impl<'de> DeserializeSeed<'de> for RecordsReader {
    type Value = Vec<CveRecord>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Vec<CveRecord>, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for RecordsReader {
    type Value = Vec<CveRecord>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of CVEs")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Vec<CveRecord>, A::Error> {
        let mut out = Vec::new();
        let mut rules = 0;
        loop {
            let left = Cell::new(MAX_RECORD_VALUES);
            let Some(v) = s.next_element_seed(LimitedValue(&left))? else { return Ok(out) };
            if let Some(r) = record_from_json(&v) {
                rules += r.rules.len();
                if out.len() >= MAX_CVES || rules > MAX_RULES {
                    return Err(A::Error::custom(TOO_BIG));
                }
                out.push(r);
            }
        }
    }
}

/// Reads any JSON value like `Value` does, but gives up after a number of values. A few bytes of
/// JSON (`[],[],[]…`) can otherwise take twenty times as much memory.
struct LimitedValue<'a>(&'a Cell<usize>);

impl LimitedValue<'_> {
    /// Count one value.
    fn count<E: serde::de::Error>(&self) -> Result<(), E> {
        self.0.set(self.0.get().checked_sub(1).ok_or_else(|| E::custom(TOO_BIG))?);
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for LimitedValue<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        self.count()?;
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for LimitedValue<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = s.next_element_seed(LimitedValue(self.0))? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(k) = m.next_key::<String>()? {
            out.insert(k, m.next_value_seed(LimitedValue(self.0))?);
        }
        Ok(Value::Object(out))
    }
}

/// One CVE record as JSON for writing a database file.
fn record_to_json(c: &CveRecord) -> Value {
    json!({
        "id": c.id, "d": c.description, "kev": c.kev, "p": c.published, "r": c.references, "s": c.solution,
        "cv": c.cvss.as_ref().map(|x| json!([x.version, x.score, x.vector])),
        "e": c.epss.map(|e| json!([e.probability, e.percentile])),
        "m": c.rules.iter().map(|r| json!([r.vendor, r.product, r.version, r.update, r.start_incl, r.start_excl, r.end_incl, r.end_excl])).collect::<Vec<_>>(),
    })
}

/// Parse one record from a pack, validating every field (packs are untrusted).
fn record_from_json(c: &Value) -> Option<CveRecord> {
    let id = c["id"].as_str().filter(|s| is_cve_id(s))?;
    let text = |k: &str, max: usize| c[k].as_str().map(|s| clean(s, max));
    let cvss = c["cv"].as_array().and_then(|a| {
        Some(Cvss {
            version: clean(a.first()?.as_str()?, 4),
            score: (a.get(1)?.as_f64()? as f32).clamp(0.0, 10.0),
            vector: clean(a.get(2)?.as_str()?, 200),
        })
    });
    let epss = c["e"].as_array().and_then(|a| {
        Some(Epss {
            probability: (a.first()?.as_f64()? as f32).clamp(0.0, 1.0),
            percentile: (a.get(1)?.as_f64()? as f32).clamp(0.0, 1.0),
        })
    });
    let rules = c["m"]
        .as_array()
        .into_iter()
        .flatten()
        .take(2_000)
        .filter_map(|m| {
            let a = m.as_array()?;
            let s = |i: usize| a.get(i).and_then(|v| v.as_str()).map(|v| clean(v, 40));
            Some(CpeRule {
                vendor: s(0)?,
                product: s(1)?,
                version: s(2)?,
                update: s(3)?,
                start_incl: s(4),
                start_excl: s(5),
                end_incl: s(6),
                end_excl: s(7),
            })
        })
        .collect();
    Some(CveRecord {
        id: id.into(),
        description: text("d", 2_000).unwrap_or_default(),
        cvss,
        kev: c["kev"].as_bool().unwrap_or(false),
        published: text("p", 10),
        references: c["r"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|u| u.as_str())
            .filter(|u| (u.starts_with("https://") || u.starts_with("http://")) && u.len() <= 300)
            .take(5)
            .map(|u| clean(u, 300))
            .collect(),
        solution: text("s", 500),
        rules,
        epss,
    })
}

/// Write a file atomically: new temporary file, then rename over the old one.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let res = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, bytes))
        .and_then(|_| fs::rename(&tmp, path));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res.map_err(|e| format!("could not save the database: {e}"))
}

/// Current time in seconds since 1970.
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Unix seconds → "2026-11-03".
pub fn date(secs: u64) -> String {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> OfflineDb {
        let rule = |v: &str, p: &str, end: &str| CpeRule {
            vendor: v.into(),
            product: p.into(),
            version: "*".into(),
            update: "*".into(),
            end_excl: Some(end.into()),
            ..Default::default()
        };
        let rec = |id: &str, rules: Vec<CpeRule>| CveRecord {
            id: id.into(),
            description: "test".into(),
            cvss: Some(Cvss { version: "3.1".into(), score: 8.1, vector: "CVSS:3.1/AV:N".into() }),
            kev: id.ends_with('1'),
            published: Some("2024-07-01".into()),
            references: vec!["https://example.com/a".into()],
            solution: None,
            rules,
            epss: Some(Epss { probability: 0.4, percentile: 0.97 }),
        };
        OfflineDb {
            created: 1_793_419_506,
            cves: vec![
                rec("CVE-2024-0001", vec![rule("openbsd", "openssh", "9.8p1")]),
                rec("CVE-2024-0002", vec![rule("nginx", "nginx", "1.20.1")]),
                rec("CVE-2024-0003", vec![rule("apache", "http_server", "2.4.50")]),
                rec(
                    "CVE-2017-7491",
                    vec![CpeRule { start_incl: Some("4.0.0".into()), ..rule("samba", "samba", "4.6.4") }],
                ),
                rec(
                    "CVE-2015-0242",
                    vec![CpeRule {
                        start_incl: Some("3.0.0".into()),
                        end_excl: None,
                        end_incl: Some("3.6.25".into()),
                        ..rule("samba", "samba", "")
                    }],
                ),
            ],
        }
    }

    #[test]
    fn roundtrip_and_lookup() {
        let db = OfflineDb::from_bytes(&sample().to_bytes()).unwrap();
        assert_eq!(db.cves.len(), 5);
        assert_eq!(db.cves[0], sample().cves[0]);
        let hits = db.lookup("cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*");
        assert_eq!(hits.len(), 1);
        assert!(db.lookup("cpe:2.3:a:openbsd:openssh:9.9:p1:*:*:*:*:*:*").is_empty());
        // nginx detected as f5:nginx still matches CVEs filed under nginx:nginx.
        assert_eq!(db.lookup("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*").len(), 1);
        assert!(db.lookup("garbage").is_empty());
    }

    /// Approximate versions: which CVEs *could* apply to a version family.
    #[test]
    fn family_lookup() {
        let db = sample();
        let ids = |f: &[u64]| db.lookup_family("samba", "samba", f).into_iter().map(|c| c.id).collect::<Vec<_>>();
        assert_eq!(ids(&[4]), ["CVE-2017-7491"]);
        assert_eq!(ids(&[3]), ["CVE-2015-0242"]);
        assert_eq!(ids(&[3, 4]).len(), 2);
        assert!(ids(&[5]).is_empty());
        // Exact-version lookups are unchanged: a patched 4.15 matches nothing.
        assert!(db.lookup("cpe:2.3:a:samba:samba:4.15.13:*:*:*:*:*:*:*").is_empty());
        let r = &db.lookup_family("samba", "samba", &[4])[0].rules[0];
        assert_eq!(r.fixed_text().as_deref(), Some("fixed in 4.6.4"));
    }

    #[test]
    fn hostile_packs_are_rejected_or_cleaned() {
        assert!(OfflineDb::from_bytes(b"not gzip").is_err());
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut enc, br#"{"format":"other","version":1,"created":1,"cves":[]}"#).unwrap();
        assert!(OfflineDb::from_bytes(&enc.finish().unwrap()).is_err());
        let evil = json!({"format": FORMAT, "version": 1, "created": 5, "cves": [
            {"id": "CVE-2024-0009", "d": "x\u{1b}[31m", "cv": ["3.1", 99.0, "v"], "e": [7.0, -1.0], "r": ["javascript:alert(1)", "https://ok.example"], "m": [["a","b","*","*",null,null,null,"2"]]},
            {"id": "../../etc/passwd"}
        ]});
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut enc, evil.to_string().as_bytes()).unwrap();
        let db = OfflineDb::from_bytes(&enc.finish().unwrap()).unwrap();
        assert_eq!(db.cves.len(), 1);
        let c = &db.cves[0];
        assert_eq!(c.cvss.as_ref().unwrap().score, 10.0);
        assert_eq!(c.epss.unwrap().probability, 1.0);
        assert_eq!(c.references, vec!["https://ok.example".to_string()]);
        assert!(!c.description.contains('\u{1b}'));
    }

    /// A tiny file that unpacks to something huge is refused early (review 2026-12-30, N4).
    #[test]
    fn oversized_packs_are_refused() {
        let pack = |cves: &str| {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            let doc = format!(r#"{{"created":1,"cves":[{cves}],"format":"{FORMAT}","version":1}}"#);
            std::io::Write::write_all(&mut enc, doc.as_bytes()).unwrap();
            OfflineDb::from_bytes(&enc.finish().unwrap()).err()
        };
        // One record with millions of empty lists.
        let bomb = format!(r#"{{"id":"CVE-2024-0001","m":[{}[]]}}"#, "[],".repeat(5_000_000));
        assert_eq!(pack(&bomb).as_deref(), Some(TOO_BIG));
        // Too many records.
        let many = vec![r#"{"id":"CVE-2024-0001"}"#; MAX_CVES + 1].join(",");
        assert_eq!(pack(&many).as_deref(), Some(TOO_BIG));
        assert_eq!(pack(r#"{"id":"CVE-2024-0001"}"#), None);
    }

    /// Writes a small sample pack when `PROTON_PACK_OUT` is set (used to test
    /// `--import-db` and offline scans end to end).
    #[test]
    fn write_sample_pack() {
        if let Ok(path) = std::env::var("PROTON_PACK_OUT") {
            std::fs::write(path, sample().to_bytes()).unwrap();
        }
    }

    #[test]
    fn dates() {
        assert_eq!(date(1_793_419_506), "2026-10-31");
        assert_eq!(date(0), "1970-01-01");
    }
}
