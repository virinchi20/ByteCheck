//! The OSV.dev client. OSV.dev (https://osv.dev, run by Google's open-source security team)
//! aggregates GitHub's advisories, the Python, Go, Rust and other ecosystem databases, and
//! the OpenSSF list of malicious packages.
//!
//! Only package names, ecosystems and versions are sent. Responses are treated as untrusted:
//! size-capped, and advisory ids are validated before they're used in a URL or file name.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Ecosystem;

pub const OSV_API: &str = "https://api.osv.dev";
/// OSV.dev accepts at most 1,000 queries per batch request.
const BATCH: usize = 1000;
const MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct Query {
    pub package: QueryPackage,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct QueryPackage {
    pub name: String,
    pub ecosystem: String,
}

impl Query {
    pub fn new(ecosystem: Ecosystem, name: &str, version: &str) -> Self {
        Query {
            package: QueryPackage { name: name.to_string(), ecosystem: ecosystem.osv_name().to_string() },
            version: version.to_string(),
            page_token: None,
        }
    }
}

/// An advisory id returned by a query, with when it last changed.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VulnRef {
    pub id: String,
    #[serde(default)]
    pub modified: Option<String>,
}

/// Where advisories come from. Implemented by [`OsvClient`], and by test doubles.
pub trait VulnDb: Sync {
    /// The advisories affecting each queried package version, in query order.
    fn query(&self, queries: &[Query]) -> Result<Vec<Vec<VulnRef>>>;
    /// One advisory in full. `modified` lets an unchanged cached copy be reused.
    fn vuln(&self, id: &str, modified: Option<&str>) -> Result<OsvVuln>;
}

/// The parts of an OSV advisory ByteCheck uses. See https://ossf.github.io/osv-schema/.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OsvVuln {
    pub id: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub details: Option<String>,
    #[serde(default)]
    pub aliases: Option<Vec<String>>,
    #[serde(default)]
    pub modified: Option<String>,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub withdrawn: Option<String>,
    #[serde(default)]
    pub severity: Option<Vec<OsvSeverity>>,
    #[serde(default)]
    pub affected: Option<Vec<OsvAffected>>,
    #[serde(default)]
    pub database_specific: Option<Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OsvSeverity {
    #[serde(rename = "type")]
    pub kind: String,
    pub score: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OsvAffected {
    #[serde(default)]
    pub package: Option<OsvPackage>,
    #[serde(default)]
    pub ranges: Option<Vec<OsvRange>>,
    #[serde(default)]
    pub versions: Option<Vec<String>>,
    #[serde(default)]
    pub database_specific: Option<Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OsvPackage {
    pub name: String,
    pub ecosystem: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OsvRange {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub events: Option<Vec<OsvEvent>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OsvEvent {
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub last_affected: Option<String>,
}

/// Advisory ids are short and plain (GHSA-xxxx-xxxx-xxxx, PYSEC-2021-1, MAL-2024-123, ...).
/// Anything else is refused before it reaches a URL or a file name.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

pub struct OsvClient {
    agent: ureq::Agent,
    base: String,
    cache: Option<PathBuf>,
}

#[derive(Deserialize, Default)]
struct BatchResult {
    #[serde(default)]
    vulns: Option<Vec<VulnRef>>,
    #[serde(default)]
    next_page_token: Option<String>,
}

fn net_err(e: ureq::Error) -> anyhow::Error {
    anyhow!("couldn't get data from OSV.dev: {e}")
}

impl OsvClient {
    /// `cache` is a folder for downloaded advisories, reused while they're unchanged.
    pub fn new(cache: Option<PathBuf>) -> Result<Self> {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        // Windows' own TLS and certificate store (SChannel), so networks that inspect TLS
        // with a company certificate keep working.
        let tls = TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent(concat!("ByteCheck/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();
        Ok(OsvClient { agent, base: OSV_API.to_string(), cache })
    }

    fn post_batch(&self, queries: &[Query]) -> Result<Vec<BatchResult>> {
        #[derive(Serialize)]
        struct Body<'a> {
            queries: &'a [Query],
        }
        #[derive(Deserialize)]
        struct Response {
            #[serde(default)]
            results: Vec<BatchResult>,
        }
        let mut resp = self.agent.post(format!("{}/v1/querybatch", self.base)).send_json(&Body { queries }).map_err(net_err)?;
        let r: Response = resp.body_mut().with_config().limit(MAX_RESPONSE_BYTES).read_json().map_err(net_err)?;
        if r.results.len() != queries.len() {
            bail!("OSV.dev returned {} results for {} packages", r.results.len(), queries.len());
        }
        Ok(r.results)
    }

    fn cache_file(&self, id: &str) -> Option<PathBuf> {
        self.cache.as_ref().map(|d| d.join(format!("{}.json", id.replace(':', "_"))))
    }
}

impl VulnDb for OsvClient {
    fn query(&self, queries: &[Query]) -> Result<Vec<Vec<VulnRef>>> {
        let mut out: Vec<Vec<VulnRef>> = vec![Vec::new(); queries.len()];
        for (chunk_no, chunk) in queries.chunks(BATCH).enumerate() {
            let mut pending: Vec<(usize, Query)> = chunk.iter().cloned().enumerate().map(|(i, q)| (chunk_no * BATCH + i, q)).collect();
            // A package with very many advisories is paged.
            for _ in 0..50 {
                if pending.is_empty() {
                    break;
                }
                let batch: Vec<Query> = pending.iter().map(|(_, q)| q.clone()).collect();
                let results = self.post_batch(&batch)?;
                let mut next = Vec::new();
                for ((idx, mut q), r) in pending.into_iter().zip(results) {
                    out[idx].extend(r.vulns.unwrap_or_default().into_iter().filter(|v| valid_id(&v.id)));
                    if let Some(token) = r.next_page_token.filter(|t| !t.is_empty()) {
                        q.page_token = Some(token);
                        next.push((idx, q));
                    }
                }
                pending = next;
            }
        }
        Ok(out)
    }

    fn vuln(&self, id: &str, modified: Option<&str>) -> Result<OsvVuln> {
        if !valid_id(id) {
            bail!("unexpected advisory id");
        }
        let cache_file = self.cache_file(id);
        if let Some(bytes) = cache_file.as_ref().and_then(|f| std::fs::read(f).ok()) {
            if let Ok(v) = serde_json::from_slice::<OsvVuln>(&bytes) {
                if v.id == id && (modified.is_none() || v.modified.as_deref() == modified) {
                    return Ok(v);
                }
            }
        }
        let mut resp = self.agent.get(format!("{}/v1/vulns/{id}", self.base)).call().map_err(net_err)?;
        let v: OsvVuln = resp.body_mut().with_config().limit(MAX_RESPONSE_BYTES).read_json().map_err(net_err)?;
        if let Some(f) = cache_file {
            if let Some(dir) = f.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Ok(bytes) = serde_json::to_vec(&v) {
                let _ = std::fs::write(f, bytes);
            }
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_validated() {
        assert!(valid_id("GHSA-29mw-wpgm-hmr9"));
        assert!(valid_id("RUSTSEC-2024-0436"));
        assert!(valid_id("DSA-1234-1:2"));
        assert!(!valid_id("../../evil"));
        assert!(!valid_id("a/b"));
        assert!(!valid_id(".hidden"));
        assert!(!valid_id(""));
    }

    #[test]
    fn advisories_parse_with_missing_and_null_fields() {
        let v: OsvVuln = serde_json::from_str(r#"{"id":"X-1","aliases":null,"affected":[{"package":{"name":"a","ecosystem":"npm"},"ranges":null}]}"#).unwrap();
        assert_eq!(v.id, "X-1");
        assert!(v.aliases.is_none());
    }

    /// Talks to the real OSV.dev. Run with `cargo test -p bytecheck-deps -- --ignored`.
    #[test]
    #[ignore]
    fn live_osv_query() {
        let c = OsvClient::new(None).unwrap();
        let r = c.query(&[Query::new(Ecosystem::Npm, "lodash", "4.17.15"), Query::new(Ecosystem::Npm, "lodash", "4.17.21")]).unwrap();
        assert!(!r[0].is_empty(), "lodash 4.17.15 has known advisories");
        let v = c.vuln(&r[0][0].id, None).unwrap();
        assert_eq!(v.id, r[0][0].id);
    }
}
