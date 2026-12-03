//! Version ordering for the ecosystems ByteCheck reads.
//!
//! OSV.dev decides whether a version is affected. These comparisons only choose which
//! published fix to recommend, and every recommendation is checked with OSV.dev again, so an
//! unusual version string can make advice less precise but never silently wrong.

use std::cmp::Ordering;

use crate::Ecosystem;

/// Compares two versions of the same package.
pub fn compare(eco: Ecosystem, a: &str, b: &str) -> Ordering {
    let (a, b) = (clean(a), clean(b));
    match eco {
        Ecosystem::Npm | Ecosystem::CratesIo | Ecosystem::Go => {
            match (semver::Version::parse(a), semver::Version::parse(b)) {
                (Ok(x), Ok(y)) => x.cmp_precedence(&y),
                _ => generic(a, b),
            }
        }
        Ecosystem::PyPI => match (Pep440::parse(a), Pep440::parse(b)) {
            (Some(x), Some(y)) => x.cmp(&y),
            _ => generic(a, b),
        },
        _ => generic(a, b),
    }
}

/// The later of two versions.
pub fn later<'a>(eco: Ecosystem, a: &'a str, b: &'a str) -> &'a str {
    if compare(eco, a, b) == Ordering::Less {
        b
    } else {
        a
    }
}

/// Whether going from `from` to `to` is likely to need code changes: a new major version,
/// or, for semver ecosystems, a new minor version while still below 1.0.
pub fn is_breaking(eco: Ecosystem, from: &str, to: &str) -> bool {
    let f = leading_numbers(clean(from));
    let t = leading_numbers(clean(to));
    let (fm, tm) = (f.first().copied().unwrap_or(0), t.first().copied().unwrap_or(0));
    if tm != fm {
        return tm > fm;
    }
    let semverish = matches!(eco, Ecosystem::Npm | Ecosystem::CratesIo | Ecosystem::Go);
    semverish && fm == 0 && t.get(1).copied().unwrap_or(0) > f.get(1).copied().unwrap_or(0)
}

fn clean(v: &str) -> &str {
    let v = v.trim();
    v.strip_prefix(['v', 'V']).unwrap_or(v)
}

fn leading_numbers(v: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for part in v.split('.') {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        let Ok(n) = digits.parse() else { break };
        out.push(n);
        if digits.len() != part.len() {
            break;
        }
    }
    out
}

// ------------------------------------------------------------------ generic ordering

#[derive(Debug, PartialEq, Eq)]
enum Tok {
    Num(u64),
    Word(String),
}

fn flush(cur: &mut String, digit: bool, out: &mut Vec<Tok>) {
    if cur.is_empty() {
        return;
    }
    if digit {
        out.push(Tok::Num(cur.parse().unwrap_or(u64::MAX)));
    } else {
        let w = cur.to_ascii_lowercase();
        // Maven-style qualifiers that mean "the release itself".
        if !matches!(w.as_str(), "final" | "ga" | "release") {
            out.push(Tok::Word(w));
        }
    }
    cur.clear();
}

fn tokens(v: &str) -> Vec<Tok> {
    let v = v.split('+').next().unwrap_or(v);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut digit = false;
    for c in v.chars() {
        if c.is_ascii_alphanumeric() {
            let d = c.is_ascii_digit();
            if !cur.is_empty() && d != digit {
                flush(&mut cur, digit, &mut out);
            }
            digit = d;
            cur.push(c);
        } else {
            flush(&mut cur, digit, &mut out);
        }
    }
    flush(&mut cur, digit, &mut out);
    out
}

/// Numbers compare numerically; a trailing word marks a pre-release (`1.0-beta` < `1.0`).
fn generic(a: &str, b: &str) -> Ordering {
    let (ta, tb) = (tokens(a), tokens(b));
    for i in 0..ta.len().max(tb.len()) {
        let o = match (ta.get(i), tb.get(i)) {
            (Some(Tok::Num(x)), Some(Tok::Num(y))) => x.cmp(y),
            (Some(Tok::Word(x)), Some(Tok::Word(y))) => x.cmp(y),
            (Some(Tok::Num(_)), Some(Tok::Word(_))) => Ordering::Greater,
            (Some(Tok::Word(_)), Some(Tok::Num(_))) => Ordering::Less,
            (Some(Tok::Num(0)), None) | (None, Some(Tok::Num(0))) => Ordering::Equal,
            (Some(Tok::Num(_)), None) => Ordering::Greater,
            (None, Some(Tok::Num(_))) => Ordering::Less,
            (Some(Tok::Word(_)), None) => Ordering::Less,
            (None, Some(Tok::Word(_))) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

// ------------------------------------------------------------------ PEP 440 (Python)

/// Fields compare in order. `pre` is (phase, n): dev-only releases are -1, alpha 0, beta 1,
/// release candidate 2, final 3. `dev` is (0, n) for a dev release, (1, 0) otherwise.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Pep440 {
    epoch: u64,
    release: Vec<u64>,
    pre: (i8, u64),
    post: i64,
    dev: (u8, u64),
}

impl Pep440 {
    fn parse(s: &str) -> Option<Self> {
        let lower = s.trim().to_ascii_lowercase();
        let s = lower.strip_prefix('v').unwrap_or(&lower);
        let s = s.split('+').next()?;
        let (epoch, rest) = match s.split_once('!') {
            Some((e, r)) => (e.parse().ok()?, r),
            None => (0, s),
        };
        let (release_str, mut tail) = split_release(rest)?;
        let mut release: Vec<u64> = release_str.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
        while release.len() > 1 && release.last() == Some(&0) {
            release.pop();
        }
        let (mut pre, mut post, mut dev) = (None, None, None);
        while !tail.is_empty() {
            let dash = tail.starts_with('-');
            tail = tail.trim_start_matches(['.', '-', '_']);
            if tail.is_empty() {
                break;
            }
            const PRE: &[(&str, i8)] =
                &[("alpha", 0), ("beta", 1), ("preview", 2), ("pre", 2), ("rc", 2), ("a", 0), ("b", 1), ("c", 2)];
            if let Some((phase, rest)) = strip_word(tail, PRE) {
                let (n, rest) = number(rest);
                pre = Some((phase, n));
                tail = rest;
            } else if let Some((_, rest)) = strip_word(tail, &[("post", 0), ("rev", 0), ("r", 0)]) {
                let (n, rest) = number(rest);
                post = Some(n);
                tail = rest;
            } else if let Some(rest) = tail.strip_prefix("dev") {
                let (n, rest) = number(rest);
                dev = Some(n);
                tail = rest;
            } else if dash && tail.starts_with(|c: char| c.is_ascii_digit()) {
                let (n, rest) = number(tail);
                post = Some(n);
                tail = rest;
            } else {
                return None;
            }
        }
        let pre_key = match (pre, post, dev) {
            (Some(p), _, _) => p,
            (None, None, Some(_)) => (-1, 0),
            _ => (3, 0),
        };
        Some(Pep440 {
            epoch,
            release,
            pre: pre_key,
            post: post.map_or(-1, |n| n.min(i64::MAX as u64) as i64),
            dev: dev.map_or((1, 0), |n| (0, n)),
        })
    }
}

/// Splits "1.2.3rc1" into ("1.2.3", "rc1"). A dot followed by a non-digit stays in the tail.
fn split_release(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    let (mut i, mut end) = (0, 0);
    while i < b.len() {
        if b[i].is_ascii_digit() {
            i += 1;
            end = i;
        } else if b[i] == b'.' && end == i && i > 0 && b.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        } else {
            break;
        }
    }
    (end > 0).then(|| (&s[..end], &s[end..]))
}

fn strip_word<'a>(s: &'a str, words: &[(&str, i8)]) -> Option<(i8, &'a str)> {
    words.iter().find_map(|(w, p)| s.strip_prefix(w).map(|r| (*p, r)))
}

fn number(s: &str) -> (u64, &str) {
    let t = s.trim_start_matches(['.', '-', '_']);
    let end = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    if end == 0 {
        (0, s)
    } else {
        (t[..end].parse().unwrap_or(u64::MAX), &t[end..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ecosystem::*;

    fn lt(eco: Ecosystem, a: &str, b: &str) {
        assert_eq!(compare(eco, a, b), Ordering::Less, "{a} < {b} ({eco:?})");
        assert_eq!(compare(eco, b, a), Ordering::Greater, "{b} > {a} ({eco:?})");
    }

    #[test]
    fn semver_ecosystems() {
        lt(Npm, "4.17.15", "4.17.21");
        lt(Npm, "1.0.0-beta.2", "1.0.0");
        lt(CratesIo, "0.9.9", "0.10.0");
        lt(Go, "v0.3.0", "0.3.3");
        assert_eq!(compare(Go, "v1.2.3", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn python_versions() {
        lt(PyPI, "3.2", "3.2.25");
        lt(PyPI, "1.0.dev1", "1.0a1");
        lt(PyPI, "1.0a1", "1.0b2");
        lt(PyPI, "1.0rc1", "1.0");
        lt(PyPI, "1.0", "1.0.post1");
        lt(PyPI, "1.0.post1.dev1", "1.0.post1");
        lt(PyPI, "2.9", "2.10");
        lt(PyPI, "1!0.1", "1!1.0");
        lt(PyPI, "9.0", "1!0.1");
        assert_eq!(compare(PyPI, "1.0", "1.0.0"), Ordering::Equal);
    }

    #[test]
    fn other_ecosystems() {
        lt(Maven, "2.13.4", "2.13.4.2");
        lt(Maven, "1.2.3-SNAPSHOT", "1.2.3");
        lt(NuGet, "12.0.3", "13.0.1");
        lt(RubyGems, "1.13.0.rc1", "1.13.0");
        assert_eq!(compare(Maven, "5.3.20.RELEASE", "5.3.20"), Ordering::Equal);
    }

    #[test]
    fn breaking_changes() {
        assert!(is_breaking(Npm, "3.3.6", "4.0.0"));
        assert!(!is_breaking(Npm, "4.17.15", "4.17.21"));
        assert!(is_breaking(CratesIo, "0.3.1", "0.4.0"));
        assert!(!is_breaking(PyPI, "0.3.1", "0.4.0"));
        assert!(!is_breaking(Go, "v1.2.0", "1.9.0"));
    }
}
