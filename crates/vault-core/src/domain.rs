//! Server-side domain parsing and public suffix list (eTLD+1) anti-phishing verification.

use crate::model::login::MatchType;
use url::Url;

/// Outcome of matching a page URL against a stored credential URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchOutcome {
    /// Domain match confirmed safe under specified matching rules.
    Matched,
    /// Host matches but scheme is insecure (`http://` instead of expected `https://`).
    InsecureHttpScheme,
    /// Origin rejected (different domain, subdomain mismatch, or phishing lookalike).
    Rejected,
}

/// Parsed URL components with Mozilla Public Suffix List resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDomain {
    /// Normalized lowercase scheme ("https", "http").
    pub scheme: String,
    /// Normalized lowercase host ("login.github.com").
    pub host: String,
    /// Explicit port if specified in URL.
    pub port: Option<u16>,
    /// Effective Top-Level Domain plus one label (e.g. "github.com", "bank.co.uk").
    pub etld_plus_one: Option<String>,
}

/// Parses a URL string and computes its eTLD+1 using Mozilla Public Suffix List.
#[must_use]
pub fn parse_url_domain(url_str: &str) -> Option<ParsedDomain> {
    let parsed_url = if url_str.contains("://") {
        Url::parse(url_str).ok()?
    } else {
        Url::parse(&format!("https://{url_str}")).ok()?
    };

    let scheme = parsed_url.scheme().to_lowercase();
    let host = parsed_url.host_str()?.to_lowercase();
    let port = parsed_url.port();

    let etld_plus_one = psl::domain_str(&host).map(|s| s.to_string());

    Some(ParsedDomain {
        scheme,
        host,
        port,
        etld_plus_one,
    })
}

/// Matches a target page URL against a stored login credential URI according to `match_type`.
///
/// Strictly guards against:
/// - Phishing lookalikes (`github.com.evil.co.uk` vs `github.com`)
/// - Typosquatting / prepended domains (`evilgithub.com` vs `github.com`)
/// - Insecure HTTP downgrades (visiting `http://` when credential expects `https://`)
#[must_use]
pub fn match_login_domain(
    page_url: &str,
    credential_uri: &str,
    match_type: MatchType,
) -> MatchOutcome {
    let page = match parse_url_domain(page_url) {
        Some(p) => p,
        None => return MatchOutcome::Rejected,
    };
    let cred = match parse_url_domain(credential_uri) {
        Some(c) => c,
        None => return MatchOutcome::Rejected,
    };

    // Strict scheme safety check:
    // If credential explicitly uses https://, visiting an insecure http:// site MUST trigger a warning/rejection
    if cred.scheme == "https" && page.scheme == "http" {
        return MatchOutcome::InsecureHttpScheme;
    }

    match match_type {
        MatchType::ExactUrl => {
            if page_url.trim_end_matches('/') == credential_uri.trim_end_matches('/') {
                MatchOutcome::Matched
            } else {
                MatchOutcome::Rejected
            }
        }
        MatchType::ExactHost => {
            if page.host == cred.host && page.port == cred.port {
                MatchOutcome::Matched
            } else {
                MatchOutcome::Rejected
            }
        }
        MatchType::BaseDomain => {
            // First check eTLD+1 matching via PSL
            if let (Some(page_root), Some(cred_root)) = (&page.etld_plus_one, &cred.etld_plus_one) {
                if page_root == cred_root {
                    return MatchOutcome::Matched;
                }
            }
            // Fallback for bare local addresses (e.g. localhost, 127.0.0.1, intranet hostnames)
            if page.host == cred.host {
                MatchOutcome::Matched
            } else {
                MatchOutcome::Rejected
            }
        }
        MatchType::Regex => {
            if credential_uri.is_empty() || credential_uri.len() > 256 {
                return MatchOutcome::Rejected;
            }
            match regex_lite::Regex::new(credential_uri) {
                Ok(re) if re.is_match(page_url) => MatchOutcome::Matched,
                _ => MatchOutcome::Rejected,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_psl_etld_plus_one() {
        let p1 = parse_url_domain("https://login.sub.github.com/session").unwrap();
        assert_eq!(p1.etld_plus_one.as_deref(), Some("github.com"));

        let p2 = parse_url_domain("https://portal.bank.co.uk:8080/auth").unwrap();
        assert_eq!(p2.etld_plus_one.as_deref(), Some("bank.co.uk"));
        assert_eq!(p2.port, Some(8080));
    }

    #[test]
    fn test_rejects_phishing_lookalikes() {
        // Lookalike 1: Suffix injection (github.com.evil.co.uk)
        let res1 = match_login_domain(
            "https://github.com.evil.co.uk/login",
            "https://github.com",
            MatchType::BaseDomain,
        );
        assert_eq!(res1, MatchOutcome::Rejected);

        // Lookalike 2: Prepended word (evil-github.com)
        let res2 = match_login_domain(
            "https://evil-github.com/login",
            "https://github.com",
            MatchType::BaseDomain,
        );
        assert_eq!(res2, MatchOutcome::Rejected);

        // Lookalike 3: Typosquatting (githhub.com)
        let res3 = match_login_domain(
            "https://githhub.com/login",
            "https://github.com",
            MatchType::BaseDomain,
        );
        assert_eq!(res3, MatchOutcome::Rejected);
    }

    #[test]
    fn test_matches_valid_subdomains() {
        let res = match_login_domain(
            "https://auth.github.com/v2/login",
            "https://github.com",
            MatchType::BaseDomain,
        );
        assert_eq!(res, MatchOutcome::Matched);

        let res_multi_tld = match_login_domain(
            "https://accounts.portal.mybank.co.uk/signin",
            "https://mybank.co.uk",
            MatchType::BaseDomain,
        );
        assert_eq!(res_multi_tld, MatchOutcome::Matched);
    }

    #[test]
    fn test_insecure_http_scheme_flagged() {
        let res = match_login_domain(
            "http://github.com/login",
            "https://github.com",
            MatchType::BaseDomain,
        );
        assert_eq!(res, MatchOutcome::InsecureHttpScheme);
    }

    #[test]
    fn test_exact_host_matching() {
        let res1 = match_login_domain(
            "https://auth.example.com",
            "https://auth.example.com",
            MatchType::ExactHost,
        );
        assert_eq!(res1, MatchOutcome::Matched);

        let res2 = match_login_domain(
            "https://other.example.com",
            "https://auth.example.com",
            MatchType::ExactHost,
        );
        assert_eq!(res2, MatchOutcome::Rejected);
    }
}
