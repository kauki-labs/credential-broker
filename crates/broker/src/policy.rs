//! Deny-by-default policy: maps runner SPIFFE identity and target to a credential source and scope.
use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

/// Delivery mode for credentials in the egress proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    Direct,
    RoundRobin,
    Mint,
    PassThrough,
}

/// Injection specification for the egress proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectionSpec {
    pub header_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
}

/// Resolved route metadata for a matched rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSpec {
    pub upstream_url: String,
    pub delivery_mode: DeliveryMode,
    pub injection: Option<InjectionSpec>,
}

/// One allow rule. A rule matches on exact `spiffe_id` and exact `target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub spiffe_id: String,
    pub target: String,
    pub source: String,
    #[serde(default)]
    pub scope: serde_json::Value,
    pub max_ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_mode: Option<DeliveryMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injection: Option<InjectionSpec>,
}

impl Rule {
    /// Returns the resolved `RouteSpec` if route metadata is configured.
    pub fn route(&self) -> Option<RouteSpec> {
        let (url, mode) = (self.upstream_url.as_ref()?, self.delivery_mode.as_ref()?);
        Some(RouteSpec {
            upstream_url: url.clone(),
            delivery_mode: *mode,
            injection: self.injection.clone(),
        })
    }

    /// Clamps an optional requested TTL to the rule's maximum permitted TTL.
    pub fn clamp_ttl(&self, requested_ttl_secs: Option<u64>) -> u64 {
        match requested_ttl_secs {
            Some(0) | None => self.max_ttl_secs,
            Some(req) => std::cmp::min(req, self.max_ttl_secs),
        }
    }
}

/// Why a lease request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    #[error("no rule matches this spiffe identity and target")]
    NoRule,
    #[error("requested scope widens the rule scope")]
    ScopeWidening,
    #[error("runner is locked out")]
    RunnerLocked,
}

impl Denied {
    pub fn code(self) -> &'static str {
        match self {
            Self::NoRule => "no-rule",
            Self::ScopeWidening => "scope-widening",
            Self::RunnerLocked => "runner-locked",
        }
    }
}

/// Why a policy file was refused at load.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("policy is not valid: {0}")]
    Invalid(String),
    #[error("policy has no rules; refusing to start with an empty policy that denies everything silently")]
    Empty,
    #[error("duplicate rule for spiffe_id '{spiffe_id}' and target '{target}'")]
    DuplicateRule { spiffe_id: String, target: String },
}

/// The loaded rule set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    rules: Vec<Rule>,
}

impl Policy {
    /// Parse `{"rules":[...]}`. Empty rule lists and duplicate (spiffe_id, target) rules are errors.
    pub fn parse(json: &str) -> Result<Self, PolicyError> {
        #[derive(Deserialize)]
        struct File {
            rules: Vec<Rule>,
        }
        let File { rules } =
            serde_json::from_str(json).map_err(|e| PolicyError::Invalid(e.to_string()))?;

        if rules.is_empty() {
            return Err(PolicyError::Empty);
        }

        let mut seen = HashSet::new();
        for rule in &rules {
            validate_rule(rule)?;
            let key = (rule.spiffe_id.clone(), rule.target.clone());
            if !seen.insert(key) {
                return Err(PolicyError::DuplicateRule {
                    spiffe_id: rule.spiffe_id.clone(),
                    target: rule.target.clone(),
                });
            }
        }

        Ok(Self { rules })
    }

    /// Access all rules, used by `SourceRegistry` to validate sources at startup.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Find the matching rule for `spiffe_id` asking for `target`, or why not.
    pub fn decide(&self, spiffe_id: &str, target: &str) -> Result<&Rule, Denied> {
        self.rules
            .iter()
            .find(|rule| rule.spiffe_id == spiffe_id && rule.target == target)
            .ok_or(Denied::NoRule)
    }
}

const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-encoding",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "forwarded",
];

fn is_forbidden_header(header: &str) -> bool {
    let lower = header.to_ascii_lowercase();
    FORBIDDEN_HEADERS.contains(&lower.as_str()) || lower.starts_with("proxy-")
}

fn is_valid_header_name(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

fn contains_control_or_crlf(s: &str) -> bool {
    s.bytes()
        .any(|b| b.is_ascii_control() || b == b'\r' || b == b'\n' || b == 0)
}

fn validate_injection(inj: &InjectionSpec) -> Result<(), PolicyError> {
    if !is_valid_header_name(&inj.header_name) {
        return Err(PolicyError::Invalid(format!(
            "invalid header_name '{}'",
            inj.header_name
        )));
    }
    if is_forbidden_header(&inj.header_name) {
        return Err(PolicyError::Invalid(format!(
            "forbidden header_name '{}'",
            inj.header_name
        )));
    }
    if contains_control_or_crlf(&inj.header_name) {
        return Err(PolicyError::Invalid(
            "header_name contains control characters or CRLF".into(),
        ));
    }
    if let Some(ref scheme) = inj.scheme {
        if !is_valid_header_name(scheme) {
            return Err(PolicyError::Invalid(format!("invalid scheme '{}'", scheme)));
        }
        if is_forbidden_header(scheme) {
            return Err(PolicyError::Invalid(format!(
                "forbidden scheme '{}'",
                scheme
            )));
        }
        if contains_control_or_crlf(scheme) {
            return Err(PolicyError::Invalid(
                "scheme contains control characters or CRLF".into(),
            ));
        }
    }
    for (key, val) in &inj.extra_headers {
        if !is_valid_header_name(key) {
            return Err(PolicyError::Invalid(format!(
                "invalid extra_headers key '{}'",
                key
            )));
        }
        if is_forbidden_header(key) {
            return Err(PolicyError::Invalid(format!(
                "forbidden extra_headers key '{}'",
                key
            )));
        }
        if contains_control_or_crlf(key) {
            return Err(PolicyError::Invalid(
                "extra_headers key contains control characters or CRLF".into(),
            ));
        }
        if contains_control_or_crlf(val) {
            return Err(PolicyError::Invalid(format!(
                "extra_headers value for '{}' contains control characters or CRLF",
                key
            )));
        }
    }
    Ok(())
}

fn validate_upstream_url(url_str: &str) -> Result<(), PolicyError> {
    if !url_str.starts_with("https://") {
        return Err(PolicyError::Invalid(
            "upstream_url must begin with https://".into(),
        ));
    }
    let parsed = reqwest::Url::parse(url_str)
        .map_err(|e| PolicyError::Invalid(format!("invalid upstream_url: {}", e)))?;
    if parsed.scheme() != "https" {
        return Err(PolicyError::Invalid("upstream_url must use https".into()));
    }
    let host = parsed.host_str().unwrap_or("");
    if host.is_empty() {
        return Err(PolicyError::Invalid(
            "upstream_url host cannot be empty".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PolicyError::Invalid(
            "upstream_url cannot contain userinfo".into(),
        ));
    }
    if parsed.query().is_some() {
        return Err(PolicyError::Invalid(
            "upstream_url cannot contain query parameters".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(PolicyError::Invalid(
            "upstream_url cannot contain a fragment".into(),
        ));
    }
    Ok(())
}

/// Validates pool name against `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$` and rejects `..`, `/`, `\`,
/// whitespace, control chars, or empty (INV-2).
pub fn is_valid_pool_name(s: &str) -> bool {
    if !(1..=64).contains(&s.len()) {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn validate_rule(rule: &Rule) -> Result<(), PolicyError> {
    let has_route =
        rule.upstream_url.is_some() || rule.delivery_mode.is_some() || rule.injection.is_some();
    if has_route {
        let (url, mode) = match (&rule.upstream_url, &rule.delivery_mode) {
            (Some(u), Some(m)) => (u, m),
            _ => {
                return Err(PolicyError::Invalid(
                    "both upstream_url and delivery_mode must be set when route metadata is specified".into(),
                ));
            }
        };
        validate_upstream_url(url)?;
        match mode {
            DeliveryMode::PassThrough => {
                if rule.injection.is_some() {
                    return Err(PolicyError::Invalid(
                        "pass_through delivery_mode forbids injection".into(),
                    ));
                }
            }
            DeliveryMode::Direct | DeliveryMode::RoundRobin | DeliveryMode::Mint => {
                let inj = rule.injection.as_ref().ok_or_else(|| {
                    PolicyError::Invalid(format!(
                        "{:?} delivery_mode requires non-empty injection spec",
                        mode
                    ))
                })?;
                validate_injection(inj)?;
            }
        }
    }

    if rule.source == "kv-pool" || rule.delivery_mode == Some(DeliveryMode::RoundRobin) {
        let pool = rule
            .scope
            .get("pool")
            .and_then(|p| p.as_str())
            .unwrap_or("");
        if !is_valid_pool_name(pool) {
            return Err(PolicyError::Invalid(format!(
                "kv-pool or round_robin requires valid scope.pool matching ^[a-zA-Z0-9][a-zA-Z0-9._-]{{0,63}}$ without '..', got '{}'",
                pool
            )));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = r#"{
      "rules": [
        {
          "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
          "target": "api.github.com",
          "source": "github",
          "scope": {"repos": ["sandy"], "write": true},
          "max_ttl_secs": 3600
        }
      ]
    }"#;

    #[test]
    fn policy_should_allow_when_spiffe_id_and_target_match() {
        let policy = Policy::parse(ONE).expect("parse");
        let rule = policy
            .decide("spiffe://kauki.xyz/runner/pilot", "api.github.com")
            .expect("allow");
        assert_eq!(rule.source, "github");
        assert_eq!(rule.max_ttl_secs, 3600);
        assert_eq!(rule.clamp_ttl(Some(1800)), 1800);
        assert_eq!(rule.clamp_ttl(Some(7200)), 3600);
        assert_eq!(rule.clamp_ttl(None), 3600);
    }

    #[test]
    fn policy_should_deny_when_target_differs() {
        let policy = Policy::parse(ONE).expect("parse");
        assert_eq!(
            policy.decide("spiffe://kauki.xyz/runner/pilot", "github.com"),
            Err(Denied::NoRule)
        );
    }

    #[test]
    fn policy_should_deny_when_spiffe_id_differs() {
        let policy = Policy::parse(ONE).expect("parse");
        assert_eq!(
            policy.decide("spiffe://kauki.xyz/runner/other", "api.github.com"),
            Err(Denied::NoRule)
        );
    }

    #[test]
    fn policy_should_refuse_empty_rules() {
        assert_eq!(Policy::parse(r#"{"rules": []}"#), Err(PolicyError::Empty));
    }

    #[test]
    fn policy_should_refuse_duplicate_rules() {
        let dup = r#"{
          "rules": [
            {
              "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
              "target": "api.github.com",
              "source": "github",
              "max_ttl_secs": 3600
            },
            {
              "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
              "target": "api.github.com",
              "source": "transit",
              "max_ttl_secs": 1800
            }
          ]
        }"#;
        assert_eq!(
            Policy::parse(dup),
            Err(PolicyError::DuplicateRule {
                spiffe_id: "spiffe://kauki.xyz/runner/pilot".into(),
                target: "api.github.com".into(),
            })
        );
    }

    #[test]
    fn policy_should_allow_v2_route_rule() {
        let json = r#"{
          "rules": [
            {
              "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
              "target": "api.anthropic.com",
              "source": "kv-pool",
              "scope": {"pool": "claude-oauth"},
              "max_ttl_secs": 3600,
              "upstream_url": "https://api.anthropic.com",
              "delivery_mode": "round_robin",
              "injection": {
                "header_name": "x-api-key",
                "extra_headers": {"anthropic-beta": "oauth-2025-04-20"}
              }
            }
          ]
        }"#;
        let policy = Policy::parse(json).expect("parse");
        let rule = policy
            .decide("spiffe://kauki.xyz/runner/pilot", "api.anthropic.com")
            .unwrap();
        let route = rule.route().unwrap();
        assert_eq!(route.upstream_url, "https://api.anthropic.com");
        assert_eq!(route.delivery_mode, DeliveryMode::RoundRobin);
        assert_eq!(route.injection.as_ref().unwrap().header_name, "x-api-key");
    }

    #[test]
    fn policy_should_refuse_http_upstream_url() {
        let json = r#"{
          "rules": [
            {
              "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
              "target": "api.example.com",
              "source": "pass-through",
              "max_ttl_secs": 3600,
              "upstream_url": "http://api.example.com",
              "delivery_mode": "pass_through"
            }
          ]
        }"#;
        assert!(matches!(Policy::parse(json), Err(PolicyError::Invalid(_))));
    }

    #[test]
    fn policy_should_refuse_forbidden_header() {
        let json = r#"{
          "rules": [
            {
              "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
              "target": "api.example.com",
              "source": "static",
              "max_ttl_secs": 3600,
              "upstream_url": "https://api.example.com",
              "delivery_mode": "direct",
              "injection": {
                "header_name": "Host"
              }
            }
          ]
        }"#;
        assert!(matches!(Policy::parse(json), Err(PolicyError::Invalid(_))));
    }

    #[test]
    fn policy_should_refuse_pass_through_with_injection() {
        let json = r#"{
          "rules": [
            {
              "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
              "target": "api.example.com",
              "source": "pass-through",
              "max_ttl_secs": 3600,
              "upstream_url": "https://api.example.com",
              "delivery_mode": "pass_through",
              "injection": {
                "header_name": "x-token"
              }
            }
          ]
        }"#;
        assert!(matches!(Policy::parse(json), Err(PolicyError::Invalid(_))));
    }

    #[test]
    fn policy_should_refuse_empty_pool_name() {
        let json = r#"{
          "rules": [
            {
              "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
              "target": "api.example.com",
              "source": "kv-pool",
              "scope": {"pool": ""},
              "max_ttl_secs": 3600,
              "upstream_url": "https://api.example.com",
              "delivery_mode": "round_robin",
              "injection": {
                "header_name": "x-token"
              }
            }
          ]
        }"#;
        assert!(matches!(Policy::parse(json), Err(PolicyError::Invalid(_))));
    }

    #[test]
    fn policy_should_refuse_path_traversal_pool_names() {
        let make_json = |pool: &str| {
            format!(
                r#"{{
              "rules": [
                {{
                  "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
                  "target": "api.example.com",
                  "source": "kv-pool",
                  "scope": {{"pool": "{pool}"}},
                  "max_ttl_secs": 3600,
                  "upstream_url": "https://api.example.com",
                  "delivery_mode": "round_robin",
                  "injection": {{
                    "header_name": "x-token"
                  }}
                }}
              ]
            }}"#
            )
        };
        assert!(matches!(
            Policy::parse(&make_json("../other")),
            Err(PolicyError::Invalid(_))
        ));
        assert!(matches!(
            Policy::parse(&make_json("a/b")),
            Err(PolicyError::Invalid(_))
        ));
        assert!(matches!(
            Policy::parse(&make_json("a..b")),
            Err(PolicyError::Invalid(_))
        ));
    }

    #[test]
    fn policy_should_refuse_when_header_or_extra_headers_start_with_proxy() {
        let make_policy = |header: &str, extra_key: Option<&str>| {
            let extra = if let Some(k) = extra_key {
                format!(r#", "extra_headers": {{"{k}": "val"}}"#)
            } else {
                String::new()
            };
            format!(
                r#"{{
              "rules": [
                {{
                  "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
                  "target": "api.example.com",
                  "source": "static",
                  "max_ttl_secs": 3600,
                  "upstream_url": "https://api.example.com",
                  "delivery_mode": "direct",
                  "injection": {{
                    "header_name": "{header}"{extra}
                  }}
                }}
              ]
            }}"#
            )
        };

        assert!(matches!(
            Policy::parse(&make_policy("Proxy-Connection", None)),
            Err(PolicyError::Invalid(_))
        ));
        assert!(matches!(
            Policy::parse(&make_policy("Proxy-Custom", None)),
            Err(PolicyError::Invalid(_))
        ));
        assert!(matches!(
            Policy::parse(&make_policy("x-token", Some("Proxy-Connection"))),
            Err(PolicyError::Invalid(_))
        ));
        assert!(matches!(
            Policy::parse(&make_policy("x-token", Some("Proxy-Custom"))),
            Err(PolicyError::Invalid(_))
        ));
    }

    #[test]
    fn policy_should_refuse_when_injection_scheme_is_invalid() {
        let make_policy = |scheme: &str| {
            format!(
                r#"{{
              "rules": [
                {{
                  "spiffe_id": "spiffe://kauki.xyz/runner/pilot",
                  "target": "api.example.com",
                  "source": "static",
                  "max_ttl_secs": 3600,
                  "upstream_url": "https://api.example.com",
                  "delivery_mode": "direct",
                  "injection": {{
                    "header_name": "authorization",
                    "scheme": "{scheme}"
                  }}
                }}
              ]
            }}"#
            )
        };

        assert!(matches!(
            Policy::parse(&make_policy("")),
            Err(PolicyError::Invalid(_))
        ));
        assert!(matches!(
            Policy::parse(&make_policy("   ")),
            Err(PolicyError::Invalid(_))
        ));
        assert!(matches!(
            Policy::parse(&make_policy("Bearer Token")),
            Err(PolicyError::Invalid(_))
        ));
        assert!(matches!(
            Policy::parse(&make_policy("Bearer\\r\\n")),
            Err(PolicyError::Invalid(_))
        ));
        assert!(matches!(
            Policy::parse(&make_policy("Proxy-Authorization")),
            Err(PolicyError::Invalid(_))
        ));
    }
}
