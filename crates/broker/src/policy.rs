//! Deny-by-default policy: maps runner SPIFFE identity and target to a credential source and scope.
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// One allow rule. A rule matches on exact `spiffe_id` and exact `target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub spiffe_id: String,
    pub target: String,
    pub source: String,
    #[serde(default)]
    pub scope: serde_json::Value,
    pub max_ttl_secs: u64,
}

impl Rule {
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
    #[error("runner profile is locked out")]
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
}
