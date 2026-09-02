//! Where each matcher in a compiled rule came from.
//!
//! [`resolve_into`](super::resolve_into) folds every rule-set's domains and CIDRs into the
//! owning rule's own lists and then sorts and deduplicates them. After that the origin is gone
//! twice over: a merged domain is byte-identical to a hand-written one, and the sort destroys
//! even the positional hint that entries past a certain index arrived from somewhere else. An
//! operator looking at forty thousand domains and asking "why is *this* one here" has no way to
//! find out.
//!
//! So the index is built during the merge, while the answer is still known.
//!
//! It is kept in a structure beside the rules rather than as fields on [`Rule`](crate::config::Rule).
//! That type is the routing semantics — it is cloned, compared, hashed into the plan fingerprint
//! and walked on the DNS hot path — and diagnostic metadata has no business changing what any of
//! those mean. A matcher that arrives from local config *and* two rule-sets is one matcher with
//! three origins, not three matchers.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

/// Which list a matcher lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatcherKind {
    /// Exact name or dot-boundary subdomain. sing-box's `domain` and `domain_suffix` both land
    /// here — the decoder does not distinguish them, and neither does matching.
    Domain,
    /// Substring of the queried name.
    Keyword,
    /// Regex over the lowercased name.
    Regex,
    /// Destination prefix, matched at the packet layer.
    Cidr,
}

impl MatcherKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            MatcherKind::Domain => "domain",
            MatcherKind::Keyword => "keyword",
            MatcherKind::Regex => "regex",
            MatcherKind::Cidr => "cidr",
        }
    }
}

/// Where one matcher came from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum Origin {
    /// Written by hand in `config.yaml`.
    Config,
    /// Merged from a sing-box rule-set at this URL.
    RuleSet { url: String },
}

impl Origin {
    /// A short label for a UI column: the rule-set's file name, or `config`.
    pub fn label(&self) -> String {
        match self {
            Origin::Config => "config".to_string(),
            Origin::RuleSet { url } => url
                .rsplit('/')
                .next()
                .unwrap_or(url)
                .trim_end_matches(".srs")
                .to_string(),
        }
    }
}

/// Origins for every matcher of one rule.
///
/// A `BTreeSet` of origins per matcher: one matcher legitimately has several, and the same
/// rule-set contributing a name twice is still one origin.
#[derive(Debug, Clone, Default)]
pub struct RuleProvenance {
    entries: BTreeMap<(MatcherKind, String), BTreeSet<Origin>>,
}

impl RuleProvenance {
    pub fn note(&mut self, kind: MatcherKind, value: &str, origin: Origin) {
        self.entries.entry((kind, value.to_string())).or_default().insert(origin);
    }

    /// Origins for one matcher, or empty if this build did not record any.
    pub fn origins(&self, kind: MatcherKind, value: &str) -> Vec<Origin> {
        self.entries
            .get(&(kind, value.to_string()))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Every distinct origin appearing in this rule, for building a filter list.
    pub fn all_origins(&self) -> BTreeSet<Origin> {
        self.entries.values().flatten().cloned().collect()
    }
}

/// Provenance for a whole routing table, indexed by rule position.
#[derive(Debug, Clone, Default)]
pub struct Provenance {
    per_rule: Vec<RuleProvenance>,
}

impl Provenance {
    pub fn with_rules(n: usize) -> Provenance {
        Provenance { per_rule: vec![RuleProvenance::default(); n] }
    }

    pub fn rule_mut(&mut self, index: usize) -> &mut RuleProvenance {
        &mut self.per_rule[index]
    }

    /// Origins for one matcher of one rule. Empty rather than absent when unknown, so a caller
    /// never has to distinguish "no provenance recorded" from "no rule there".
    pub fn origins(&self, rule: usize, kind: MatcherKind, value: &str) -> Vec<Origin> {
        self.per_rule.get(rule).map(|r| r.origins(kind, value)).unwrap_or_default()
    }

    pub fn all_origins(&self) -> BTreeSet<Origin> {
        self.per_rule.iter().flat_map(|r| r.all_origins()).collect()
    }

    pub fn len(&self) -> usize {
        self.per_rule.len()
    }

    pub fn is_empty(&self) -> bool {
        self.per_rule.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_matcher_can_have_several_origins() {
        let mut p = Provenance::with_rules(1);
        let r = p.rule_mut(0);
        r.note(MatcherKind::Domain, "example.com", Origin::Config);
        r.note(
            MatcherKind::Domain,
            "example.com",
            Origin::RuleSet { url: "https://x/geosite-a.srs".into() },
        );
        // Recorded twice by the same rule-set: still one origin.
        r.note(
            MatcherKind::Domain,
            "example.com",
            Origin::RuleSet { url: "https://x/geosite-a.srs".into() },
        );
        let origins = p.origins(0, MatcherKind::Domain, "example.com");
        assert_eq!(origins.len(), 2, "config and one rule-set: {origins:?}");
        assert!(origins.contains(&Origin::Config));
    }

    #[test]
    fn a_ruleset_label_is_its_file_name() {
        let o = Origin::RuleSet { url: "https://cdn.example/geosite-openai.srs".into() };
        assert_eq!(o.label(), "geosite-openai");
        assert_eq!(Origin::Config.label(), "config");
    }

    #[test]
    fn an_unrecorded_matcher_has_no_origins_rather_than_panicking() {
        let p = Provenance::with_rules(1);
        assert!(p.origins(0, MatcherKind::Domain, "nope").is_empty());
        assert!(p.origins(99, MatcherKind::Cidr, "10.0.0.0/8").is_empty());
    }
}
