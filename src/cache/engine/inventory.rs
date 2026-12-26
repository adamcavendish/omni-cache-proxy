//! Read-only views of live ledger generations. A page is a scan, not an atomic snapshot.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{OpenResult, SharedCache};
use crate::cache::label::Label;

impl Label {
    fn version_index(&self) -> bool {
        matches!(
            (self.ecosystem.as_str(), self.surface.as_str()),
            ("crates_io", "sparse_index")
                | ("npm", "packument_raw")
                | ("pypi", "simple_project")
                | ("nuget", "flat_versions")
                | ("pub", "metadata")
        )
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Search {
    pub ecosystem: String,
    pub route: String,
    pub q: String,
    pub cursor: Option<String>,
}

impl Search {
    fn matches(&self, label: Option<&Label>) -> bool {
        let Some(label) = label else {
            return self.ecosystem.is_empty() && self.route.is_empty() && self.q.is_empty();
        };
        (self.ecosystem.is_empty() || label.ecosystem == self.ecosystem)
            && (self.route.is_empty() || label.route_id == self.route)
            && (self.q.is_empty()
                || [
                    &label.resource,
                    &label.route_id,
                    &label.surface,
                    &label.ecosystem,
                ]
                .iter()
                .any(|part| part.to_ascii_lowercase().contains(&self.q)))
    }
}

#[derive(Serialize)]
pub struct Item {
    label: Option<Label>,
    shard: u32,
    generation: u64,
    size: u64,
    published_at: i64,
    revalidated_at: i64,
    expires_at: i64,
    versions_available: bool,
}

#[derive(Serialize)]
pub struct Page {
    items: Vec<Item>,
    next: Option<String>,
    unreadable_shards: u32,
    sampled_at_secs: i64,
}

const PAGE_SIZE: usize = 50;
const INDEX_LIMIT: u64 = 2 * 1024 * 1024;

impl SharedCache {
    pub async fn inventory(&self, mut query: Search) -> Result<Page, &'static str> {
        let cursor = if let Some(cursor) = &query.cursor {
            let mut parts = cursor.split('.');
            let (Some(Ok(at)), Some(Ok(shard)), Some(Ok(generation)), None) = (
                parts.next().map(str::parse::<i64>),
                parts.next().map(str::parse::<u32>),
                parts.next().map(str::parse::<u64>),
                parts.next(),
            ) else {
                return Err("invalid cursor");
            };
            Some((at, shard, generation))
        } else {
            None
        };
        if query.q.len() > 256 {
            return Err("query exceeds 256 bytes");
        }
        query.q = query.q.trim().to_ascii_lowercase();
        let mut unreadable_shards = 0;
        // Keep only a page and one lookahead entry, even across very large shards.
        let mut newest = BTreeMap::new();
        let sampled_at_secs = self.clock.now_secs();
        for shard in 0..self.cfg.shard_count {
            let snapshot = match self.fetch_shard_coalesced(shard).await {
                Ok(Some(snapshot)) => snapshot,
                Ok(None) => continue,
                Err(_) => {
                    unreadable_shards += 1;
                    continue;
                }
            };
            for entry in snapshot.ledger.published.values() {
                let position = (entry.published_at, shard, entry.generation);
                if cursor.is_some_and(|p| position >= p)
                    || !entry.readable_at(sampled_at_secs, self.cfg.clock_skew_margin_secs)
                    || !query.matches(entry.label.as_deref())
                {
                    continue;
                }
                if newest.len() > PAGE_SIZE
                    && newest
                        .first_key_value()
                        .is_some_and(|(oldest, _)| position <= *oldest)
                {
                    continue;
                }
                newest.insert(
                    position,
                    Item {
                        label: entry.label.as_deref().cloned(),
                        shard,
                        generation: entry.generation,
                        size: entry.body_size,
                        published_at: entry.published_at,
                        revalidated_at: entry.revalidated_at,
                        expires_at: entry.expires_at,
                        versions_available: entry.body_size <= INDEX_LIMIT
                            && entry.label.as_deref().is_some_and(Label::version_index),
                    },
                );
                if newest.len() > PAGE_SIZE + 1 {
                    newest.pop_first();
                }
            }
        }
        let next = if newest.len() > PAGE_SIZE {
            newest.pop_first();
            newest
                .first_key_value()
                .map(|((at, shard, generation), _)| format!("{at}.{shard}.{generation}"))
        } else {
            None
        };
        Ok(Page {
            items: newest.into_values().rev().collect(),
            next,
            unreadable_shards,
            sampled_at_secs,
        })
    }

    /// Only return version strings from a size-limited, still-live, integrity-checked
    /// public index. Never expose an arbitrary object download on the admin listener.
    pub async fn index_versions(
        &self,
        shard: u32,
        generation: u64,
    ) -> Result<Option<Vec<String>>, &'static str> {
        if shard >= self.cfg.shard_count {
            return Ok(None);
        }
        let Some(snapshot) = self
            .fetch_shard_coalesced(shard)
            .await
            .map_err(|_| "shard unavailable")?
        else {
            return Ok(None);
        };
        let Some(entry) = snapshot.ledger.published.values().find(|e| {
            e.generation == generation
                && e.readable_at(self.clock.now_secs(), self.cfg.clock_skew_margin_secs)
        }) else {
            return Ok(None);
        };
        let Some(label) = entry
            .label
            .as_ref()
            .filter(|l| l.version_index() && entry.body_size <= INDEX_LIMIT)
        else {
            return Ok(None);
        };
        match self.read_verified(entry).await {
            OpenResult::Hit(object) => Ok(Some(versions(&label.ecosystem, &object.body))),
            OpenResult::Miss => Ok(None),
            OpenResult::Unavailable(_) => Err("index unavailable"),
        }
    }
}

fn versions(ecosystem: &str, body: &[u8]) -> Vec<String> {
    use serde_json::Value;
    let mut values = Vec::new();
    let mut add = |version: &str| {
        if !version.is_empty()
            && version.len() <= 96
            && version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+_!".contains(&b))
        {
            values.push(version.to_owned());
        }
    };
    if ecosystem == "crates_io" {
        for line in body.split(|&b| b == b'\n') {
            if let Ok(value) = serde_json::from_slice::<Value>(line)
                && let Some(v) = value["vers"].as_str()
            {
                add(v);
            }
        }
    } else if let Ok(value) = serde_json::from_slice::<Value>(body) {
        match &value["versions"] {
            Value::Object(map) => map.keys().for_each(|key| add(key)),
            Value::Array(array) => {
                for item in array {
                    if let Some(v) = item.as_str().or_else(|| item["version"].as_str()) {
                        add(v);
                    }
                }
            }
            _ => (),
        }
    }
    values.sort_unstable();
    values.dedup();
    values.truncate(500);
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_formats_and_limits() {
        let input = br#"{"versions":[{"version":"3.0.0","archive_url":"secret"}]}"#;
        assert_eq!(versions("pub", input), ["3.0.0"]);
        assert_eq!(
            versions("nuget", br#"{"versions":["1.0.0-beta","1.0.0"]}"#),
            ["1.0.0", "1.0.0-beta"]
        );
        let input =
            serde_json::json!({"versions": (0..600).map(|n| format!("1.{n}")).collect::<Vec<_>>()});
        assert_eq!(versions("npm", input.to_string().as_bytes()).len(), 500);
        assert!(versions("pypi", b"<html>").is_empty());
    }

    #[test]
    fn only_versions_are_exposed() {
        assert_eq!(
            versions(
                "npm",
                br#"{"versions":{"1.0.0":{"url":"secret"},"https://secret":{}}}"#
            ),
            ["1.0.0"]
        );
        assert_eq!(
            versions("crates_io", b"{\"vers\":\"1.1\"}\n{\"vers\":\"1.2\"}\n"),
            ["1.1", "1.2"]
        );
        assert_eq!(
            versions("pypi", br#"{"versions":["1.2","1.2","1.3"]}"#),
            ["1.2", "1.3"]
        );
    }
}
