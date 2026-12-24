//! Client-side JSON shaping: field selection, jq programs, and list filters.

use jaq_core::load::{Arena, File, Loader};
use jaq_core::{Compiler, Ctx, Vars, data, unwrap_valr};
use jaq_json::Val;
use serde_json::{Map, Value};

use crate::error::{Result, VecoError};

/// Runs a jq program and returns one output line per result, with strings printed raw.
pub fn jq(input: &Value, program: &str) -> Result<Vec<String>> {
    let invalid = |detail: String| VecoError::InvalidInput(format!("invalid jq program: {detail}"));
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs());
    let funs = jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs());
    let arena = Arena::default();
    let file = File {
        code: program,
        path: (),
    };
    let modules = Loader::new(defs)
        .load(&arena, file)
        .map_err(|_| invalid(format!("cannot parse '{program}'")))?;
    let filter = Compiler::default()
        .with_funs(funs)
        .compile(modules)
        .map_err(|errs| {
            let names: Vec<String> = errs
                .into_iter()
                .flat_map(|(_, undefined)| undefined.into_iter().map(|(name, _)| name.to_string()))
                .collect();
            invalid(format!("undefined {}", names.join(", ")))
        })?;

    let input = jaq_json::read::parse_single(serde_json::to_string(input)?.as_bytes())
        .map_err(|e| VecoError::Internal(format!("jq input: {e}")))?;
    let ctx = Ctx::<data::JustLut<Val>>::new(&filter.lut, Vars::new([]));
    filter
        .id
        .run((ctx, input))
        .map(unwrap_valr)
        .map(|out| match out {
            Ok(Val::TStr(text)) => Ok(String::from_utf8_lossy(&text).into_owned()),
            Ok(other) => Ok(other.to_string()),
            Err(e) => Err(VecoError::InvalidInput(format!("jq: {e}"))),
        })
        .collect()
}

/// Keeps only the named fields of an object or of every object in a list.
pub fn select_fields(value: Value, fields: &[String]) -> Result<Value> {
    match value {
        Value::Array(items) => items
            .into_iter()
            .map(|item| select_fields(item, fields))
            .collect(),
        Value::Object(map) => {
            let mut out = Map::new();
            for field in fields {
                let value = lookup(&map, field).ok_or_else(|| {
                    let known: Vec<&str> = map.keys().map(String::as_str).collect();
                    VecoError::InvalidInput(format!(
                        "unknown field: {field} (available: {})",
                        known.join(", ")
                    ))
                })?;
                out.insert(field.clone(), value);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other),
    }
}

/// Resolves a dotted field; optional fields the server omits read as null in known records.
fn lookup(map: &Map<String, Value>, field: &str) -> Option<Value> {
    const OPTIONAL: &[&str] = &[
        "milestone",
        "close_reason",
        "auto_merge",
        "requested_reviewers",
    ];
    if let Some(found) = map.get(field) {
        return Some(found.clone());
    }
    if let Some((head, rest)) = field.split_once('.') {
        return lookup(map.get(head)?.as_object()?, rest);
    }
    (map.contains_key("cob_head_oid") && OPTIONAL.contains(&field)).then_some(Value::Null)
}

/// Client-side filters for issue and patch lists.
#[derive(Debug, Default)]
pub struct TrackerFilter<'a> {
    /// Exact-match fields as `(key, wanted)`.
    pub equals: Vec<(&'a str, Option<&'a str>)>,
    /// List-membership fields as `(key, wanted)`.
    pub contains: Vec<(&'a str, Option<&'a str>)>,
    /// Comma-separated labels that must all be present.
    pub labels: Option<&'a str>,
    /// Words that must all occur in the title or description.
    pub search: Option<&'a str>,
    /// Maximum number of items.
    pub limit: Option<usize>,
}

impl TrackerFilter<'_> {
    /// Applies the filters to a JSON list, newest first when a limit is set.
    pub fn apply(&self, value: Value) -> Value {
        let Value::Array(mut items) = value else {
            return value;
        };
        items.retain(|item| self.matches(item));
        if let Some(limit) = self.limit {
            items.reverse();
            items.truncate(limit);
        }
        Value::Array(items)
    }

    fn matches(&self, item: &Value) -> bool {
        let text = |key: &str| item[key].as_str().unwrap_or_default();
        let has = |key: &str, want: &str| {
            let values = item[key].as_array().into_iter().flatten();
            let mut values = values.filter_map(Value::as_str);
            values.any(|v| v.eq_ignore_ascii_case(want))
        };
        let equals = self.equals.iter().all(|(key, want)| match want {
            Some(want) => text(key).eq_ignore_ascii_case(want),
            None => true,
        });
        let contains = self
            .contains
            .iter()
            .all(|(key, want)| want.is_none_or(|w| has(key, w)));
        let mut labels = csv(self.labels).into_iter();
        let haystack = format!("{}\n{}", text("title"), text("description")).to_lowercase();
        let query = self.search.unwrap_or_default().to_lowercase();
        equals
            && contains
            && labels.all(|l| has("labels", &l))
            && query.split_whitespace().all(|w| haystack.contains(w))
    }
}

/// Splits a comma-separated option into trimmed non-empty items.
pub fn csv(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToString::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jq_prints_raw_strings_and_compact_json() {
        let input = json!([{ "n": 1, "t": "one" }, { "n": 2, "t": "two" }]);
        assert_eq!(jq(&input, ".[].t").unwrap(), ["one", "two"]);
        assert_eq!(jq(&input, "map(.n) | add").unwrap(), ["3"]);
        assert_eq!(jq(&input, ".[0]").unwrap(), [r#"{"n":1,"t":"one"}"#]);
        assert!(jq(&input, ".[").is_err());
        assert!(jq(&input, "nope(1)").is_err());
    }

    #[test]
    fn fields_select_nested_and_reject_unknown() {
        let input = json!([{ "a": 1, "b": { "c": 2 }, "d": 3 }]);
        let fields = ["a".to_string(), "b.c".to_string()];
        assert_eq!(
            select_fields(input.clone(), &fields).unwrap(),
            json!([{ "a": 1, "b.c": 2 }])
        );
        assert!(select_fields(input, &["zzz".to_string()]).is_err());
    }

    #[test]
    fn tracker_filter_combines_conditions() {
        let items = json!([
            { "title": "Fix login", "description": "", "author": "bob", "labels": ["bug"] },
            { "title": "Add login page", "description": "ui", "author": "alice", "labels": ["bug", "ui"] },
        ]);
        let titles = |filter: TrackerFilter| -> Vec<String> {
            let kept = filter.apply(items.clone());
            let kept = kept.as_array().unwrap().iter();
            kept.map(|i| i["title"].as_str().unwrap().into()).collect()
        };
        let by_label = TrackerFilter {
            labels: Some("bug, ui"),
            ..Default::default()
        };
        assert_eq!(titles(by_label), ["Add login page"]);
        let by_author = TrackerFilter {
            equals: vec![("author", Some("BOB"))],
            search: Some("login"),
            ..Default::default()
        };
        assert_eq!(titles(by_author), ["Fix login"]);
        let newest = TrackerFilter {
            limit: Some(1),
            ..Default::default()
        };
        assert_eq!(titles(newest), ["Add login page"]);
    }
}
