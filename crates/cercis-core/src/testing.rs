//! Declarative CoW behavior test scenarios (`tests/*.cirru`), destructive migration
//! static guards, and pre/post migration table/row-count diff structures.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cirru_edn::Edn;
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::{CercisError, MigrationScript, Result};

/// A single table's row count before and after applying migrations on a database.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TableRowDelta {
    pub table: String,
    pub before: usize,
    pub after: usize,
}

/// Snapshot diff comparing tables and row counts before and after applying migrations.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationDiffReport {
    #[serde(default)]
    pub tables_added: Vec<String>,
    #[serde(default)]
    pub tables_removed: Vec<String>,
    #[serde(default)]
    pub row_deltas: Vec<TableRowDelta>,
    #[serde(default)]
    pub destructive_warnings: Vec<String>,
}

impl MigrationDiffReport {
    pub fn from_counts(before: &BTreeMap<String, usize>, after: &BTreeMap<String, usize>) -> Self {
        let mut tables_added = Vec::new();
        let mut tables_removed = Vec::new();
        let mut row_deltas = Vec::new();
        let mut destructive_warnings = Vec::new();

        for (table, &after_count) in after {
            if !before.contains_key(table) {
                tables_added.push(table.clone());
                row_deltas.push(TableRowDelta {
                    table: table.clone(),
                    before: 0,
                    after: after_count,
                });
            }
        }
        for (table, &before_count) in before {
            match after.get(table) {
                None => {
                    tables_removed.push(table.clone());
                    destructive_warnings.push(format!(
                        "table '{table}' disappeared after migration (had {before_count} rows)"
                    ));
                    row_deltas.push(TableRowDelta {
                        table: table.clone(),
                        before: before_count,
                        after: 0,
                    });
                }
                Some(&after_count) => {
                    if after_count < before_count {
                        destructive_warnings.push(format!(
                            "table '{table}' lost rows after migration ({before_count} -> {after_count})"
                        ));
                    }
                    row_deltas.push(TableRowDelta {
                        table: table.clone(),
                        before: before_count,
                        after: after_count,
                    });
                }
            }
        }

        Self {
            tables_added,
            tables_removed,
            row_deltas,
            destructive_warnings,
        }
    }

    pub fn has_destructive_changes(&self) -> bool {
        !self.destructive_warnings.is_empty()
    }
}

/// Static finding for a potentially destructive statement inside a `.unid` migration script.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DestructiveMigrationFinding {
    pub migration_name: String,
    pub line: usize,
    pub reason: String,
    pub statement: String,
}

/// Scan ordered `.unid` migrations for destructive operations (`drop table`, `drop type`,
/// `truncate`, or `delete` without a `where` filter).
pub fn detect_destructive_migrations(
    migrations: &[MigrationScript],
) -> Vec<DestructiveMigrationFinding> {
    let mut findings = Vec::new();
    for mig in migrations {
        for (idx, raw_line) in mig.source.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("--")
                || trimmed.starts_with('#')
                || trimmed.starts_with("//")
            {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let tokens: Vec<&str> = lower.split_whitespace().collect();
            let reason = match tokens.as_slice() {
                ["drop", "table", ..] => Some("drops an existing table (`drop table`)"),
                ["drop", "type", ..] => Some("drops an existing schema type (`drop type`)"),
                ["truncate", ..] => Some("truncates table data (`truncate`)"),
                ["delete", rest @ ..] if !rest.contains(&"where") && !rest.contains(&"filter") => {
                    Some("unfiltered `delete` without a `filter`/`where` clause")
                }
                _ => None,
            };
            if let Some(reason) = reason {
                findings.push(DestructiveMigrationFinding {
                    migration_name: mig.name.clone(),
                    line: idx + 1,
                    reason: reason.to_owned(),
                    statement: trimmed.to_owned(),
                });
            }
        }
    }
    findings
}

/// A declarative HTTP behavior scenario stored in `tests/*.cirru`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BehaviorScenario {
    pub name: String,
    pub steps: Vec<BehaviorStep>,
}

/// One HTTP step in a [`BehaviorScenario`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BehaviorStep {
    pub name: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<JsonValue>,
    pub expect_status: u16,
    #[serde(default)]
    pub expect_json: Option<JsonValue>,
    #[serde(default)]
    pub capture: BTreeMap<String, String>,
    #[serde(default)]
    pub assert_expr: Option<String>,
}

impl BehaviorStep {
    pub fn is_mutating(&self) -> bool {
        !matches!(self.method.as_str(), "GET" | "HEAD" | "OPTIONS")
    }
}

impl BehaviorScenario {
    pub fn has_mutating_steps(&self) -> bool {
        self.steps.iter().any(BehaviorStep::is_mutating)
    }

    /// Parse a declarative behavior test file written in Cirru EDN (`tests/*.cirru`).
    pub fn parse_cirru_edn(source: &str) -> Result<Self> {
        let root = cirru_edn::parse(source).map_err(|err| {
            CercisError::bad_request(format!("invalid behavior test cirru: {err}"))
        })?;
        let name = edn_opt_str(&root, &["name"])?.unwrap_or_else(|| "unnamed scenario".to_owned());
        let steps_edn = edn_map_get(&root, &["steps"]).ok_or_else(|| {
            CercisError::bad_request("behavior test missing required :steps list")
        })?;
        let Edn::List(items) = steps_edn else {
            return Err(CercisError::bad_request(
                "behavior test :steps must be a list",
            ));
        };
        let mut steps = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let step_name =
                edn_opt_str(item, &["name"])?.unwrap_or_else(|| format!("step-{}", idx + 1));
            let method = edn_opt_str(item, &["method"])?
                .unwrap_or_else(|| "GET".to_owned())
                .to_ascii_uppercase();
            if !matches!(
                method.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) {
                return Err(CercisError::bad_request(format!(
                    "step '{step_name}': unsupported HTTP method '{method}'"
                )));
            }
            let path = edn_opt_str(item, &["path"])?.ok_or_else(|| {
                CercisError::bad_request(format!("step '{step_name}': missing :path"))
            })?;
            let expect_status = match edn_map_get(item, &["expect-status", "expect_status"]) {
                None | Some(Edn::Nil) => 200,
                Some(Edn::Number(n)) if *n >= 100.0 && *n <= 599.0 && n.fract() == 0.0 => *n as u16,
                Some(other) => {
                    return Err(CercisError::bad_request(format!(
                        "step '{step_name}': :expect-status must be an HTTP status integer, got {other}"
                    )));
                }
            };
            let headers = parse_string_map(item, &["headers"], &step_name)?;
            let capture = parse_string_map(item, &["capture"], &step_name)?;
            let body = edn_map_get(item, &["body"]).map(edn_to_json).transpose()?;
            let expect_json = edn_map_get(item, &["expect-json", "expect_json"])
                .map(edn_to_json)
                .transpose()?;
            let assert_expr = edn_opt_str(item, &["assert-expr", "assert_expr"])?;

            steps.push(BehaviorStep {
                name: step_name,
                method,
                path,
                headers,
                body,
                expect_status,
                expect_json,
                capture,
                assert_expr,
            });
        }
        Ok(Self { name, steps })
    }

    /// Load all sorted `*.cirru` behavior scenarios from `dir`.
    pub fn load_dir(dir: &Path) -> Result<Vec<(PathBuf, Self)>> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|e| {
            CercisError::bad_request(format!("read scenarios dir '{}': {e}", dir.display()))
        })? {
            let entry = entry.map_err(|e| CercisError::internal(e.to_string()))?;
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("cirru") {
                let name = entry.file_name().to_string_lossy().into_owned();
                files.push((name, path));
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = Vec::with_capacity(files.len());
        for (_, path) in files {
            let raw = std::fs::read_to_string(&path).map_err(|e| {
                CercisError::bad_request(format!("read scenario '{}': {e}", path.display()))
            })?;
            let scenario = Self::parse_cirru_edn(&raw).map_err(|e| {
                CercisError::bad_request(format!("in '{}': {}", path.display(), e.message))
            })?;
            out.push((path, scenario));
        }
        Ok(out)
    }
}

/// Replace `{{var}}` placeholders in a string using captured variables.
pub fn interpolate_vars(input: &str, vars: &BTreeMap<String, JsonValue>) -> String {
    let mut out = input.to_owned();
    for (k, v) in vars {
        let needle = format!("{{{{{k}}}}}");
        if out.contains(&needle) {
            let rep = match v {
                JsonValue::String(s) => s.clone(),
                JsonValue::Number(n) => n.to_string(),
                JsonValue::Bool(b) => b.to_string(),
                JsonValue::Null => "null".to_owned(),
                other => other.to_string(),
            };
            out = out.replace(&needle, &rep);
        }
    }
    out
}

/// Recursively interpolate `{{var}}` inside string values of a JSON request body.
pub fn interpolate_json_value(value: &JsonValue, vars: &BTreeMap<String, JsonValue>) -> JsonValue {
    match value {
        JsonValue::String(s) => JsonValue::String(interpolate_vars(s, vars)),
        JsonValue::Array(arr) => JsonValue::Array(
            arr.iter()
                .map(|v| interpolate_json_value(v, vars))
                .collect(),
        ),
        JsonValue::Object(map) => {
            let mut next = JsonMap::new();
            for (k, v) in map {
                next.insert(k.clone(), interpolate_json_value(v, vars));
            }
            JsonValue::Object(next)
        }
        other => other.clone(),
    }
}

/// Resolve a dot-separated path (supporting `.length` and numeric array indices like `notes.0.title`)
/// against a JSON document.
pub fn resolve_json_path(doc: &JsonValue, path: &str) -> Option<JsonValue> {
    let mut current = doc;
    let segments: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "length" && idx == segments.len() - 1 {
            return match current {
                JsonValue::Array(arr) => Some(JsonValue::from(arr.len() as i64)),
                JsonValue::Object(obj) => Some(JsonValue::from(obj.len() as i64)),
                JsonValue::String(s) => Some(JsonValue::from(s.chars().count() as i64)),
                _ => None,
            };
        }
        match current {
            JsonValue::Object(map) => {
                current = map.get(*seg)?;
            }
            JsonValue::Array(arr) => {
                let i: usize = seg.parse().ok()?;
                current = arr.get(i)?;
            }
            _ => return None,
        }
    }
    Some(current.clone())
}

/// Partial-match check: every field in `expected` must match `actual` (extra keys in `actual` are allowed).
pub fn json_partial_match(
    actual: &JsonValue,
    expected: &JsonValue,
) -> std::result::Result<(), String> {
    match (actual, expected) {
        (JsonValue::Object(a), JsonValue::Object(e)) => {
            for (k, ev) in e {
                let Some(av) = a.get(k) else {
                    return Err(format!("missing expected JSON key '{k}'"));
                };
                json_partial_match(av, ev).map_err(|err| format!("at '{k}': {err}"))?;
            }
            Ok(())
        }
        (JsonValue::Array(a), JsonValue::Array(e)) => {
            if a.len() < e.len() {
                return Err(format!(
                    "expected array length >= {}, got {}",
                    e.len(),
                    a.len()
                ));
            }
            for (idx, ev) in e.iter().enumerate() {
                json_partial_match(&a[idx], ev).map_err(|err| format!("at [{idx}]: {err}"))?;
            }
            Ok(())
        }
        (JsonValue::Number(a), JsonValue::Number(e)) => {
            if a.as_f64() == e.as_f64() {
                Ok(())
            } else {
                Err(format!("expected {e}, got {a}"))
            }
        }
        _ => {
            if actual == expected {
                Ok(())
            } else {
                Err(format!("expected {expected}, got {actual}"))
            }
        }
    }
}

/// Evaluate a concise invariant expression like:
/// - `notes.length == initial-count + 1`
/// - `notes.length >= initial-count`
/// - `note.title == "regression-probe"`
/// - `ok == true`
pub fn eval_behavior_assertion(
    expr: &str,
    response_json: &JsonValue,
    vars: &BTreeMap<String, JsonValue>,
) -> std::result::Result<(), String> {
    let ops = ["==", "!=", ">=", "<=", ">", "<"];
    let (lhs_raw, op, rhs_raw) = ops
        .iter()
        .find_map(|&op| expr.split_once(op).map(|(l, r)| (l.trim(), op, r.trim())))
        .ok_or_else(|| {
            format!("invalid :assert-expr '{expr}' (expected operator ==, !=, >=, <=, >, <)")
        })?;

    let lhs = eval_operand(lhs_raw, response_json, vars)?;
    let rhs = eval_operand(rhs_raw, response_json, vars)?;

    let ok = match op {
        "==" => values_equal(&lhs, &rhs),
        "!=" => !values_equal(&lhs, &rhs),
        ">=" | "<=" | ">" | "<" => {
            let a = lhs
                .as_f64()
                .ok_or_else(|| format!("left side '{lhs_raw}' is not numeric ({lhs})"))?;
            let b = rhs
                .as_f64()
                .ok_or_else(|| format!("right side '{rhs_raw}' is not numeric ({rhs})"))?;
            match op {
                ">=" => a >= b,
                "<=" => a <= b,
                ">" => a > b,
                "<" => a < b,
                _ => false,
            }
        }
        _ => false,
    };

    if ok {
        Ok(())
    } else {
        Err(format!("assertion failed: `{expr}` (lhs={lhs}, rhs={rhs})"))
    }
}

fn values_equal(a: &JsonValue, b: &JsonValue) -> bool {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => (x - y).abs() < f64::EPSILON,
        _ => a == b,
    }
}

fn eval_operand(
    raw: &str,
    response_json: &JsonValue,
    vars: &BTreeMap<String, JsonValue>,
) -> std::result::Result<JsonValue, String> {
    // Support simple binary `+` or `-` separated by spaces (e.g. `initial-count + 1`).
    if let Some((left, right)) = raw.split_once(" + ") {
        let a = eval_atom(left.trim(), response_json, vars)?
            .as_f64()
            .ok_or_else(|| format!("operand '{}' is not numeric", left.trim()))?;
        let b = eval_atom(right.trim(), response_json, vars)?
            .as_f64()
            .ok_or_else(|| format!("operand '{}' is not numeric", right.trim()))?;
        return Ok(JsonValue::from(a + b));
    }
    if let Some((left, right)) = raw.split_once(" - ") {
        let a = eval_atom(left.trim(), response_json, vars)?
            .as_f64()
            .ok_or_else(|| format!("operand '{}' is not numeric", left.trim()))?;
        let b = eval_atom(right.trim(), response_json, vars)?
            .as_f64()
            .ok_or_else(|| format!("operand '{}' is not numeric", right.trim()))?;
        return Ok(JsonValue::from(a - b));
    }
    eval_atom(raw, response_json, vars)
}

fn eval_atom(
    token: &str,
    response_json: &JsonValue,
    vars: &BTreeMap<String, JsonValue>,
) -> std::result::Result<JsonValue, String> {
    if (token.starts_with('"') && token.ends_with('"') && token.len() >= 2)
        || (token.starts_with('\'') && token.ends_with('\'') && token.len() >= 2)
    {
        return Ok(JsonValue::String(token[1..token.len() - 1].to_owned()));
    }
    if token == "true" {
        return Ok(JsonValue::Bool(true));
    }
    if token == "false" {
        return Ok(JsonValue::Bool(false));
    }
    if token == "null" {
        return Ok(JsonValue::Null);
    }
    if let Ok(n) = token.parse::<i64>() {
        return Ok(JsonValue::from(n));
    }
    if let Ok(n) = token.parse::<f64>() {
        return Ok(JsonValue::from(n));
    }
    if let Some(val) = vars.get(token) {
        return Ok(val.clone());
    }
    if let Some(val) = resolve_json_path(response_json, token) {
        return Ok(val);
    }
    Err(format!("unresolved path or variable '{token}'"))
}

fn edn_map_get<'a>(edn: &'a Edn, keys: &[&str]) -> Option<&'a Edn> {
    let Edn::Map(map) = edn else {
        return None;
    };
    for key in keys {
        if let Some(v) = map.get(&Edn::tag(*key)) {
            return Some(v);
        }
        if let Some(v) = map.get(&Edn::str(*key)) {
            return Some(v);
        }
    }
    None
}

fn edn_opt_str(edn: &Edn, keys: &[&str]) -> Result<Option<String>> {
    match edn_map_get(edn, keys) {
        None | Some(Edn::Nil) => Ok(None),
        Some(Edn::Str(s)) => Ok(Some(s.to_string())),
        Some(Edn::Tag(t)) => Ok(Some(t.arc_str().to_string())),
        Some(other) => Err(CercisError::bad_request(format!(
            "key :{} expects string, got {other}",
            keys[0]
        ))),
    }
}

fn parse_string_map(edn: &Edn, keys: &[&str], step_name: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(val) = edn_map_get(edn, keys) else {
        return Ok(out);
    };
    if matches!(val, Edn::Nil) {
        return Ok(out);
    }
    let Edn::Map(map) = val else {
        return Err(CercisError::bad_request(format!(
            "step '{step_name}': :{} must be a map",
            keys[0]
        )));
    };
    for (k, v) in map.0.iter() {
        let key_str = match k {
            Edn::Tag(t) => t.arc_str().to_string(),
            Edn::Str(s) => s.to_string(),
            other => {
                return Err(CercisError::bad_request(format!(
                    "step '{step_name}': map key must be tag or string, got {other}"
                )));
            }
        };
        let val_str = match v {
            Edn::Str(s) => s.to_string(),
            Edn::Tag(t) => t.arc_str().to_string(),
            other => {
                return Err(CercisError::bad_request(format!(
                    "step '{step_name}': value for '{key_str}' must be string, got {other}"
                )));
            }
        };
        out.insert(key_str, val_str);
    }
    Ok(out)
}

fn edn_to_json(edn: &Edn) -> Result<JsonValue> {
    match edn {
        Edn::Nil => Ok(JsonValue::Null),
        Edn::Bool(b) => Ok(JsonValue::Bool(*b)),
        Edn::Number(n) => {
            if n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 {
                Ok(JsonValue::from(*n as i64))
            } else {
                Ok(JsonValue::from(*n))
            }
        }
        Edn::Str(s) => Ok(JsonValue::String(s.to_string())),
        Edn::Tag(t) => Ok(JsonValue::String(t.arc_str().to_string())),
        Edn::Symbol(s) => Ok(JsonValue::String(s.to_string())),
        Edn::List(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items.iter() {
                arr.push(edn_to_json(item)?);
            }
            Ok(JsonValue::Array(arr))
        }
        Edn::Map(map) => {
            let mut obj = JsonMap::new();
            for (k, v) in map.0.iter() {
                let key = match k {
                    Edn::Tag(t) => t.arc_str().to_string(),
                    Edn::Str(s) => s.to_string(),
                    Edn::Symbol(s) => s.to_string(),
                    other => other.to_string(),
                };
                obj.insert(key, edn_to_json(v)?);
            }
            Ok(JsonValue::Object(obj))
        }
        other => Err(CercisError::bad_request(format!(
            "unsupported Cirru EDN value in test body: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destructive_migration_detector_flags_drop_and_unfiltered_delete() {
        let safe = MigrationScript::from_source(
            "001_init.unid",
            "-- comment\ntype Note =\n  id int\ntable notes Note\n  key id\n",
        );
        let bad = MigrationScript::from_source(
            "002_drop.unid",
            "drop table notes\ndelete archive_notes\n",
        );
        let findings = detect_destructive_migrations(&[safe, bad]);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].migration_name, "002_drop.unid");
        assert!(findings[0].reason.contains("drop table"));
        assert!(findings[1].reason.contains("unfiltered `delete`"));
    }

    #[test]
    fn migration_diff_flags_removed_table_and_row_drop() {
        let before = BTreeMap::from([("notes".into(), 10), ("tags".into(), 3)]);
        let after = BTreeMap::from([("notes".into(), 7), ("archive".into(), 0)]);
        let diff = MigrationDiffReport::from_counts(&before, &after);
        assert_eq!(diff.tables_added, vec!["archive"]);
        assert_eq!(diff.tables_removed, vec!["tags"]);
        assert!(diff.has_destructive_changes());
        assert_eq!(diff.destructive_warnings.len(), 2);
    }

    #[test]
    fn behavior_scenario_cirru_parse_and_assertion_eval() {
        let src = r#"
{}
  :name "|notes CRUD & legacy compatibility"
  :steps $ []
    {} (:name "|read existing notes")
      :method |GET
      :path |/api/notes
      :expect-status 200
      :expect-json $ {} (:ok true)
      :capture $ {} (:initial-count |notes.length)
    {} (:name "|create a note")
      :method |POST
      :path |/api/notes
      :body $ {} (:title "|regression-probe") (:tag |test)
      :expect-status 200
      :expect-json $ {} (:ok true)
    {} (:name "|verify count increased")
      :method |GET
      :path |/api/notes
      :expect-status 200
      :assert-expr "|notes.length == initial-count + 1"
"#;
        let scenario = BehaviorScenario::parse_cirru_edn(src).unwrap();
        assert_eq!(scenario.name, "notes CRUD & legacy compatibility");
        assert_eq!(scenario.steps.len(), 3);
        assert!(scenario.has_mutating_steps());

        let resp1 = serde_json::json!({ "ok": true, "notes": [{ "id": 1, "title": "Old" }] });
        json_partial_match(&resp1, scenario.steps[0].expect_json.as_ref().unwrap()).unwrap();
        let mut vars = BTreeMap::new();
        vars.insert(
            "initial-count".into(),
            resolve_json_path(&resp1, "notes.length").unwrap(),
        );

        let resp2 = serde_json::json!({
            "ok": true,
            "notes": [
                { "id": 1, "title": "Old" },
                { "id": 2, "title": "regression-probe" }
            ]
        });
        eval_behavior_assertion(
            scenario.steps[2].assert_expr.as_deref().unwrap(),
            &resp2,
            &vars,
        )
        .unwrap();
    }
}
