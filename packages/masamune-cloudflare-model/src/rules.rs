use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ModelError, ModelResult};
use crate::field_value::DynamicMap;

/// Minimal authentication context needed by `RulesEngine`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RulesAuthContext {
    pub uid: Option<String>,
    #[serde(default)]
    pub claims: DynamicMap,
}

/// Concrete operations supported by `rules.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RulesOperation {
    Get,
    Create,
    Update,
    Delete,
}

/// Operation keys accepted in a rule entry (concrete operations + aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RulesOperationKey {
    Get,
    Create,
    Update,
    Delete,
    Read,
    Write,
}

impl From<RulesOperation> for RulesOperationKey {
    fn from(op: RulesOperation) -> Self {
        match op {
            RulesOperation::Get => Self::Get,
            RulesOperation::Create => Self::Create,
            RulesOperation::Update => Self::Update,
            RulesOperation::Delete => Self::Delete,
        }
    }
}

/// Rule target names supported by `rules.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RulesTarget {
    Database,
    Storage,
}

impl RulesTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Storage => "storage",
        }
    }
}

/// Access rule for an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RulesAccessRule {
    Simple(SimpleAccessRule),
    Structured(StructuredAccessRule),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SimpleAccessRule {
    Deny,
    Allow,
    Authenticated,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum StructuredAccessRule {
    #[serde(rename = "fieldMatch")]
    FieldMatch { field: String },
    #[serde(rename = "field")]
    Field {
        field: String,
        #[serde(default, skip_serializing_if = "is_false")]
        server: bool,
    },
    #[serde(rename = "path")]
    Path {
        param: String,
        #[serde(default, skip_serializing_if = "is_false")]
        server: bool,
    },
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl RulesAccessRule {
    pub fn deny() -> Self {
        Self::Simple(SimpleAccessRule::Deny)
    }
    pub fn allow() -> Self {
        Self::Simple(SimpleAccessRule::Allow)
    }
    pub fn authenticated() -> Self {
        Self::Simple(SimpleAccessRule::Authenticated)
    }
    pub fn server() -> Self {
        Self::Simple(SimpleAccessRule::Server)
    }
}

/// Rule entry for a matched path.
pub type RulesEntry = BTreeMap<RulesOperationKey, RulesAccessRule>;

/// Rule map keyed by path pattern.
pub type RulesMap = BTreeMap<String, RulesEntry>;

/// `rules.json` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesConfig {
    pub version: String,
    pub rules: BTreeMap<RulesTarget, RulesMap>,
}

/// Validated rules configuration with target-prefixed normalized rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedRulesConfig {
    pub version: String,
    pub rules: BTreeMap<RulesTarget, RulesMap>,
    pub normalized_rules: RulesMap,
}

/// A named parameter embedded in a rule path segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPathParamSegment {
    pub name: String,
    pub prefix: String,
    pub suffix: String,
}

/// A named parameter matched against a request path segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPathParamMatch {
    pub name: String,
    pub prefix: String,
    pub suffix: String,
    pub value: String,
}

/// Result of matching a rule path against a request path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulePathMatch {
    pub matched: bool,
    pub rule_path: String,
    pub params: HashMap<String, String>,
    pub literal_segments: usize,
    pub embedded_literal_characters: usize,
    pub named_wildcard_segments: usize,
    pub wildcard_segments: usize,
    pub deep_wildcard_segments: usize,
    pub matched_segments: usize,
}

/// Access mode resolved from rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RulesAccessMode {
    None,
    Functions,
    Direct,
}

/// Database token authorization resolved from rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RulesDatabaseTokenAuthorization {
    #[serde(rename = "read-only")]
    ReadOnly,
    #[serde(rename = "full-access")]
    FullAccess,
}

/// Target input for database token rules evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesTokenTargetInput {
    pub table: String,
    pub operations: Vec<RulesOperationKey>,
}

/// Target output for database token rules evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesTokenTargetOutput {
    pub table: String,
    pub operations: Vec<RulesOperationKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_mode: Option<RulesAccessMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_mode: Option<RulesAccessMode>,
}

/// Database token access resolved from rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesDatabaseTokenAccess {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization: Option<RulesDatabaseTokenAuthorization>,
    pub read_mode: RulesAccessMode,
    pub write_mode: RulesAccessMode,
    pub scopes: Vec<RulesTokenTargetOutput>,
}

pub type FetchDocumentFn<'a> =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = Option<DynamicMap>> + 'a>> + 'a>;

/// Input for evaluating rules.
pub struct RulesEvaluationInput<'a> {
    pub path: String,
    pub target: Option<RulesTarget>,
    pub operation: RulesOperationKey,
    pub authentication: Option<&'a RulesAuthContext>,
    pub fetch_document: Option<FetchDocumentFn<'a>>,
    pub server: bool,
}

/// Result of evaluating rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesEvaluationResult {
    pub allowed: bool,
    pub rule_path: Option<String>,
    pub access: Option<RulesAccessRule>,
    pub params: Option<HashMap<String, String>>,
}

/// Parse a rule path segment containing one named parameter (`prefix{name}suffix`).
pub fn parse_named_path_param_segment(segment: &str) -> Option<NamedPathParamSegment> {
    let open = segment.find('{')?;
    let close = segment.find('}')?;
    if close <= open + 1 {
        return None;
    }
    let prefix = &segment[..open];
    let name = &segment[open + 1..close];
    let suffix = &segment[close + 1..];
    if prefix.contains('{')
        || prefix.contains('}')
        || suffix.contains('{')
        || suffix.contains('}')
    {
        return None;
    }
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some(NamedPathParamSegment {
        name: name.to_string(),
        prefix: prefix.to_string(),
        suffix: suffix.to_string(),
    })
}

/// Match a named parameter rule segment and extract its value.
pub fn match_named_path_param_segment(segment: &str, value: &str) -> Option<NamedPathParamMatch> {
    let parsed = parse_named_path_param_segment(segment)?;
    if !value.starts_with(&parsed.prefix) || !value.ends_with(&parsed.suffix) {
        return None;
    }
    if value.len() < parsed.prefix.len() + parsed.suffix.len() {
        return None;
    }
    let end = value.len() - parsed.suffix.len();
    let param_value = &value[parsed.prefix.len()..end];
    if param_value.is_empty() {
        return None;
    }
    Some(NamedPathParamMatch {
        name: parsed.name,
        prefix: parsed.prefix,
        suffix: parsed.suffix,
        value: param_value.to_string(),
    })
}

/// Validate a rule path.
pub fn validate_rule_path(path: &str) -> ModelResult<()> {
    if path.is_empty() {
        return Err(ModelError::InvalidPath(
            "Rule path must be a non-empty string.".into(),
        ));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(ModelError::InvalidPath(format!(
            "Rule path must not start or end with '/': {path}"
        )));
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.iter().any(|s| s.is_empty()) {
        return Err(ModelError::InvalidPath(format!(
            "Rule path must not contain empty segments: {path}"
        )));
    }
    let mut param_names = HashSet::new();
    for segment in &segments {
        let path_param = parse_named_path_param_segment(segment);
        if (segment.contains('{') || segment.contains('}')) && path_param.is_none() {
            return Err(ModelError::InvalidPath(format!(
                "Invalid path parameter segment '{segment}' in rule path: {path}"
            )));
        }
        if let Some(param) = path_param {
            if !param_names.insert(param.name.clone()) {
                return Err(ModelError::InvalidPath(format!(
                    "Duplicate path parameter '{}' in rule path: {path}",
                    param.name
                )));
            }
        }
    }
    if let Some(idx) = segments.iter().position(|s| *s == "**") {
        if idx != segments.len() - 1 {
            return Err(ModelError::InvalidPath(format!(
                "'**' must be the last segment in rule path: {path}"
            )));
        }
    }
    Ok(())
}

/// Load and validate a `rules.json` value.
pub fn load_rules_config(input: &Value) -> ModelResult<LoadedRulesConfig> {
    let obj = input
        .as_object()
        .ok_or_else(|| ModelError::InvalidRules("Rules config must be an object.".into()))?;
    let version = obj
        .get("version")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ModelError::InvalidRules("Rules config version must be a non-empty string.".into())
        })?
        .to_string();
    let rules_obj = obj
        .get("rules")
        .and_then(|v| v.as_object())
        .ok_or_else(|| ModelError::InvalidRules("Rules config rules must be an object.".into()))?;

    let mut rules: BTreeMap<RulesTarget, RulesMap> = BTreeMap::new();
    let mut normalized_rules: RulesMap = BTreeMap::new();

    for (target_key, map_val) in rules_obj {
        let target = match target_key.as_str() {
            "database" => RulesTarget::Database,
            "storage" => RulesTarget::Storage,
            other => {
                return Err(ModelError::InvalidRules(format!(
                    "Unsupported rules target '{other}'."
                )));
            }
        };
        let map = map_val.as_object().ok_or_else(|| {
            ModelError::InvalidRules(format!("Rules target '{target_key}' must be an object map."))
        })?;
        let mut target_rules: RulesMap = BTreeMap::new();
        for (path, entry_val) in map {
            validate_rule_path(path)?;
            let entry = validate_rules_entry(path, entry_val)?;
            target_rules.insert(path.clone(), entry.clone());
            normalized_rules.insert(format!("{target_key}/{path}"), entry);
        }
        rules.insert(target, target_rules);
    }

    Ok(LoadedRulesConfig {
        version,
        rules,
        normalized_rules,
    })
}

fn validate_rules_entry(path: &str, value: &Value) -> ModelResult<RulesEntry> {
    let obj = value
        .as_object()
        .ok_or_else(|| ModelError::InvalidRules(format!("Rule entry must be an object: {path}")))?;
    let mut result = RulesEntry::new();
    for (op_str, access_val) in obj {
        let op = match op_str.as_str() {
            "get" => RulesOperationKey::Get,
            "create" => RulesOperationKey::Create,
            "update" => RulesOperationKey::Update,
            "delete" => RulesOperationKey::Delete,
            "read" => RulesOperationKey::Read,
            "write" => RulesOperationKey::Write,
            other => {
                return Err(ModelError::InvalidRules(format!(
                    "Unsupported rule operation '{other}' in {path}."
                )));
            }
        };
        let access = validate_access_rule(path, op_str, access_val)?;
        result.insert(op, access);
    }
    Ok(result)
}

fn validate_access_rule(path: &str, operation: &str, value: &Value) -> ModelResult<RulesAccessRule> {
    if let Some(s) = value.as_str() {
        return match s {
            "deny" => Ok(RulesAccessRule::deny()),
            "allow" => Ok(RulesAccessRule::allow()),
            "authenticated" => Ok(RulesAccessRule::authenticated()),
            "server" => Ok(RulesAccessRule::server()),
            other => Err(ModelError::InvalidRules(format!(
                "Unsupported access rule '{other}' for {operation} in {path}."
            ))),
        };
    }
    if let Some(obj) = value.as_object() {
        let rule_type = obj.get("type").and_then(|v| v.as_str());
        let server = obj.get("server").and_then(|v| v.as_bool()).unwrap_or(false);
        match rule_type {
            Some("fieldMatch") => {
                if let Some(field) = obj.get("field").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    return Ok(RulesAccessRule::Structured(
                        StructuredAccessRule::FieldMatch {
                            field: field.to_string(),
                        },
                    ));
                }
            }
            Some("field") => {
                if let Some(field) = obj.get("field").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    return Ok(RulesAccessRule::Structured(StructuredAccessRule::Field {
                        field: field.to_string(),
                        server,
                    }));
                }
            }
            Some("path") => {
                if let Some(param) = obj.get("param").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    return Ok(RulesAccessRule::Structured(StructuredAccessRule::Path {
                        param: param.to_string(),
                        server,
                    }));
                }
            }
            _ => {}
        }
    }
    Err(ModelError::InvalidRules(format!(
        "Invalid access rule for {operation} in {path}."
    )))
}

/// Match a rule path against a request path.
pub fn match_rule_path(rule_path: &str, request_path: &str) -> ModelResult<RulePathMatch> {
    validate_rule_path(rule_path)?;
    let rule_segments = split_path(rule_path);
    let request_segments = split_path(request_path);
    let mut params = HashMap::new();
    let mut literal_segments = 0;
    let mut embedded_literal_characters = 0;
    let mut named_wildcard_segments = 0;
    let mut wildcard_segments = 0;

    for (i, rule_segment) in rule_segments.iter().enumerate() {
        if *rule_segment == "**" {
            return Ok(RulePathMatch {
                matched: true,
                rule_path: rule_path.to_string(),
                params,
                literal_segments,
                embedded_literal_characters,
                named_wildcard_segments,
                wildcard_segments,
                deep_wildcard_segments: 1,
                matched_segments: request_segments.len(),
            });
        }
        let Some(request_segment) = request_segments.get(i) else {
            return Ok(unmatched(rule_path));
        };
        if *rule_segment == "*" {
            wildcard_segments += 1;
            continue;
        }
        if let Some(path_param) = parse_named_path_param_segment(rule_segment) {
            let Some(param_match) = match_named_path_param_segment(rule_segment, request_segment)
            else {
                return Ok(unmatched(rule_path));
            };
            params.insert(path_param.name, param_match.value);
            embedded_literal_characters += path_param.prefix.len() + path_param.suffix.len();
            named_wildcard_segments += 1;
            wildcard_segments += 1;
            continue;
        }
        if rule_segment != request_segment {
            return Ok(unmatched(rule_path));
        }
        literal_segments += 1;
    }

    if rule_segments.len() > request_segments.len() {
        return Ok(unmatched(rule_path));
    }
    Ok(RulePathMatch {
        matched: true,
        rule_path: rule_path.to_string(),
        params,
        literal_segments,
        embedded_literal_characters,
        named_wildcard_segments,
        wildcard_segments,
        deep_wildcard_segments: 0,
        matched_segments: rule_segments.len(),
    })
}

fn compare_rule_path_match(a: &RulePathMatch, b: &RulePathMatch) -> Ordering {
    b.literal_segments
        .cmp(&a.literal_segments)
        .then_with(|| b.embedded_literal_characters.cmp(&a.embedded_literal_characters))
        .then_with(|| a.deep_wildcard_segments.cmp(&b.deep_wildcard_segments))
        .then_with(|| b.named_wildcard_segments.cmp(&a.named_wildcard_segments))
        .then_with(|| a.wildcard_segments.cmp(&b.wildcard_segments))
        .then_with(|| b.matched_segments.cmp(&a.matched_segments))
        .then_with(|| a.rule_path.cmp(&b.rule_path))
}

/// Sort matches from most specific to least specific.
pub fn sort_rule_path_matches(mut matches: Vec<RulePathMatch>) -> Vec<RulePathMatch> {
    matches.sort_by(compare_rule_path_match);
    matches
}

fn split_path(path: &str) -> Vec<&str> {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
        return Vec::new();
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.iter().any(|s| s.is_empty()) {
        return Vec::new();
    }
    segments
}

fn unmatched(rule_path: &str) -> RulePathMatch {
    RulePathMatch {
        matched: false,
        rule_path: rule_path.to_string(),
        params: HashMap::new(),
        literal_segments: 0,
        embedded_literal_characters: 0,
        named_wildcard_segments: 0,
        wildcard_segments: 0,
        deep_wildcard_segments: 0,
        matched_segments: 0,
    }
}

/// Build a normalized rules path (alias of `build_database_rules_path`).
pub fn build_rules_path(
    database: &str,
    table: Option<&str>,
    index_key: Option<&str>,
) -> ModelResult<String> {
    build_database_rules_path(database, table, index_key)
}

/// Build a normalized database rules path.
pub fn build_database_rules_path(
    database: &str,
    table: Option<&str>,
    index_key: Option<&str>,
) -> ModelResult<String> {
    let mut parts = vec![encode_rules_path_segment(database)?];
    if let Some(t) = table {
        parts.push(encode_rules_path_segment(t)?);
    }
    if let Some(k) = index_key {
        parts.push(encode_rules_path_segment(k)?);
    }
    Ok(parts.join("/"))
}

/// Build a normalized storage rules path.
pub fn build_storage_rules_path(path: &str) -> ModelResult<String> {
    let mut parts = Vec::new();
    for segment in path.trim().split('/').filter(|s| !s.is_empty()) {
        parts.push(encode_rules_path_segment(segment)?);
    }
    Ok(parts.join("/"))
}

fn encode_rules_path_segment(segment: &str) -> ModelResult<String> {
    if segment.is_empty() || segment.contains('/') {
        return Err(ModelError::InvalidPath(format!(
            "Invalid rules path segment: {segment}"
        )));
    }
    Ok(segment.to_string())
}

/// Normalize HTTP method to rules operation.
pub fn normalize_http_method_to_rules_operation(method: &str) -> ModelResult<RulesOperation> {
    match method.to_ascii_uppercase().as_str() {
        "GET" => Ok(RulesOperation::Get),
        "POST" => Ok(RulesOperation::Create),
        "PUT" => Ok(RulesOperation::Update),
        "DELETE" => Ok(RulesOperation::Delete),
        _ => Err(ModelError::UnsupportedHttpMethod(method.to_string())),
    }
}

/// Normalize operation aliases to concrete operations.
pub fn normalize_rules_operation(operation: RulesOperationKey) -> RulesOperation {
    match operation {
        RulesOperationKey::Read | RulesOperationKey::Get => RulesOperation::Get,
        RulesOperationKey::Write | RulesOperationKey::Create => RulesOperation::Create,
        RulesOperationKey::Update => RulesOperation::Update,
        RulesOperationKey::Delete => RulesOperation::Delete,
    }
}

/// Expand operation aliases to concrete operations.
pub fn expand_rules_operation(operation: RulesOperationKey) -> Vec<RulesOperation> {
    match operation {
        RulesOperationKey::Read | RulesOperationKey::Get => vec![RulesOperation::Get],
        RulesOperationKey::Write => vec![
            RulesOperation::Create,
            RulesOperation::Update,
            RulesOperation::Delete,
        ],
        RulesOperationKey::Create => vec![RulesOperation::Create],
        RulesOperationKey::Update => vec![RulesOperation::Update],
        RulesOperationKey::Delete => vec![RulesOperation::Delete],
    }
}

/// Resolve operation lookup order.
pub fn resolve_rules_operation(operation: RulesOperationKey) -> [RulesOperationKey; 2] {
    match normalize_rules_operation(operation) {
        RulesOperation::Get => [RulesOperationKey::Get, RulesOperationKey::Read],
        RulesOperation::Create => [RulesOperationKey::Create, RulesOperationKey::Write],
        RulesOperation::Update => [RulesOperationKey::Update, RulesOperationKey::Write],
        RulesOperation::Delete => [RulesOperationKey::Delete, RulesOperationKey::Write],
    }
}

/// Rules evaluation engine.
#[derive(Debug, Clone)]
pub struct RulesEngine {
    config: LoadedRulesConfig,
}

impl RulesEngine {
    pub fn new(config: &Value) -> ModelResult<Self> {
        Ok(Self {
            config: load_rules_config(config)?,
        })
    }

    pub fn from_loaded(config: LoadedRulesConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &LoadedRulesConfig {
        &self.config
    }

    pub async fn evaluate<'a>(&self, input: RulesEvaluationInput<'a>) -> RulesEvaluationResult {
        let operation = normalize_rules_operation(input.operation);
        let path = match input.target {
            Some(target) => {
                let trimmed = input.path.trim().trim_matches('/');
                format!("{}/{trimmed}", target.as_str())
            }
            None => input.path,
        };

        let mut matches = Vec::new();
        for rule_path in self.config.normalized_rules.keys() {
            if let Ok(m) = match_rule_path(rule_path, &path) {
                if m.matched {
                    matches.push(m);
                }
            }
        }
        if matches.is_empty() {
            return RulesEvaluationResult {
                allowed: false,
                rule_path: None,
                access: None,
                params: None,
            };
        }

        let sorted = sort_rule_path_matches(matches);
        let (resolved_path, entry, params_map) = self.resolve_inherited_rule(&sorted);
        let Some((access, params)) = resolve_access_rule(&entry, &params_map, operation) else {
            return RulesEvaluationResult {
                allowed: false,
                rule_path: Some(resolved_path),
                access: None,
                params: None,
            };
        };

        let allowed = evaluate_access_rule(
            &access,
            input.authentication,
            input.fetch_document.as_ref(),
            &params,
            input.server,
        )
        .await;

        RulesEvaluationResult {
            allowed,
            rule_path: Some(resolved_path),
            access: Some(access),
            params: Some(params),
        }
    }

    pub fn has_scoped_restriction(
        &self,
        database: &str,
        table: &str,
        operation: RulesOperationKey,
    ) -> bool {
        let normalized = normalize_rules_operation(operation);
        let empty_params = HashMap::new();
        for (rule_path, entry) in &self.config.normalized_rules {
            if !is_rule_path_in_table_scope(rule_path, database, table) {
                continue;
            }
            if let Some((access, _)) = resolve_access_rule(entry, &empty_params, normalized) {
                if !is_direct_safe_scope_access(&access) {
                    return true;
                }
            }
        }
        false
    }

    pub fn has_scoped_deny(
        &self,
        database: &str,
        table: &str,
        operation: RulesOperationKey,
    ) -> bool {
        let normalized = normalize_rules_operation(operation);
        let empty_params = HashMap::new();
        for (rule_path, entry) in &self.config.normalized_rules {
            if !is_rule_path_in_table_scope(rule_path, database, table) {
                continue;
            }
            if let Some((RulesAccessRule::Simple(SimpleAccessRule::Deny), _)) =
                resolve_access_rule(entry, &empty_params, normalized)
            {
                return true;
            }
        }
        false
    }

    pub fn has_database_scoped_restriction(
        &self,
        database: &str,
        operation: RulesOperationKey,
    ) -> bool {
        let normalized = normalize_rules_operation(operation);
        let empty_params = HashMap::new();
        for (rule_path, entry) in &self.config.normalized_rules {
            if !is_rule_path_in_database_scope(rule_path, database) {
                continue;
            }
            if let Some((access, _)) = resolve_access_rule(entry, &empty_params, normalized) {
                if !is_direct_safe_scope_access(&access) {
                    return true;
                }
            }
        }
        false
    }

    fn resolve_inherited_rule(
        &self,
        matches: &[RulePathMatch],
    ) -> (
        String,
        RulesEntry,
        HashMap<RulesOperationKey, HashMap<String, String>>,
    ) {
        let mut inherited = RulesEntry::new();
        let mut inherited_params: HashMap<RulesOperationKey, HashMap<String, String>> =
            HashMap::new();
        let mut rule_path = matches
            .first()
            .map(|m| m.rule_path.clone())
            .unwrap_or_default();

        for m in matches.iter().rev() {
            let Some(entry) = self.config.normalized_rules.get(&m.rule_path) else {
                continue;
            };
            rule_path = m.rule_path.clone();
            for (op, access) in entry {
                inherited.insert(*op, access.clone());
                inherited_params.insert(*op, m.params.clone());
            }
        }

        (rule_path, inherited, inherited_params)
    }
}

fn resolve_access_rule(
    entry: &RulesEntry,
    params: &HashMap<RulesOperationKey, HashMap<String, String>>,
    operation: RulesOperation,
) -> Option<(RulesAccessRule, HashMap<String, String>)> {
    for op_key in resolve_rules_operation(operation.into()) {
        if let Some(access) = entry.get(&op_key) {
            return Some((
                access.clone(),
                params.get(&op_key).cloned().unwrap_or_default(),
            ));
        }
    }
    None
}

async fn evaluate_access_rule<'a>(
    access: &RulesAccessRule,
    authentication: Option<&'a RulesAuthContext>,
    fetch_document: Option<&FetchDocumentFn<'a>>,
    params: &HashMap<String, String>,
    server: bool,
) -> bool {
    match access {
        RulesAccessRule::Simple(SimpleAccessRule::Deny) => false,
        RulesAccessRule::Simple(SimpleAccessRule::Allow) => true,
        RulesAccessRule::Simple(SimpleAccessRule::Authenticated) => {
            authentication.and_then(|a| a.uid.as_deref()).is_some_and(|u| !u.is_empty())
        }
        RulesAccessRule::Simple(SimpleAccessRule::Server) => server,
        RulesAccessRule::Structured(StructuredAccessRule::FieldMatch { field }) => {
            let Some(uid) = authentication.and_then(|a| a.uid.as_deref()).filter(|u| !u.is_empty())
            else {
                return false;
            };
            let Some(fetcher) = fetch_document else {
                return false;
            };
            let doc = fetcher().await;
            doc.as_ref()
                .and_then(|d| d.get(field))
                .and_then(|v| v.as_str())
                == Some(uid)
        }
        RulesAccessRule::Structured(StructuredAccessRule::Field {
            field,
            server: require_server,
        }) => {
            if *require_server && !server {
                return false;
            }
            let Some(uid) = authentication.and_then(|a| a.uid.as_deref()).filter(|u| !u.is_empty())
            else {
                return false;
            };
            let Some(fetcher) = fetch_document else {
                return false;
            };
            let doc = fetcher().await;
            doc.as_ref()
                .and_then(|d| d.get(field))
                .and_then(|v| v.as_str())
                == Some(uid)
        }
        RulesAccessRule::Structured(StructuredAccessRule::Path {
            param,
            server: require_server,
        }) => {
            if *require_server && !server {
                return false;
            }
            let Some(uid) = authentication.and_then(|a| a.uid.as_deref()).filter(|u| !u.is_empty())
            else {
                return false;
            };
            params.get(param).map(|s| s.as_str()) == Some(uid)
        }
    }
}

/// Filter token targets by rules.
pub async fn filter_allowed_scope(
    engine: &RulesEngine,
    database: &str,
    scope: &[RulesTokenTargetInput],
    authentication: Option<&RulesAuthContext>,
) -> ModelResult<Vec<RulesTokenTargetInput>> {
    let mut allowed = Vec::new();
    for item in scope {
        let mut operations = Vec::new();
        for &op_key in &item.operations {
            let expanded = expand_rules_operation(op_key);
            let mut all_ok = true;
            for op in expanded {
                let res = engine
                    .evaluate(RulesEvaluationInput {
                        path: build_rules_path(database, Some(&item.table), Some("*"))?,
                        target: Some(RulesTarget::Database),
                        operation: op.into(),
                        authentication,
                        fetch_document: None,
                        server: false,
                    })
                    .await;
                if !res.allowed {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                operations.push(op_key);
            }
        }
        if !operations.is_empty() {
            allowed.push(RulesTokenTargetInput {
                table: item.table.clone(),
                operations,
            });
        }
    }
    Ok(allowed)
}

/// Resolve database token access from rules.
pub async fn resolve_database_token_access(
    engine: &RulesEngine,
    database: &str,
    operations: Option<&[RulesOperationKey]>,
    scope: &[RulesTokenTargetInput],
    authentication: Option<&RulesAuthContext>,
) -> ModelResult<Option<RulesDatabaseTokenAccess>> {
    let path = build_database_rules_path(database, None, None)?;
    let direct_read = engine
        .evaluate(RulesEvaluationInput {
            path: path.clone(),
            target: Some(RulesTarget::Database),
            operation: RulesOperationKey::Read,
            authentication,
            fetch_document: None,
            server: false,
        })
        .await;
    let server_read = if direct_read.allowed {
        direct_read.clone()
    } else {
        engine
            .evaluate(RulesEvaluationInput {
                path: path.clone(),
                target: Some(RulesTarget::Database),
                operation: RulesOperationKey::Read,
                authentication,
                fetch_document: None,
                server: true,
            })
            .await
    };
    if !server_read.allowed {
        return Ok(None);
    }

    let direct_db_write = evaluate_database_write(engine, &path, authentication, false).await;
    let server_db_write = if direct_db_write {
        true
    } else {
        evaluate_database_write(engine, &path, authentication, true).await
    };

    let mut scopes = resolve_scope_modes(engine, database, scope, authentication).await?;
    let requested_ops = operations.unwrap_or(&[]);
    let requests_db_read = requires_read(requested_ops);
    let requests_db_write = requires_write(requested_ops);
    let has_targets = !scope.is_empty();

    let restricted_db_read = expand_rules_operation(RulesOperationKey::Read)
        .into_iter()
        .any(|op| engine.has_database_scoped_restriction(database, op.into()));
    let restricted_db_write = expand_rules_operation(RulesOperationKey::Write)
        .into_iter()
        .any(|op| engine.has_database_scoped_restriction(database, op.into()));

    let db_read_mode = if restricted_db_read {
        if server_read.allowed {
            RulesAccessMode::Functions
        } else {
            RulesAccessMode::None
        }
    } else if direct_read.allowed {
        RulesAccessMode::Direct
    } else {
        RulesAccessMode::Functions
    };

    let db_write_mode = if restricted_db_write {
        if server_db_write {
            RulesAccessMode::Functions
        } else {
            RulesAccessMode::None
        }
    } else if direct_db_write {
        RulesAccessMode::Direct
    } else if server_db_write {
        RulesAccessMode::Functions
    } else {
        RulesAccessMode::None
    };

    for item in &mut scopes {
        if item.read_mode == Some(RulesAccessMode::Direct) && db_read_mode != RulesAccessMode::Direct
        {
            item.read_mode = Some(db_read_mode);
        }
        if item.write_mode == Some(RulesAccessMode::Direct)
            && db_write_mode != RulesAccessMode::Direct
        {
            item.write_mode = Some(db_write_mode);
        }
    }

    let read_modes: Vec<RulesAccessMode> = scopes
        .iter()
        .filter(|i| requires_read(&i.operations))
        .map(|i| i.read_mode.unwrap_or(RulesAccessMode::None))
        .collect();
    let write_modes: Vec<RulesAccessMode> = scopes
        .iter()
        .filter(|i| requires_write(&i.operations))
        .map(|i| i.write_mode.unwrap_or(RulesAccessMode::None))
        .collect();

    let read_mode = resolve_overall_mode(
        &read_modes,
        if !has_targets && (requested_ops.is_empty() || requests_db_read) {
            db_read_mode
        } else {
            RulesAccessMode::None
        },
    );
    let mut write_mode = resolve_overall_mode(
        &write_modes,
        if !has_targets && (requested_ops.is_empty() || requests_db_write) {
            db_write_mode
        } else {
            RulesAccessMode::None
        },
    );

    if read_mode == RulesAccessMode::Functions && write_mode == RulesAccessMode::Direct {
        write_mode = if server_db_write {
            RulesAccessMode::Functions
        } else {
            RulesAccessMode::None
        };
    }

    let authorization = resolve_token_authorization(read_mode, write_mode);
    Ok(Some(RulesDatabaseTokenAccess {
        authorization,
        read_mode,
        write_mode,
        scopes,
    }))
}

/// Resolve database token authorization from rules.
pub async fn resolve_database_token_authorization(
    engine: &RulesEngine,
    database: &str,
    authentication: Option<&RulesAuthContext>,
) -> ModelResult<Option<RulesDatabaseTokenAuthorization>> {
    Ok(
        resolve_database_token_access(engine, database, None, &[], authentication)
            .await?
            .and_then(|a| a.authorization),
    )
}

async fn resolve_scope_modes(
    engine: &RulesEngine,
    database: &str,
    scope: &[RulesTokenTargetInput],
    authentication: Option<&RulesAuthContext>,
) -> ModelResult<Vec<RulesTokenTargetOutput>> {
    let mut resolved = Vec::new();
    for item in scope {
        let read_mode = if requires_read(&item.operations) {
            Some(
                resolve_scoped_operation_mode(
                    engine,
                    database,
                    &item.table,
                    RulesOperationKey::Read,
                    authentication,
                )
                .await?,
            )
        } else {
            None
        };
        let write_mode = if requires_write(&item.operations) {
            Some(
                resolve_scoped_operation_mode(
                    engine,
                    database,
                    &item.table,
                    RulesOperationKey::Write,
                    authentication,
                )
                .await?,
            )
        } else {
            None
        };
        resolved.push(RulesTokenTargetOutput {
            table: item.table.clone(),
            operations: item.operations.clone(),
            read_mode,
            write_mode,
        });
    }
    Ok(resolved)
}

async fn resolve_scoped_operation_mode(
    engine: &RulesEngine,
    database: &str,
    table: &str,
    operation: RulesOperationKey,
    authentication: Option<&RulesAuthContext>,
) -> ModelResult<RulesAccessMode> {
    let path = build_rules_path(database, Some(table), Some("*"))?;
    let expanded = expand_rules_operation(operation);
    let mut direct_allowed = true;
    for &op in &expanded {
        let res = engine
            .evaluate(RulesEvaluationInput {
                path: path.clone(),
                target: Some(RulesTarget::Database),
                operation: op.into(),
                authentication,
                fetch_document: None,
                server: false,
            })
            .await;
        if !res.allowed {
            direct_allowed = false;
            break;
        }
    }
    let restricted = expanded
        .iter()
        .any(|&op| engine.has_scoped_restriction(database, table, op.into()));
    if direct_allowed && !restricted {
        return Ok(RulesAccessMode::Direct);
    }
    let denied = expanded
        .iter()
        .any(|&op| engine.has_scoped_deny(database, table, op.into()));
    if restricted && !denied {
        return Ok(RulesAccessMode::Functions);
    }
    for &op in &expanded {
        let res = engine
            .evaluate(RulesEvaluationInput {
                path: path.clone(),
                target: Some(RulesTarget::Database),
                operation: op.into(),
                authentication,
                fetch_document: None,
                server: true,
            })
            .await;
        if !res.allowed {
            return Ok(RulesAccessMode::None);
        }
    }
    Ok(RulesAccessMode::Functions)
}

fn resolve_overall_mode(
    scoped_modes: &[RulesAccessMode],
    fallback: RulesAccessMode,
) -> RulesAccessMode {
    if scoped_modes.is_empty() {
        return fallback;
    }
    if scoped_modes.iter().all(|m| *m == RulesAccessMode::Direct) {
        return RulesAccessMode::Direct;
    }
    if scoped_modes.iter().any(|m| *m == RulesAccessMode::None) {
        return RulesAccessMode::None;
    }
    RulesAccessMode::Functions
}

fn resolve_token_authorization(
    read_mode: RulesAccessMode,
    write_mode: RulesAccessMode,
) -> Option<RulesDatabaseTokenAuthorization> {
    if write_mode == RulesAccessMode::Direct {
        Some(RulesDatabaseTokenAuthorization::FullAccess)
    } else if read_mode == RulesAccessMode::Direct {
        Some(RulesDatabaseTokenAuthorization::ReadOnly)
    } else {
        None
    }
}

fn requires_read(operations: &[RulesOperationKey]) -> bool {
    operations
        .iter()
        .any(|&op| expand_rules_operation(op).contains(&RulesOperation::Get))
}

fn requires_write(operations: &[RulesOperationKey]) -> bool {
    operations.iter().any(|&op| {
        let expanded = expand_rules_operation(op);
        expanded.contains(&RulesOperation::Create)
            || expanded.contains(&RulesOperation::Update)
            || expanded.contains(&RulesOperation::Delete)
    })
}

async fn evaluate_database_write(
    engine: &RulesEngine,
    path: &str,
    authentication: Option<&RulesAuthContext>,
    server: bool,
) -> bool {
    for op in expand_rules_operation(RulesOperationKey::Write) {
        let res = engine
            .evaluate(RulesEvaluationInput {
                path: path.to_string(),
                target: Some(RulesTarget::Database),
                operation: op.into(),
                authentication,
                fetch_document: None,
                server,
            })
            .await;
        if !res.allowed {
            return false;
        }
    }
    true
}

fn is_rule_path_in_table_scope(rule_path: &str, database: &str, table: &str) -> bool {
    let segments = split_path(rule_path);
    if segments.len() <= 2 {
        return false;
    }
    segment_matches(segments.first().copied(), "database")
        && segment_matches(segments.get(1).copied(), database)
        && segment_matches(segments.get(2).copied(), table)
}

fn is_rule_path_in_database_scope(rule_path: &str, database: &str) -> bool {
    let segments = split_path(rule_path);
    if segments.len() <= 2 {
        return false;
    }
    segment_matches(segments.first().copied(), "database")
        && segment_matches(segments.get(1).copied(), database)
}

fn segment_matches(rule_segment: Option<&str>, value: &str) -> bool {
    let Some(seg) = rule_segment else {
        return false;
    };
    if seg == "**" {
        return true;
    }
    seg == "*" || match_named_path_param_segment(seg, value).is_some() || seg == value
}

fn is_direct_safe_scope_access(access: &RulesAccessRule) -> bool {
    matches!(access, RulesAccessRule::Simple(SimpleAccessRule::Allow))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn evaluates_inheritance_and_path_params() {
        let config = json!({
            "version": "1",
            "rules": {
                "database": {
                    "**": { "read": "deny", "write": "deny" },
                    "app/user/{uid}": {
                        "get": { "type": "path", "param": "uid" },
                        "update": { "type": "path", "param": "uid", "server": true }
                    }
                }
            }
        });
        let engine = RulesEngine::new(&config).unwrap();
        let auth = RulesAuthContext {
            uid: Some("u123".into()),
            claims: DynamicMap::new(),
        };

        let allowed = engine
            .evaluate(RulesEvaluationInput {
                path: "app/user/u123".into(),
                target: Some(RulesTarget::Database),
                operation: RulesOperationKey::Get,
                authentication: Some(&auth),
                fetch_document: None,
                server: false,
            })
            .await;
        assert!(allowed.allowed);

        let denied_other = engine
            .evaluate(RulesEvaluationInput {
                path: "app/user/u999".into(),
                target: Some(RulesTarget::Database),
                operation: RulesOperationKey::Get,
                authentication: Some(&auth),
                fetch_document: None,
                server: false,
            })
            .await;
        assert!(!denied_other.allowed);

        let update_client = engine
            .evaluate(RulesEvaluationInput {
                path: "app/user/u123".into(),
                target: Some(RulesTarget::Database),
                operation: RulesOperationKey::Update,
                authentication: Some(&auth),
                fetch_document: None,
                server: false,
            })
            .await;
        assert!(!update_client.allowed);

        let update_server = engine
            .evaluate(RulesEvaluationInput {
                path: "app/user/u123".into(),
                target: Some(RulesTarget::Database),
                operation: RulesOperationKey::Update,
                authentication: Some(&auth),
                fetch_document: None,
                server: true,
            })
            .await;
        assert!(update_server.allowed);
    }

    #[tokio::test]
    async fn evaluates_field_match_and_database_token_access() {
        let config = json!({
            "version": "1",
            "rules": {
                "database": {
                    "main": { "read": "allow", "write": "authenticated" },
                    "main/post/*": {
                        "update": { "type": "field", "field": "ownerId" }
                    }
                }
            }
        });
        let engine = RulesEngine::new(&config).unwrap();
        let auth = RulesAuthContext {
            uid: Some("alice".into()),
            claims: DynamicMap::new(),
        };

        let res = engine
            .evaluate(RulesEvaluationInput {
                path: "main/post/p1".into(),
                target: Some(RulesTarget::Database),
                operation: RulesOperationKey::Update,
                authentication: Some(&auth),
                fetch_document: Some(Box::new(|| {
                    Box::pin(async {
                        let mut m = DynamicMap::new();
                        m.insert("ownerId".into(), json!("alice"));
                        Some(m)
                    })
                })),
                server: false,
            })
            .await;
        assert!(res.allowed);

        let token = resolve_database_token_access(&engine, "main", None, &[], Some(&auth))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(token.read_mode, RulesAccessMode::Direct);
        assert_eq!(token.write_mode, RulesAccessMode::Functions);
        assert_eq!(
            token.authorization,
            Some(RulesDatabaseTokenAuthorization::ReadOnly)
        );
    }
}
