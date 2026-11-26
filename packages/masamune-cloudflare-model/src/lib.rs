//! Model field values, `rules.json` evaluation engine, and `DatabaseAdapter` traits
//! for Masamune Cloudflare Workers.

pub mod database;
pub mod error;
pub mod field_value;
pub mod rules;

pub use database::{
    DatabaseAdapter, DatabaseDocument, DatabaseIncrement, DatabaseQueryOptions,
    DatabaseQueryResult, DatabaseSaveOptions, DatabaseWhereCondition, DatabaseWhereConditionType,
    RuntimeDatabaseAdapter,
};
pub use error::{ModelError, ModelResult};
pub use field_value::{
    DynamicList, DynamicMap, ModelCounter, ModelDate, ModelDateRange, ModelFieldValueSource,
    ModelGeoValue, ModelImageUri, ModelLocale, ModelLocalizedLocaleValue, ModelLocalizedValue,
    ModelRefBase, ModelSearch, ModelServerCommandBase, ModelTime, ModelTimeRange, ModelTimestamp,
    ModelTimestampRange, ModelToken, ModelUri, ModelVectorValue, ModelVideoUri, geo_hash_encode,
    geo_hash_precision,
};
pub use rules::{
    LoadedRulesConfig, NamedPathParamMatch, NamedPathParamSegment, RulePathMatch, RulesAccessMode,
    RulesAccessRule, RulesAuthContext, RulesConfig, RulesDatabaseTokenAccess,
    RulesDatabaseTokenAuthorization, RulesEngine, RulesEntry, RulesEvaluationInput,
    RulesEvaluationResult, RulesOperation, RulesOperationKey, RulesTarget, RulesTokenTargetInput,
    RulesTokenTargetOutput, build_database_rules_path, build_rules_path, build_storage_rules_path,
    expand_rules_operation, filter_allowed_scope, load_rules_config, match_rule_path,
    normalize_http_method_to_rules_operation, normalize_rules_operation,
    resolve_database_token_access, resolve_database_token_authorization, resolve_rules_operation,
    sort_rule_path_matches, validate_rule_path,
};
