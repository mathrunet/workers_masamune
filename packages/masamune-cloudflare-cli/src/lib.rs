//! Host-native DDL migration & schema diff library compatible with `katana migrate`'s
//! stdin/stdout JSON contract.

use masamune_cloudflare_tidb::{SchemaManifest, SchemaTable};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrateRequest {
    pub command: String,
    pub backend: String,
    #[serde(default)]
    pub flavor: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub manifest: Option<SchemaManifest>,
    #[serde(default)]
    pub applied_versions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrateResponse {
    pub ok: bool,
    pub command: String,
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Generate `CREATE TABLE IF NOT EXISTS` DDL statements from a `SchemaManifest`.
pub fn generate_ddl_for_manifest(backend: &str, manifest: &SchemaManifest) -> Vec<String> {
    let mut statements = Vec::new();
    for table in &manifest.tables {
        statements.push(render_create_table(backend, table));
        for idx in &table.indexes {
            let unique = if idx.unique { "UNIQUE " } else { "" };
            let cols = idx
                .columns
                .iter()
                .map(|c| quote_col(backend, c))
                .collect::<Vec<_>>()
                .join(", ");
            statements.push(format!(
                "CREATE {unique}INDEX IF NOT EXISTS {} ON {} ({cols});",
                quote_col(backend, &idx.name),
                quote_col(backend, &table.table),
            ));
        }
    }
    statements
}

fn quote_col(backend: &str, ident: &str) -> String {
    if backend == "tidb" {
        format!("`{ident}`")
    } else {
        format!("\"{ident}\"")
    }
}

fn render_create_table(backend: &str, table: &SchemaTable) -> String {
    let mut defs: Vec<String> = table
        .columns
        .iter()
        .map(|c| {
            let null_clause = if c.nullable { "" } else { " NOT NULL" };
            format!("{} {}{}", quote_col(backend, &c.name), c.sql_type, null_clause)
        })
        .collect();
    if !table.primary_key.is_empty() {
        let pk = table
            .primary_key
            .iter()
            .map(|c| quote_col(backend, c))
            .collect::<Vec<_>>()
            .join(", ");
        defs.push(format!("PRIMARY KEY ({pk})"));
    }
    format!(
        "CREATE TABLE IF NOT EXISTS {} ({});",
        quote_col(backend, &table.table),
        defs.join(", ")
    )
}

/// Execute a `katana migrate` JSON request and produce the JSON response.
pub fn handle_migrate_request(req: &MigrateRequest) -> MigrateResponse {
    let statements = req
        .manifest
        .as_ref()
        .map(|m| generate_ddl_for_manifest(&req.backend, m))
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    for stmt in &statements {
        hasher.update(stmt.as_bytes());
        hasher.update(b"\n");
    }
    let checksum = hex::encode(hasher.finalize());

    let pending = match &req.version {
        Some(v) if !req.applied_versions.contains(v) => vec![v.clone()],
        _ => Vec::new(),
    };

    MigrateResponse {
        ok: true,
        command: req.command.clone(),
        backend: req.backend.clone(),
        checksum: Some(checksum),
        statements,
        pending,
        message: Some(format!("Processed `{}` for backend `{}`.", req.command, req.backend)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use masamune_cloudflare_tidb::SchemaColumn;

    #[test]
    fn generates_ddl_and_checksum() {
        let manifest = SchemaManifest {
            version: "1".into(),
            source_hash: None,
            tables: vec![SchemaTable {
                database: "app".into(),
                table: "users".into(),
                columns: vec![SchemaColumn {
                    name: "id".into(),
                    sql_type: "TEXT".into(),
                    nullable: false,
                    vector_metric: None,
                }],
                primary_key: vec!["id".into()],
                vector_fields: vec![],
                indexes: vec![],
            }],
        };
        let resp = handle_migrate_request(&MigrateRequest {
            command: "generate".into(),
            backend: "d1".into(),
            flavor: Some("dev".into()),
            version: Some("20261126_init".into()),
            manifest: Some(manifest),
            applied_versions: vec![],
        });
        assert!(resp.ok);
        assert_eq!(resp.statements.len(), 1);
        assert!(resp.statements[0].contains("CREATE TABLE IF NOT EXISTS \"users\""));
        assert_eq!(resp.pending, vec!["20261126_init"]);
    }
}
