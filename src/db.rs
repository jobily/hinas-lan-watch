//! Database console: SQLite / MySQL / MariaDB connections, schema browsing
//! and SQL queries. Design references:
//! - rdbface (Adminer-style single-binary Web DB explorer, structured connection form)
//! - sql-web (read-only mode, paginated table browser, single SQL execution)
//! - MariaDB official Rust connector guide (`mysql` / `mysql_async` crates)
//! - rusqlite (`bundled` SQLite amalgamation for static cross-compilation)

use std::fs;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use mysql::prelude::Queryable;
use mysql::{Conn as MySqlConn, OptsBuilder, Value as MySqlValue};
use rusqlite::{Connection as SqliteConn, OpenFlags};

use crate::common::*;
use crate::config::Config;

const MAX_ROWS: usize = 500;
const MAX_SQL_LEN: usize = 64 * 1024;

#[derive(Clone)]
pub(crate) struct DbConn {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) kind: String, // sqlite | mysql | mariadb
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) password: String,
    pub(crate) database: String,
    pub(crate) path: String,
    pub(crate) readonly: bool,
}

impl DbConn {
    fn from_json(v: &JVal) -> Option<Self> {
        let kind = json_str(v, "kind");
        if !matches!(kind.as_str(), "sqlite" | "mysql" | "mariadb") { return None; }
        Some(Self {
            id: json_str(v, "id"),
            name: json_str(v, "name"),
            kind,
            host: json_str(v, "host"),
            port: json_num(v, "port").unwrap_or(3306) as u16,
            user: json_str(v, "user"),
            password: json_str(v, "password"),
            database: json_str(v, "database"),
            path: json_str(v, "path"),
            readonly: v.get("readonly").and_then(|x| x.as_bool()).unwrap_or(true),
        })
    }

    fn to_json(&self, include_password: bool) -> String {
        format!(
            "{{\"id\":{},\"name\":{},\"kind\":{},\"host\":{},\"port\":{},\"user\":{},\"password\":{},\"has_password\":{},\"database\":{},\"path\":{},\"readonly\":{}}}",
            jstr(&self.id), jstr(&self.name), jstr(&self.kind), jstr(&self.host), self.port,
            jstr(&self.user), jstr(if include_password { &self.password } else { "" }),
            !self.password.is_empty(), jstr(&self.database), jstr(&self.path), self.readonly
        )
    }
}

fn db_conns_path(data_path: &str) -> String {
    match data_path.strip_suffix(".json") {
        Some(base) => format!("{}.db.json", base),
        None => format!("{}.db.json", data_path),
    }
}

fn load_conns(cfg: &Config) -> Vec<DbConn> {
    let mut out = Vec::new();
    let content = match fs::read_to_string(db_conns_path(&cfg.data)) { Ok(c) => c, Err(_) => return out };
    let root = match parse_json(&content) { Some(v) => v, None => return out };
    let arr = match root.get("connections").and_then(|v| v.as_arr()) { Some(a) => a, None => return out };
    for item in arr {
        if let Some(c) = DbConn::from_json(item) { out.push(c); }
    }
    out
}

fn save_conns(cfg: &Config, conns: &[DbConn]) -> Result<(), String> {
    let list: Vec<String> = conns.iter().map(|c| c.to_json(true)).collect();
    let body = format!("{{\"connections\":[{}]}}", list.join(","));
    let p = db_conns_path(&cfg.data);
    let tmp = format!("{}.tmp", p);
    fs::write(&tmp, body.as_bytes()).map_err(|e| format!("写入配置失败: {}", e))?;
    fs::rename(&tmp, &p).map_err(|e| format!("保存配置失败: {}", e))
}

fn find_conn(cfg: &Config, id: &str) -> Option<DbConn> {
    load_conns(cfg).into_iter().find(|c| c.id == id)
}

/// Session-level database selection without mutating the saved connection config.
fn with_database(c: &DbConn, database: &str) -> DbConn {
    let mut out = c.clone();
    if !database.trim().is_empty() { out.database = database.trim().to_string(); }
    out
}

fn valid_db_name(name: &str) -> Result<String, String> {
    let s = name.trim();
    if s.is_empty() { return Err("数据库名称不能为空".into()); }
    if s.len() > 64 { return Err("数据库名称过长".into()); }
    if !s.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '$') {
        return Err("数据库名称只能包含字母、数字、下划线、短横线和 $".into());
    }
    Ok(s.to_string())
}

/// Column type literal for CREATE TABLE, e.g. `INTEGER`, `VARCHAR(255)`, `DECIMAL(10,2)`.
fn valid_col_type(ty: &str) -> Result<(), String> {
    let s = ty.trim();
    if s.is_empty() { return Err("列类型不能为空".into()); }
    if s.len() > 64 { return Err("列类型过长".into()); }
    if !s.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '(' | ')' | ',' | ' ' | '_')) {
        return Err("列类型只能包含字母、数字、括号、逗号、空格和下划线".into());
    }
    Ok(())
}

// ---------------- Low-level drivers ----------------

fn sqlite_open(c: &DbConn) -> Result<SqliteConn, String> {
    if c.path.trim().is_empty() { return Err("SQLite 数据库路径不能为空".into()); }
    let flags = if c.readonly {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
    };
    let conn = SqliteConn::open_with_flags(&c.path, flags).map_err(|e| e.to_string())?;
    conn.busy_timeout(Duration::from_secs(3)).map_err(|e| e.to_string())?;
    Ok(conn)
}

fn mysql_opts(c: &DbConn) -> Result<mysql::Opts, String> {
    if c.host.trim().is_empty() { return Err("MySQL/MariaDB 主机不能为空".into()); }
    let b = OptsBuilder::new()
        .ip_or_hostname(Some(c.host.clone()))
        .tcp_port(if c.port == 0 { 3306 } else { c.port })
        .user(if c.user.is_empty() { None } else { Some(c.user.clone()) })
        .pass(if c.password.is_empty() { None } else { Some(c.password.clone()) })
        .tcp_connect_timeout(Some(Duration::from_secs(5)))
        .read_timeout(Some(Duration::from_secs(10)))
        .write_timeout(Some(Duration::from_secs(10)));
    let b = if !c.database.is_empty() { b.db_name(Some(c.database.clone())) } else { b };
    Ok(b.into())
}

fn test_conn(c: &DbConn) -> Result<String, String> {
    let t0 = Instant::now();
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let ver: String = conn.query_row("SELECT sqlite_version()", [], |r| r.get(0))
                .unwrap_or_default();
            Ok(format!("SQLite {} 连接成功", ver))
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let ver: Option<String> = conn.query_first("SELECT VERSION()").map_err(|e| e.to_string())?;
            Ok(format!("{} 连接成功（{}）", if c.kind == "mariadb" { "MariaDB" } else { "MySQL" },
                ver.unwrap_or_else(|| "unknown".into())))
        }
        _ => Err("不支持的数据库类型".into()),
    }.map(|msg| format!("{}，耗时 {}ms", msg, t0.elapsed().as_millis()))
}

fn validate_sql(sql: &str, readonly: bool) -> Result<String, String> {
    let s = sql.trim().trim_end_matches(';').trim();
    if s.is_empty() { return Err("SQL 不能为空".into()); }
    if s.len() > MAX_SQL_LEN { return Err("SQL 语句过长".into()); }
    if s.contains(';') { return Err("一次只执行一条 SQL 语句".into()); }
    if readonly {
        let head = s.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
        let upper = s.to_ascii_uppercase();
        let allowed = matches!(head.as_str(), "SELECT" | "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" | "WITH" | "PRAGMA");
        if !allowed { return Err("只读连接不允许执行修改语句".into()); }
        if head == "PRAGMA" && upper.contains('=') { return Err("只读连接不允许修改 PRAGMA".into()); }
        if head == "WITH" {
            for kw in &[" INSERT ", " UPDATE ", " DELETE ", " REPLACE ", " DROP ", " ALTER "] {
                if upper.contains(kw) { return Err("只读连接不允许执行修改语句".into()); }
            }
        }
    }
    Ok(s.to_string())
}

fn sql_ident(s: &str, quote: char) -> String {
    format!("{}{}{}", quote, s.replace(quote, &format!("{}{}", quote, quote)), quote)
}

fn sqlite_value(v: rusqlite::types::ValueRef<'_>) -> String {
    use rusqlite::types::ValueRef;
    match v {
        ValueRef::Null => String::new(),
        ValueRef::Integer(n) => n.to_string(),
        ValueRef::Real(f) => f.to_string(),
        ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
        ValueRef::Blob(b) => format!("<BLOB {} bytes>", b.len()),
    }
}

fn mysql_value(v: &MySqlValue) -> String {
    match v {
        MySqlValue::NULL => String::new(),
        MySqlValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        MySqlValue::Int(n) => n.to_string(),
        MySqlValue::UInt(n) => n.to_string(),
        MySqlValue::Float(f) => f.to_string(),
        MySqlValue::Double(d) => d.to_string(),
        other => format!("{:?}", other),
    }
}

struct ResultSet {
    columns: Vec<String>,
    rows: Vec<Vec<String>>,
    rows_affected: u64,
    elapsed_ms: u128,
    truncated: bool,
}

fn rs_json(rs: &ResultSet) -> String {
    let cols: Vec<String> = rs.columns.iter().map(|c| jstr(c)).collect();
    let rows: Vec<String> = rs.rows.iter().map(|r| {
        let cells: Vec<String> = r.iter().map(|c| jstr(c)).collect();
        format!("[{}]", cells.join(","))
    }).collect();
    format!(
        "{{\"ok\":true,\"columns\":[{}],\"rows\":[{}],\"rows_affected\":{},\"elapsed_ms\":{},\"truncated\":{}}}",
        cols.join(","), rows.join(","), rs.rows_affected, rs.elapsed_ms, rs.truncated
    )
}

fn exec_sql(c: &DbConn, sql: &str) -> Result<ResultSet, String> {
    let sql = validate_sql(sql, c.readonly)?;
    let t0 = Instant::now();
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
            let columns: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
            if columns.is_empty() {
                let n = stmt.execute([]).map_err(|e| e.to_string())?;
                return Ok(ResultSet { columns: vec![], rows: vec![], rows_affected: n as u64,
                    elapsed_ms: t0.elapsed().as_millis(), truncated: false });
            }
            let mut cursor = stmt.query([]).map_err(|e| e.to_string())?;
            let mut rows = Vec::new();
            let mut truncated = false;
            while let Some(r) = cursor.next().map_err(|e| e.to_string())? {
                if rows.len() >= MAX_ROWS { truncated = true; break; }
                let mut row = Vec::with_capacity(columns.len());
                for i in 0..columns.len() {
                    row.push(sqlite_value(r.get_ref(i).map_err(|e| e.to_string())?));
                }
                rows.push(row);
            }
            Ok(ResultSet { columns, rows, rows_affected: 0, elapsed_ms: t0.elapsed().as_millis(), truncated })
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let mut result = conn.query_iter(&sql).map_err(|e| e.to_string())?;
            let columns: Vec<String> = result.columns().as_ref().iter()
                .map(|col| col.name_str().into_owned()).collect();
            let mut rows = Vec::new();
            let mut truncated = false;
            if !columns.is_empty() {
                for r in result.by_ref() {
                    if rows.len() >= MAX_ROWS { truncated = true; break; }
                    let r = r.map_err(|e| e.to_string())?;
                    let mut row = Vec::with_capacity(columns.len());
                    for i in 0..columns.len() {
                        let v: MySqlValue = r.get(i).unwrap_or(MySqlValue::NULL);
                        row.push(mysql_value(&v));
                    }
                    rows.push(row);
                }
            }
            let affected = result.affected_rows();
            Ok(ResultSet { columns, rows, rows_affected: affected,
                elapsed_ms: t0.elapsed().as_millis(), truncated })
        }
        _ => Err("不支持的数据库类型".into()),
    }
}

fn databases_json(c: &DbConn) -> Result<String, String> {
    let mut out: Vec<String> = Vec::new();
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let name = std::path::Path::new(&c.path)
                .file_name().map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "main".into());
            let tables: i64 = conn.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%'",
                [], |r| r.get(0)).unwrap_or(0);
            let size: i64 = fs::metadata(&c.path).map(|m| m.len() as i64).unwrap_or(0);
            out.push(format!(
                "{{\"name\":{},\"tables\":{},\"size\":{},\"current\":true}}",
                jstr(&name), tables, size));
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let names: Vec<String> = conn.query_map("SHOW DATABASES", |n: String| n)
                .map_err(|e| e.to_string())?;
            let stats: Vec<(String, i64, i64)> = conn.query_map(
                "SELECT table_schema, COUNT(*), IFNULL(SUM(data_length+index_length),0) \
                 FROM information_schema.tables GROUP BY table_schema",
                |(s, n, sz)| (s, n, sz)).unwrap_or_default();
            for name in names {
                let (tables, size) = stats.iter()
                    .find(|(s, _, _)| s == &name)
                    .map(|(_, n, sz)| (*n, *sz))
                    .unwrap_or((0, 0));
                let current = !c.database.is_empty() && c.database == name;
                out.push(format!(
                    "{{\"name\":{},\"tables\":{},\"size\":{},\"current\":{}}}",
                    jstr(&name), tables, size, current));
            }
        }
        _ => return Err("不支持的数据库类型".into()),
    }
    Ok(format!("{{\"ok\":true,\"databases\":[{}]}}", out.join(",")))
}

fn create_database(c: &DbConn, name: &str) -> Result<String, String> {
    if c.readonly { return Err("只读连接不允许创建数据库".into()); }
    let name = valid_db_name(name)?;
    match c.kind.as_str() {
        "sqlite" => Err("SQLite 是单文件数据库，请在连接中指定新的数据库文件路径".into()),
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let sql = format!("CREATE DATABASE {}", sql_ident(&name, '`'));
            conn.query_drop(&sql).map_err(|e| e.to_string())?;
            Ok(format!("数据库 {} 已创建", name))
        }
        _ => Err("不支持的数据库类型".into()),
    }
}

fn drop_database(c: &DbConn, name: &str) -> Result<String, String> {
    if c.readonly { return Err("只读连接不允许删除数据库".into()); }
    let name = valid_db_name(name)?;
    if matches!(name.to_ascii_lowercase().as_str(), "information_schema" | "mysql" | "performance_schema" | "sys") {
        return Err("不允许删除系统数据库".into());
    }
    match c.kind.as_str() {
        "sqlite" => Err("SQLite 是单文件数据库，请在文件管理中删除数据库文件".into()),
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let sql = format!("DROP DATABASE {}", sql_ident(&name, '`'));
            conn.query_drop(&sql).map_err(|e| e.to_string())?;
            Ok(format!("数据库 {} 已删除", name))
        }
        _ => Err("不支持的数据库类型".into()),
    }
}

fn tables_json(c: &DbConn) -> Result<String, String> {
    let mut databases: Vec<String> = Vec::new();
    let mut tables: Vec<String> = Vec::new();
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let mut stmt = conn.prepare(
                "SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY type, name"
            ).map_err(|e| e.to_string())?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| e.to_string())?;
            for r in rows {
                let (name, kind) = r.map_err(|e| e.to_string())?;
                let count: i64 = if kind == "table" {
                    let q = format!("SELECT count(*) FROM {}", sql_ident(&name, '"'));
                    conn.query_row(&q, [], |r| r.get(0)).unwrap_or(-1)
                } else { -1 };
                tables.push(format!("{{\"name\":{},\"type\":{},\"rows\":{}}}",
                    jstr(&name), jstr(&kind), count));
            }
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            databases = conn.query_map("SHOW DATABASES", |name: String| name)
                .map_err(|e| e.to_string())?;
            let sql = if c.database.is_empty() {
                "SELECT table_schema, table_name, table_type, IFNULL(table_rows,0) FROM information_schema.tables \
                 WHERE table_schema NOT IN ('information_schema','mysql','performance_schema','sys') \
                 ORDER BY table_schema, table_name LIMIT 500".to_string()
            } else {
                format!("SELECT table_schema, table_name, table_type, IFNULL(table_rows,0) \
                 FROM information_schema.tables WHERE table_schema={} ORDER BY table_name LIMIT 500",
                    sql_ident(&c.database, '\''))
            };
            let rows: Vec<(String, String, String, i64)> = conn.query_map(sql, |(a, b, t, n)| (a, b, t, n))
                .map_err(|e| e.to_string())?;
            for (schema, name, kind, count) in rows {
                tables.push(format!("{{\"name\":{},\"schema\":{},\"type\":{},\"rows\":{}}}",
                    jstr(&name), jstr(&schema), jstr(&kind), count));
            }
        }
        _ => return Err("不支持的数据库类型".into()),
    }
    let dbs: Vec<String> = databases.iter().map(|d| jstr(d)).collect();
    Ok(format!("{{\"ok\":true,\"databases\":[{}],\"tables\":[{}]}}", dbs.join(","), tables.join(",")))
}

fn schema_json(c: &DbConn, table: &str, schema: &str) -> Result<String, String> {
    if table.is_empty() { return Err("缺少表名".into()); }
    let mut cols: Vec<String> = Vec::new();
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let sql = format!("PRAGMA table_info({})", sql_ident(table, '"'));
            let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(5)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?, r.get::<_, Option<String>>(4)?))
            }).map_err(|e| e.to_string())?;
            for r in rows {
                let (pk, name, ty, notnull, dflt) = r.map_err(|e| e.to_string())?;
                cols.push(format!("{{\"name\":{},\"type\":{},\"nullable\":{},\"pk\":{},\"default\":{}}}",
                    jstr(&name), jstr(&ty), notnull == 0, pk > 0,
                    jstr(&dflt.unwrap_or_default())));
            }
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let db = if !schema.is_empty() { schema }
                else if !c.database.is_empty() { c.database.as_str() }
                else { "DATABASE()" };
            let sql = format!(
                "SELECT column_name, column_type, is_nullable, column_key, IFNULL(column_default,'') \
                 FROM information_schema.columns WHERE table_schema={} AND table_name={} ORDER BY ordinal_position",
                if db == "DATABASE()" { db.to_string() } else { sql_ident(db, '\'') },
                sql_ident(table, '\'')
            );
            let rows: Vec<(String, String, String, String, String)> = conn.query_map(sql,
                |(a, b, n, k, d)| (a, b, n, k, d)).map_err(|e| e.to_string())?;
            for (name, ty, nullable, key, dflt) in rows {
                cols.push(format!("{{\"name\":{},\"type\":{},\"nullable\":{},\"pk\":{},\"default\":{}}}",
                    jstr(&name), jstr(&ty), nullable == "YES", key == "PRI", jstr(&dflt)));
            }
        }
        _ => return Err("不支持的数据库类型".into()),
    }
    Ok(format!("{{\"ok\":true,\"columns\":[{}]}}", cols.join(",")))
}

// ---------------- Table & row management ----------------

fn quote_ident(c: &DbConn, s: &str) -> String {
    if c.kind == "sqlite" { sql_ident(s, '"') } else { sql_ident(s, '`') }
}

fn require_write(c: &DbConn) -> Result<(), String> {
    if c.readonly { Err("只读连接不允许执行修改操作".into()) } else { Ok(()) }
}

fn pk_columns(c: &DbConn, table: &str) -> Result<Vec<String>, String> {
    let t = valid_db_name(table)?;
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let sql = format!("PRAGMA table_info({})", sql_ident(&t, '"'));
            let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(1)?, r.get::<_, i64>(5)?))
            }).map_err(|e| e.to_string())?;
            let mut pks: Vec<(i64, String)> = Vec::new();
            for r in rows {
                let (name, idx) = r.map_err(|e| e.to_string())?;
                if idx > 0 { pks.push((idx, name)); }
            }
            pks.sort_by_key(|(idx, _)| *idx);
            Ok(pks.into_iter().map(|(_, n)| n).collect())
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let db = if c.database.is_empty() { "DATABASE()".to_string() }
                else { sql_ident(&c.database, '\'') };
            let sql = format!(
                "SELECT column_name FROM information_schema.key_column_usage \
                 WHERE constraint_name='PRIMARY' AND table_schema={} AND table_name={} \
                 ORDER BY ordinal_position", db, sql_ident(&t, '\''));
            Ok(conn.query_map(sql, |n: String| n).map_err(|e| e.to_string())?)
        }
        _ => Err("不支持的数据库类型".into()),
    }
}

fn rows_json(c: &DbConn, table: &str, offset: usize, limit: usize) -> Result<String, String> {
    let t = valid_db_name(table)?;
    let pks = pk_columns(c, &t)?;
    let q = quote_ident(c, &t);
    let limit = limit.min(200).max(1);
    // MySQL/MariaDB prepared statements reject `OFFSET ?`; offset/limit are validated
    // usize values, so inline them safely for both drivers.
    let page_sql = format!(" LIMIT {} OFFSET {}", limit, offset);
    let t0 = Instant::now();
    let (columns, rows, total) = match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let total: i64 = conn.query_row(&format!("SELECT count(*) FROM {}", q), [], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            let mut stmt = conn.prepare(&format!("SELECT * FROM {}{}", q, page_sql))
                .map_err(|e| e.to_string())?;
            let columns: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
            let mut rows: Vec<Vec<String>> = Vec::new();
            let mut cursor = stmt.query([]).map_err(|e| e.to_string())?;
            while let Some(r) = cursor.next().map_err(|e| e.to_string())? {
                let mut row = Vec::with_capacity(columns.len());
                for i in 0..columns.len() {
                    row.push(sqlite_value(r.get_ref(i).map_err(|e| e.to_string())?));
                }
                rows.push(row);
            }
            (columns, rows, total)
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let total: i64 = conn.query_first(format!("SELECT count(*) FROM {}", q))
                .map_err(|e| e.to_string())?.unwrap_or(0);
            let mut result = conn.query_iter(format!("SELECT * FROM {}{}", q, page_sql))
                .map_err(|e| e.to_string())?;
            let columns: Vec<String> = result.columns().as_ref().iter()
                .map(|col| col.name_str().into_owned()).collect();
            let mut rows: Vec<Vec<String>> = Vec::new();
            for r in result.by_ref() {
                let r = r.map_err(|e| e.to_string())?;
                let mut row = Vec::with_capacity(columns.len());
                for i in 0..columns.len() {
                    let v: MySqlValue = r.get(i).unwrap_or(MySqlValue::NULL);
                    row.push(mysql_value(&v));
                }
                rows.push(row);
            }
            (columns, rows, total)
        }
        _ => return Err("不支持的数据库类型".into()),
    };
    let cols: Vec<String> = columns.iter().map(|c| jstr(c)).collect();
    let row_json: Vec<String> = rows.iter().map(|r| {
        let cells: Vec<String> = r.iter().map(|c| jstr(c)).collect();
        format!("[{}]", cells.join(","))
    }).collect();
    let pk_json: Vec<String> = pks.iter().map(|p| jstr(p)).collect();
    Ok(format!(
        "{{\"ok\":true,\"columns\":[{}],\"rows\":[{}],\"pks\":[{}],\"total\":{},\"offset\":{},\"limit\":{},\"elapsed_ms\":{}}}",
        cols.join(","), row_json.join(","), pk_json.join(","), total, offset, limit,
        t0.elapsed().as_millis()))
}

/// Flattens a JSON object `{col: value}` into validated (column, Option<value>) pairs.
fn kv_pairs(v: &JVal) -> Result<Vec<(String, Option<String>)>, String> {
    let m = v.as_obj().ok_or("参数格式错误，需要对象")?;
    let mut out = Vec::new();
    for (k, val) in m {
        let name = valid_db_name(k)?;
        let s = match val {
            JVal::Null => None,
            JVal::Str(s) => Some(s.clone()),
            JVal::Num(n) => Some({
                if n.fract() == 0.0 && n.abs() < 9e15 { format!("{}", *n as i64) } else { n.to_string() }
            }),
            JVal::Bool(b) => Some(if *b { "1".into() } else { "0".into() }),
            _ => None,
        };
        out.push((name, s));
    }
    Ok(out)
}

fn bind_value(s: &Option<String>) -> rusqlite::types::Value {
    match s {
        Some(s) => rusqlite::types::Value::Text(s.clone()),
        None => rusqlite::types::Value::Null,
    }
}

fn mysql_bind(s: &Option<String>) -> MySqlValue {
    match s {
        Some(s) => MySqlValue::Bytes(s.clone().into_bytes()),
        None => MySqlValue::NULL,
    }
}

fn row_insert(c: &DbConn, table: &str, values: &JVal) -> Result<String, String> {
    require_write(c)?;
    let t = valid_db_name(table)?;
    let pairs = kv_pairs(values)?;
    if pairs.is_empty() { return Err("没有可写入的列".into()); }
    let cols: Vec<String> = pairs.iter().map(|(k, _)| quote_ident(c, k)).collect();
    let marks: Vec<&str> = pairs.iter().map(|_| "?").collect();
    let sql = format!("INSERT INTO {} ({}) VALUES ({})",
        quote_ident(c, &t), cols.join(", "), marks.join(", "));
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let vals: Vec<rusqlite::types::Value> = pairs.iter().map(|(_, v)| bind_value(v)).collect();
            conn.execute(&sql, rusqlite::params_from_iter(vals)).map_err(|e| e.to_string())?;
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let vals: Vec<MySqlValue> = pairs.iter().map(|(_, v)| mysql_bind(v)).collect();
            conn.exec_drop(&sql, vals).map_err(|e| e.to_string())?;
        }
        _ => return Err("不支持的数据库类型".into()),
    }
    Ok("已插入 1 行".into())
}

fn row_update(c: &DbConn, table: &str, pk: &JVal, values: &JVal) -> Result<String, String> {
    require_write(c)?;
    let t = valid_db_name(table)?;
    let pk_pairs = kv_pairs(pk)?;
    if pk_pairs.is_empty() { return Err("缺少主键条件".into()); }
    let pks = pk_columns(c, &t)?;
    for (k, v) in &pk_pairs {
        if v.is_none() { return Err(format!("主键列 {} 的值不能为空", k)); }
        if !pks.contains(k) { return Err(format!("条件列 {} 不是主键，仅支持按主键更新", k)); }
    }
    let val_pairs = kv_pairs(values)?;
    if val_pairs.is_empty() { return Err("没有需要更新的列".into()); }
    for (k, _) in &val_pairs {
        if pk_pairs.iter().any(|(p, _)| p == k) {
            return Err(format!("不允许修改主键列 {}", k));
        }
    }
    let sets: Vec<String> = val_pairs.iter().map(|(k, _)| format!("{} = ?", quote_ident(c, k))).collect();
    let wheres: Vec<String> = pk_pairs.iter().map(|(k, _)| format!("{} = ?", quote_ident(c, k))).collect();
    let sql = format!("UPDATE {} SET {} WHERE {}",
        quote_ident(c, &t), sets.join(", "), wheres.join(" AND "));
    let mut bind: Vec<Option<String>> = val_pairs.into_iter().map(|(_, v)| v).collect();
    bind.extend(pk_pairs.into_iter().map(|(_, v)| v));
    let n = match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let vals: Vec<rusqlite::types::Value> = bind.iter().map(bind_value).collect();
            conn.execute(&sql, rusqlite::params_from_iter(vals)).map_err(|e| e.to_string())? as u64
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let vals: Vec<MySqlValue> = bind.iter().map(mysql_bind).collect();
            conn.exec_drop(&sql, vals).map_err(|e| e.to_string())?;
            conn.affected_rows()
        }
        _ => return Err("不支持的数据库类型".into()),
    };
    Ok(format!("已更新 {} 行", n))
}

fn row_delete(c: &DbConn, table: &str, pk: &JVal) -> Result<String, String> {
    require_write(c)?;
    let t = valid_db_name(table)?;
    let pk_pairs = kv_pairs(pk)?;
    if pk_pairs.is_empty() { return Err("缺少主键条件".into()); }
    let pks = pk_columns(c, &t)?;
    for (k, v) in &pk_pairs {
        if v.is_none() { return Err(format!("主键列 {} 的值不能为空", k)); }
        if !pks.contains(k) { return Err(format!("条件列 {} 不是主键，仅支持按主键删除", k)); }
    }
    let wheres: Vec<String> = pk_pairs.iter().map(|(k, _)| format!("{} = ?", quote_ident(c, k))).collect();
    let sql = format!("DELETE FROM {} WHERE {}", quote_ident(c, &t), wheres.join(" AND "));
    let bind: Vec<Option<String>> = pk_pairs.into_iter().map(|(_, v)| v).collect();
    let n = match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            let vals: Vec<rusqlite::types::Value> = bind.iter().map(bind_value).collect();
            conn.execute(&sql, rusqlite::params_from_iter(vals)).map_err(|e| e.to_string())? as u64
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            let vals: Vec<MySqlValue> = bind.iter().map(mysql_bind).collect();
            conn.exec_drop(&sql, vals).map_err(|e| e.to_string())?;
            conn.affected_rows()
        }
        _ => return Err("不支持的数据库类型".into()),
    };
    Ok(format!("已删除 {} 行", n))
}

fn create_table(c: &DbConn, table: &str, cols: &JVal) -> Result<String, String> {
    require_write(c)?;
    let t = valid_db_name(table)?;
    let arr = cols.as_arr().ok_or("缺少列定义")?;
    if arr.is_empty() { return Err("至少需要一列".into()); }
    let mut defs: Vec<String> = Vec::new();
    let mut pks: Vec<String> = Vec::new();
    for cv in arr {
        let name = valid_db_name(&json_str(cv, "name"))?;
        let ty = json_str(cv, "type");
        valid_col_type(&ty)?;
        let nullable = cv.get("nullable").and_then(|x| x.as_bool()).unwrap_or(true);
        let pk = cv.get("pk").and_then(|x| x.as_bool()).unwrap_or(false);
        let mut d = format!("{} {}", quote_ident(c, &name), ty.trim());
        if !nullable { d.push_str(" NOT NULL"); }
        if pk { pks.push(quote_ident(c, &name)); }
        defs.push(d);
    }
    if !pks.is_empty() {
        defs.push(format!("PRIMARY KEY ({})", pks.join(", ")));
    }
    let sql = format!("CREATE TABLE {} ({})", quote_ident(c, &t), defs.join(", "));
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            conn.execute_batch(&sql).map_err(|e| e.to_string())?;
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            conn.query_drop(&sql).map_err(|e| e.to_string())?;
        }
        _ => return Err("不支持的数据库类型".into()),
    }
    Ok(format!("表 {} 已创建", t))
}

fn drop_table(c: &DbConn, table: &str) -> Result<String, String> {
    require_write(c)?;
    let t = valid_db_name(table)?;
    let sql = format!("DROP TABLE {}", quote_ident(c, &t));
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            conn.execute_batch(&sql).map_err(|e| e.to_string())?;
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            conn.query_drop(&sql).map_err(|e| e.to_string())?;
        }
        _ => return Err("不支持的数据库类型".into()),
    }
    Ok(format!("表 {} 已删除", t))
}

fn truncate_table(c: &DbConn, table: &str) -> Result<String, String> {
    require_write(c)?;
    let t = valid_db_name(table)?;
    let sql = match c.kind.as_str() {
        "sqlite" => format!("DELETE FROM {}", quote_ident(c, &t)),
        "mysql" | "mariadb" => format!("TRUNCATE TABLE {}", quote_ident(c, &t)),
        _ => return Err("不支持的数据库类型".into()),
    };
    match c.kind.as_str() {
        "sqlite" => {
            let conn = sqlite_open(c)?;
            conn.execute_batch(&sql).map_err(|e| e.to_string())?;
        }
        "mysql" | "mariadb" => {
            let mut conn = MySqlConn::new(mysql_opts(c)?).map_err(|e| e.to_string())?;
            conn.query_drop(&sql).map_err(|e| e.to_string())?;
        }
        _ => unreachable!(),
    }
    Ok(format!("表 {} 已清空", t))
}

// ---------------- HTTP API ----------------

pub(crate) fn handle_db_api(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
    cfg: &Config,
) {
    match (method, path) {
        ("GET", "/api/db/info") => {
            api_json(stream, "200 OK", &format!(
                "{{\"ok\":true,\"sqlite\":\"{}\",\"mysql\":\"26\",\"drivers\":[\"sqlite\",\"mysql\",\"mariadb\"],\"max_rows\":{}}}",
                rusqlite::version(), MAX_ROWS));
        }
        ("GET", "/api/db/connections") => {
            let list: Vec<String> = load_conns(cfg).iter().map(|c| c.to_json(false)).collect();
            api_json(stream, "200 OK", &format!("{{\"ok\":true,\"connections\":[{}]}}", list.join(",")));
        }
        ("POST", "/api/db/connections") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON")); return; }
            };
            let mut c = match DbConn::from_json(&v) {
                Some(c) => c,
                None => { api_json(stream, "400 Bad Request", &j_err("不支持的数据库类型")); return; }
            };
            if c.name.trim().is_empty() {
                c.name = if c.kind == "sqlite" { c.path.clone() }
                    else { format!("{}@{}", c.user, c.host) };
            }
            if c.id.is_empty() { c.id = format!("db_{}", now_ts()); }
            let mut conns = load_conns(cfg);
            if let Some(old) = conns.iter_mut().find(|x| x.id == c.id) {
                if c.password.is_empty() { c.password = old.password.clone(); }
                *old = c.clone();
            } else {
                conns.push(c.clone());
            }
            if let Err(e) = save_conns(cfg, &conns) {
                api_json(stream, "500 Internal Server Error", &j_err(&e));
                return;
            }
            api_json(stream, "200 OK", &format!("{{\"ok\":true,\"connection\":{}}}", c.to_json(false)));
        }
        ("POST", "/api/db/delete") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON")); return; } };
            let id = json_str(&v, "id");
            let conns = load_conns(cfg);
            let before = conns.len();
            let kept: Vec<DbConn> = conns.into_iter().filter(|c| c.id != id).collect();
            if kept.len() == before { api_json(stream, "404 Not Found", &j_err("连接不存在")); return; }
            if let Err(e) = save_conns(cfg, &kept) { api_json(stream, "500 Internal Server Error", &j_err(&e)); return; }
            api_json(stream, "200 OK", &j_ok("连接已删除"));
        }
        ("POST", "/api/db/test") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON")); return; } };
            let c = resolve_conn(cfg, &v);
            match c {
                Some(c) => match test_conn(&c) {
                    Ok(msg) => api_json(stream, "200 OK", &format!("{{\"ok\":true,\"message\":{}}}", jstr(&msg))),
                    Err(e) => api_json(stream, "200 OK", &j_err(&e)),
                },
                None => api_json(stream, "400 Bad Request", &j_err("缺少连接配置")),
            }
        }
        ("GET", "/api/db/databases") => {
            match find_conn(cfg, &fs_query_get(query, "id")) {
                Some(c) => match databases_json(&c) {
                    Ok(j) => api_json(stream, "200 OK", &j),
                    Err(e) => api_json(stream, "200 OK", &j_err(&e)),
                },
                None => api_json(stream, "404 Not Found", &j_err("连接不存在")),
            }
        }
        ("POST", "/api/db/database/create") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON")); return; } };
            match find_conn(cfg, &json_str(&v, "id")) {
                Some(c) => match create_database(&c, &json_str(&v, "name")) {
                    Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                    Err(e) => api_json(stream, "200 OK", &j_err(&e)),
                },
                None => api_json(stream, "404 Not Found", &j_err("连接不存在")),
            }
        }
        ("POST", "/api/db/database/drop") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON")); return; } };
            match find_conn(cfg, &json_str(&v, "id")) {
                Some(c) => match drop_database(&c, &json_str(&v, "name")) {
                    Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                    Err(e) => api_json(stream, "200 OK", &j_err(&e)),
                },
                None => api_json(stream, "404 Not Found", &j_err("连接不存在")),
            }
        }
        ("GET", "/api/db/tables") => {
            match find_conn(cfg, &fs_query_get(query, "id")) {
                Some(c) => {
                    let c = with_database(&c, &fs_query_get(query, "database"));
                    match tables_json(&c) {
                        Ok(j) => api_json(stream, "200 OK", &j),
                        Err(e) => api_json(stream, "200 OK", &j_err(&e)),
                    }
                }
                None => api_json(stream, "404 Not Found", &j_err("连接不存在")),
            }
        }
        ("GET", "/api/db/schema") => {
            match find_conn(cfg, &fs_query_get(query, "id")) {
                Some(c) => {
                    let c = with_database(&c, &fs_query_get(query, "database"));
                    match schema_json(&c, &fs_query_get(query, "table"), &fs_query_get(query, "schema")) {
                        Ok(j) => api_json(stream, "200 OK", &j),
                        Err(e) => api_json(stream, "200 OK", &j_err(&e)),
                    }
                }
                None => api_json(stream, "404 Not Found", &j_err("连接不存在")),
            }
        }
        ("POST", "/api/db/query") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON")); return; } };
            let c = match find_conn(cfg, &json_str(&v, "id")) {
                Some(c) => with_database(&c, &json_str(&v, "database")),
                None => { api_json(stream, "404 Not Found", &j_err("连接不存在")); return; }
            };
            match exec_sql(&c, &json_str(&v, "sql")) {
                Ok(rs) => api_json(stream, "200 OK", &rs_json(&rs)),
                Err(e) => api_json(stream, "200 OK", &j_err(&e)),
            }
        }
        ("GET", "/api/db/rows") => {
            let off = fs_query_get(query, "offset").parse::<usize>().unwrap_or(0);
            let lim = fs_query_get(query, "limit").parse::<usize>().unwrap_or(50);
            match find_conn(cfg, &fs_query_get(query, "id")) {
                Some(c) => {
                    let c = with_database(&c, &fs_query_get(query, "database"));
                    match rows_json(&c, &fs_query_get(query, "table"), off, lim) {
                        Ok(j) => api_json(stream, "200 OK", &j),
                        Err(e) => api_json(stream, "200 OK", &j_err(&e)),
                    }
                }
                None => api_json(stream, "404 Not Found", &j_err("连接不存在")),
            }
        }
        ("POST", "/api/db/table/create") | ("POST", "/api/db/table/drop") | ("POST", "/api/db/table/truncate")
        | ("POST", "/api/db/row/insert") | ("POST", "/api/db/row/update") | ("POST", "/api/db/row/delete") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON")); return; } };
            let c = match find_conn(cfg, &json_str(&v, "id")) {
                Some(c) => with_database(&c, &json_str(&v, "database")),
                None => { api_json(stream, "404 Not Found", &j_err("连接不存在")); return; }
            };
            let table = json_str(&v, "table");
            let result = match path {
                "/api/db/table/create" => create_table(&c, &table, v.get("columns").unwrap_or(&JVal::Null)),
                "/api/db/table/drop" => drop_table(&c, &table),
                "/api/db/table/truncate" => truncate_table(&c, &table),
                "/api/db/row/insert" => row_insert(&c, &table, v.get("values").unwrap_or(&JVal::Null)),
                "/api/db/row/update" => row_update(&c, &table, v.get("pk").unwrap_or(&JVal::Null), v.get("values").unwrap_or(&JVal::Null)),
                _ => row_delete(&c, &table, v.get("pk").unwrap_or(&JVal::Null)),
            };
            match result {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                Err(e) => api_json(stream, "200 OK", &j_err(&e)),
            }
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}

/// Resolves a connection either by saved `id` or by inline form fields (for test before saving).
fn resolve_conn(cfg: &Config, v: &JVal) -> Option<DbConn> {
    let id = json_str(v, "id");
    if !id.is_empty() {
        if let Some(mut saved) = find_conn(cfg, &id) {
            let pwd = json_str(v, "password");
            if !pwd.is_empty() { saved.password = pwd; }
            return Some(saved);
        }
    }
    let mut c = DbConn::from_json(v)?;
    if c.password.is_empty() {
        if let Some(saved) = find_conn(cfg, &c.id) { c.password = saved.password; }
    }
    Some(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_validation() {
        assert!(validate_sql("SELECT 1;", true).is_ok());
        assert!(validate_sql("SELECT 1; DROP TABLE x", true).is_err());
        assert!(validate_sql("DELETE FROM x", true).is_err());
        assert!(validate_sql("WITH a AS (SELECT 1) SELECT * FROM a", true).is_ok());
        assert!(validate_sql("WITH a AS (SELECT 1) DELETE FROM x", true).is_err());
        assert!(validate_sql("DELETE FROM x", false).is_ok());
        assert_eq!(sql_ident("a\"b", '"'), "\"a\"\"b\"");
    }

    #[test]
    fn database_level_helpers() {
        assert_eq!(valid_db_name("lychee_2026").unwrap(), "lychee_2026");
        assert!(valid_db_name("a; DROP DATABASE x").is_err());
        assert!(valid_db_name("").is_err());
        let base = DbConn {
            id: "t".into(), name: "t".into(), kind: "sqlite".into(),
            host: String::new(), port: 0, user: String::new(), password: String::new(),
            database: String::new(), path: "/tmp/sqlite.db".into(), readonly: true,
        };
        let switched = with_database(&base, "other");
        assert_eq!(switched.database, "other");
        assert_eq!(base.database, "");
        assert!(create_database(&base, "newdb").is_err());
        assert!(drop_database(&base, "newdb").is_err());
    }

    #[test]
    fn table_and_row_ops_end_to_end() {
        let p = std::env::temp_dir().join(format!("homelab_db_rows_{}.db", now_ts()));
        let c = DbConn {
            id: "t".into(), name: "t".into(), kind: "sqlite".into(),
            host: String::new(), port: 0, user: String::new(), password: String::new(),
            database: String::new(), path: p.to_string_lossy().into_owned(), readonly: false,
        };
        let _ = fs::remove_file(&p);
        let cols = parse_json(r#"[{"name":"id","type":"INTEGER","pk":true,"nullable":false},
            {"name":"title","type":"TEXT","nullable":true},{"name":"qty","type":"INTEGER","nullable":true}]"#).unwrap();
        let msg = create_table(&c, "items", &cols).unwrap();
        assert!(msg.contains("items"), "{}", msg);
        assert!(valid_col_type("VARCHAR(255); DROP TABLE x").is_err());
        assert!(valid_col_type("DECIMAL(10,2)").is_ok());

        let ro = DbConn { readonly: true, ..c.clone() };
        assert!(row_insert(&ro, "items", &JVal::Null).is_err());
        assert!(drop_table(&ro, "items").is_err());
        assert!(truncate_table(&ro, "items").is_err());

        let vals = parse_json(r#"{"id":1,"title":"hello","qty":5}"#).unwrap();
        assert!(row_insert(&c, "items", &vals).is_ok());
        let vals2 = parse_json(r#"{"id":2,"title":"world","qty":null}"#).unwrap();
        assert!(row_insert(&c, "items", &vals2).is_ok());
        assert!(row_insert(&c, "items", &JVal::Null).is_err());

        let page = rows_json(&c, "items", 0, 50).unwrap();
        assert!(page.contains("\"total\":2") && page.contains("\"pks\":[\"id\"]"), "{}", page);
        let page2 = rows_json(&c, "items", 1, 1).unwrap();
        assert!(page2.contains("world") && !page2.contains("hello"), "{}", page2);

        let pk = parse_json(r#"{"id":1}"#).unwrap();
        let upd = parse_json(r#"{"title":"hi","qty":9}"#).unwrap();
        assert!(row_update(&c, "items", &pk, &upd).is_ok());
        assert!(row_update(&c, "items", &pk, &pk).is_err());
        assert!(row_delete(&c, "items", &parse_json(r#"{"title":"hi"}"#).unwrap()).is_err());
        let page3 = rows_json(&c, "items", 0, 50).unwrap();
        assert!(page3.contains("\"total\":2") && page3.contains("hi") && !page3.contains("hello"), "{}", page3);

        assert!(truncate_table(&c, "items").is_ok());
        let page4 = rows_json(&c, "items", 0, 50).unwrap();
        assert!(page4.contains("\"total\":0"), "{}", page4);
        assert!(drop_table(&c, "items").is_ok());
        assert!(rows_json(&c, "items", 0, 50).is_err());
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn sqlite_end_to_end() {
        let p = std::env::temp_dir().join(format!("homelab_db_test_{}.db", now_ts()));
        let c = DbConn {
            id: "t".into(), name: "t".into(), kind: "sqlite".into(),
            host: String::new(), port: 0, user: String::new(), password: String::new(),
            database: String::new(), path: p.to_string_lossy().into_owned(), readonly: false,
        };
        let _ = fs::remove_file(&p);
        assert!(exec_sql(&c, "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)").is_ok());
        assert!(exec_sql(&c, "INSERT INTO items (name) VALUES ('hello')").is_ok());
        let rs = exec_sql(&c, "SELECT id, name FROM items").unwrap();
        assert_eq!(rs.columns, vec!["id", "name"]);
        assert_eq!(rs.rows, vec![vec!["1", "hello"]]);
        let tj = tables_json(&c).unwrap();
        assert!(tj.contains("items"));
        let dj = databases_json(&c).unwrap();
        assert!(dj.contains("\"tables\":1") && dj.contains("\"current\":true"));
        let sj = schema_json(&c, "items", "").unwrap();
        assert!(sj.contains("\"pk\":true"));
        let _ = fs::remove_file(&p);
    }
}
