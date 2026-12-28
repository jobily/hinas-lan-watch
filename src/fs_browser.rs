use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;
use crate::common::*;
use crate::config::*;
use crate::platform::*;

// ---------------- h5ai-compatible File Browser ----------------
pub(crate) const FS_MAX_ZIP_FILES: usize = 500;
pub(crate) const FS_MAX_ZIP_BYTES: u64 = 2 * 1024 * 1024 * 1024;


pub(crate) fn url_encode_uri(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub(crate) fn fs_roots(cfg: &Config) -> Vec<PathBuf> {
    if !cfg.fs_root.is_empty() {
        let p = PathBuf::from(&cfg.fs_root);
        return if p.is_dir() { vec![p] } else { vec![] };
    }
    #[cfg(windows)]
    {
        let mut out = Vec::new();
        for ch in b'A'..=b'Z' {
            let p = PathBuf::from(format!("{}:\\", ch as char));
            if p.is_dir() { out.push(p); }
        }
        if out.is_empty() { out.push(std::env::current_dir().unwrap_or_else(|_| PathBuf::from("C:\\"))); }
        out
    }
    #[cfg(not(windows))]
    {
        let mut out = Vec::new();
        for r in ["/mnt", "/sharedfolders", "/srv", "/media", "/home", "/opt"] {
            let p = PathBuf::from(r);
            if p.is_dir() { out.push(p); }
        }
        if out.is_empty() { out.push(PathBuf::from("/")); }
        out
    }
}

pub(crate) fn fs_allowed_roots(cfg: &Config) -> Vec<PathBuf> {
    fs_roots(cfg).into_iter().filter_map(|p| fs::canonicalize(&p).ok()).collect()
}

pub(crate) fn fs_resolve(input: &str, cfg: &Config) -> Result<PathBuf, String> {
    let norm = fs_norm_abs(input)?;
    let canon = fs::canonicalize(&norm).map_err(|_| "路径不存在或不可访问".to_string())?;
    let roots = fs_allowed_roots(cfg);
    if roots.is_empty() || !roots.iter().any(|r| canon.starts_with(r)) {
        return Err("路径不在允许访问范围内".to_string());
    }
    Ok(canon)
}

pub(crate) fn fs_kind(name: &str, is_dir: bool) -> &'static str {
    if is_dir { return "dir"; }
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "svg" | "ico" | "avif" => "image",
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "m4v" | "flv" | "ts" | "wmv" => "video",
        "mp3" | "flac" | "wav" | "ogg" | "m4a" | "aac" | "opus" | "aiff" => "audio",
        "pdf" | "epub" => "pdf",
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "iso" => "archive",
        "txt" | "md" | "json" | "toml" | "yaml" | "yml" | "xml" | "ini" | "conf" | "log"
        | "csv" | "rs" | "py" | "js" | "ts" | "html" | "css" | "sh" | "c" | "cpp" | "h"
        | "java" | "go" | "sql" | "nfo" | "srt" | "ass" | "gitignore" => "text",
        _ => "file",
    }
}

pub(crate) fn fs_content_type(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "avif" => "image/avif",
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "flv" => "video/x-flv",
        "ts" => "video/mp2t",
        "wmv" => "video/x-ms-wmv",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "m4a" | "aac" => "audio/mp4",
        "opus" => "audio/opus",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "rar" => "application/vnd.rar",
        "7z" => "application/x-7z-compressed",
        "json" => "application/json",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "css" => "text/css",
        "js" => "application/javascript",
        "html" | "htm" => "text/html; charset=utf-8",
        "txt" | "md" | "log" | "csv" | "rs" | "py" | "sh" | "toml" | "yaml" | "yml" | "ini" | "conf" | "c" | "cpp" | "h" | "java" | "go" | "sql" | "nfo" | "srt" | "ass" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

pub(crate) fn fs_human_size(n: u64) -> String {
    if n < 1024 { return format!("{} B", n); }
    let units = ["KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut idx = 0;
    while v >= 1024.0 && idx + 1 < units.len() { v /= 1024.0; idx += 1; }
    format!("{:.1} {}", v, units[idx])
}

pub(crate) fn fs_nat_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let aa: Vec<char> = a.to_lowercase().chars().collect();
    let bb: Vec<char> = b.to_lowercase().chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    while i < aa.len() && j < bb.len() {
        if aa[i].is_ascii_digit() && bb[j].is_ascii_digit() {
            let (si, sj) = (i, j);
            while i < aa.len() && aa[i].is_ascii_digit() { i += 1; }
            while j < bb.len() && bb[j].is_ascii_digit() { j += 1; }
            let na: String = aa[si..i].iter().collect();
            let nb: String = bb[sj..j].iter().collect();
            let ca = na.trim_start_matches('0');
            let cb = nb.trim_start_matches('0');
            let ord = ca.len().cmp(&cb.len()).then_with(|| ca.cmp(cb));
            if ord != std::cmp::Ordering::Equal { return ord; }
            let ord2 = (i - si).cmp(&(j - sj));
            if ord2 != std::cmp::Ordering::Equal { return ord2; }
        } else {
            let ord = aa[i].cmp(&bb[j]);
            if ord != std::cmp::Ordering::Equal { return ord; }
            i += 1;
            j += 1;
        }
    }
    aa.len().cmp(&bb.len())
}

pub(crate) struct FsEntry {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) dir: bool,
    pub(crate) size: u64,
    pub(crate) mtime: i64,
    pub(crate) mode: u32,
    pub(crate) kind: &'static str,
}

pub(crate) fn fs_read_entries(dir: &Path, hide_dot: bool) -> Vec<FsEntry> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(dir) { Ok(r) => r, Err(_) => return out };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if hide_dot && name.starts_with('.') { continue; }
        let md = match fs::symlink_metadata(e.path()) { Ok(m) => m, Err(_) => continue };
        let ft = md.file_type();
        if ft.is_symlink() { continue; }
        let is_dir = ft.is_dir();
        out.push(FsEntry {
            kind: fs_kind(&name, is_dir),
            name,
            path: e.path(),
            dir: is_dir,
            size: if is_dir { 0 } else { md.len() },
            mtime: meta_mtime(&md),
            mode: meta_mode(&md),
        });
    }
    out
}

pub(crate) fn fs_entry_json(e: &FsEntry) -> String {
    let perm = format!("{:03o}", e.mode & 0o777);
    format!(
        "{{\"name\":{},\"path\":{},\"dir\":{},\"size\":{},\"mtime\":{},\"kind\":{},\"perm\":{}}}",
        jstr(&e.name), jstr(&path_display(&e.path)), e.dir, e.size, e.mtime,
        jstr(e.kind), jstr(&perm)
    )
}

pub(crate) fn fs_roots_json(cfg: &Config) -> String {
    let items: Vec<String> = fs_roots(cfg).iter().map(|p| jstr(&path_display(p))).collect();
    format!("{{\"ok\":true,\"roots\":[{}]}}", items.join(","))
}

pub(crate) fn fs_list_json(p: &Path, sort: &str, order: &str, folders: &str, filter: &str, hide_dot: bool) -> String {
    let mut entries = fs_read_entries(p, hide_dot);
    if !filter.is_empty() {
        let f = filter.to_lowercase();
        entries.retain(|e| e.name.to_lowercase().contains(&f));
    }
    match sort {
        "size" => entries.sort_by(|a, b| a.size.cmp(&b.size).then_with(|| fs_nat_cmp(&a.name, &b.name))),
        "mtime" => entries.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| fs_nat_cmp(&a.name, &b.name))),
        "type" => entries.sort_by(|a, b| a.kind.cmp(b.kind).then_with(|| fs_nat_cmp(&a.name, &b.name))),
        _ => entries.sort_by(|a, b| fs_nat_cmp(&a.name, &b.name)),
    }
    if order == "desc" { entries.reverse(); }
    if folders == "top" {
        let mut d = Vec::new(); let mut f = Vec::new();
        for e in entries { if e.dir { d.push(e); } else { f.push(e); } }
        d.extend(f); entries = d;
    } else if folders == "bottom" {
        let mut d = Vec::new(); let mut f = Vec::new();
        for e in entries { if e.dir { d.push(e); } else { f.push(e); } }
        f.extend(d); entries = f;
    }
    let mut ndirs = 0usize; let mut nfiles = 0usize; let mut total: u64 = 0;
    let items: Vec<String> = entries.iter().map(|e| {
        if e.dir { ndirs += 1; } else { nfiles += 1; total = total.saturating_add(e.size); }
        fs_entry_json(e)
    }).collect();
    let parent = p.parent().map(|x| path_display(x)).unwrap_or_default();
    format!(
        "{{\"ok\":true,\"path\":{},\"parent\":{},\"entries\":[{}],\"dirs\":{},\"files\":{},\"totalSize\":{},\"totalSizeText\":{}}}",
        jstr(&path_display(p)), jstr(&parent), items.join(","),
        ndirs, nfiles, total, jstr(&fs_human_size(total))
    )
}

pub(crate) fn fs_tree_json(p: &Path) -> String {
    let mut entries = fs_read_entries(p, true);
    entries.retain(|e| e.dir);
    entries.sort_by(|a, b| fs_nat_cmp(&a.name, &b.name));
    let items: Vec<String> = entries.iter().map(|e| {
        format!("{{\"name\":{},\"path\":{}}}", jstr(&e.name), jstr(&path_display(&e.path)))
    }).collect();
    format!("{{\"ok\":true,\"path\":{},\"dirs\":[{}]}}", jstr(&path_display(p)), items.join(","))
}

pub(crate) fn fs_search_json(p: &Path, q: &str, limit: usize) -> String {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(p.to_path_buf(), 0)];
    let start = Instant::now();
    let ql = q.to_lowercase();
    while let Some((cur, depth)) = stack.pop() {
        if out.len() >= limit || start.elapsed().as_secs() >= 3 { break; }
        for e in fs_read_entries(&cur, true) {
            if out.len() >= limit { break; }
            if !ql.is_empty() && !e.name.to_lowercase().contains(&ql) && !path_display(&e.path).to_lowercase().contains(&ql) { continue; }
            out.push(fs_entry_json(&e));
            if e.dir && depth < 8 { stack.push((e.path, depth + 1)); }
        }
    }
    format!("{{\"ok\":true,\"root\":{},\"query\":{},\"results\":[{}],\"truncated\":{}}}",
        jstr(&path_display(p)), jstr(q), out.join(","), out.len() >= limit)
}

pub(crate) fn fs_preview_json(p: &Path, max: usize) -> String {
    let md = match fs::metadata(p) { Ok(m) => m, Err(_) => return j_err("无法读取文件") };
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    if fs_kind(&name, false) != "text" { return j_err("仅支持文本文件预览"); }
    let limit = max.min(512 * 1024);
    let mut f = match fs::File::open(p) { Ok(f) => f, Err(_) => return j_err("无法打开文件") };
    let mut buf = vec![0u8; limit.min(md.len() as usize)];
    let n = f.read(&mut buf).unwrap_or(0);
    buf.truncate(n);
    if buf.contains(&0u8) { return j_err("二进制文件不支持文本预览"); }
    let mut end = buf.len();
    while end > 0 && std::str::from_utf8(&buf[..end]).is_err() { end -= 1; }
    let text = String::from_utf8_lossy(&buf[..end]).into_owned();
    format!("{{\"ok\":true,\"text\":{},\"size\":{},\"truncated\":{}}}",
        jstr(&text), md.len(), md.len() > end as u64)
}

pub(crate) const FS_MAX_EDIT_BYTES: u64 = 2 * 1024 * 1024;

pub(crate) fn fs_editable(name: &str) -> bool {
    fs_kind(name, false) == "text"
}

pub(crate) fn fs_norm_abs(input: &str) -> Result<PathBuf, String> {
    if input.is_empty() { return Err("缺少路径参数".to_string()); }
    #[cfg(windows)]
    let input_owned = if input.starts_with('/') || input.starts_with('\\') {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("C:\\"));
        let prefix = cwd.components().next()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .unwrap_or_else(|| "C:".to_string());
        format!("{}{}", prefix, input)
    } else {
        input.to_string()
    };
    #[cfg(windows)]
    let input = input_owned.as_str();
    let mut norm = PathBuf::new();
    for c in Path::new(input).components() {
        match c {
            Component::RootDir => norm.push("/"),
            Component::CurDir => {}
            Component::ParentDir => { norm.pop(); }
            Component::Normal(s) => norm.push(s),
            Component::Prefix(p) => norm.push(p.as_os_str()),
        }
    }
    if !norm.is_absolute() { return Err("路径必须为绝对路径".to_string()); }
    Ok(norm)
}

pub(crate) fn fs_resolve_existing(input: &str, cfg: &Config) -> Result<PathBuf, String> {
    let norm = fs_norm_abs(input)?;
    let meta = fs::symlink_metadata(&norm).map_err(|_| "路径不存在或不可访问".to_string())?;
    if meta.file_type().is_symlink() { return Err("不允许操作符号链接".to_string()); }
    let canon = fs::canonicalize(&norm).map_err(|_| "路径不存在或不可访问".to_string())?;
    let roots = fs_allowed_roots(cfg);
    if roots.is_empty() || !roots.iter().any(|r| canon.starts_with(r)) {
        return Err("路径不在允许访问范围内".to_string());
    }
    Ok(canon)
}

pub(crate) fn fs_valid_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." { return Err("名称不合法".to_string()); }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err("名称不能包含路径分隔符".to_string());
    }
    #[cfg(windows)]
    if name.contains(':') || name.contains('<') || name.contains('>') || name.contains('"')
        || name.contains('|') || name.contains('?') || name.contains('*')
        || name.ends_with('.') || name.ends_with(' ') {
        return Err("名称包含 Windows 非法字符".to_string());
    }
    if name.starts_with('.') { return Err("不允许以点开头的隐藏名称".to_string()); }
    if name.len() > 255 { return Err("名称过长（最多 255 字节）".to_string()); }
    Ok(())
}

pub(crate) fn fs_resolve_new(dir_s: &str, name: &str, cfg: &Config) -> Result<PathBuf, String> {
    let dir = fs_resolve(dir_s, cfg)?;
    if !dir.is_dir() { return Err("目标目录不存在".to_string()); }
    fs_valid_name(name)?;
    if !fs_editable(name) { return Err("仅支持新建文本文件（txt/md/json/conf 等）".to_string()); }
    let target = dir.join(name);
    if fs::symlink_metadata(&target).is_ok() { return Err("文件已存在".to_string()); }
    Ok(target)
}

pub(crate) fn fs_edit_json(input: &str, cfg: &Config) -> String {
    let p = match fs_resolve_existing(input, cfg) {
        Ok(p) => p,
        Err(e) => return j_err(&e),
    };
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let md = match fs::metadata(&p) { Ok(m) => m, Err(_) => return j_err("无法读取文件") };
    if !md.is_file() { return j_err("只能编辑文件"); }
    if !fs_editable(&name) { return j_err("仅支持编辑文本文件"); }
    if md.len() > FS_MAX_EDIT_BYTES { return j_err("文件超过 2MB，无法在线编辑"); }
    let mut f = match fs::File::open(&p) { Ok(f) => f, Err(_) => return j_err("无法打开文件") };
    let mut buf = Vec::with_capacity(md.len() as usize);
    if f.read_to_end(&mut buf).is_err() { return j_err("读取文件失败"); }
    if buf.contains(&0u8) { return j_err("二进制文件不支持文本编辑"); }
    let text = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(_) => return j_err("文件不是有效的 UTF-8 文本，无法安全编辑"),
    };
    format!("{{\"ok\":true,\"path\":{},\"text\":{},\"size\":{}}}",
        jstr(&path_display(&p)), jstr(&text), md.len())
}

pub(crate) fn fs_atomic_write(p: &Path, text: &str, perm: Option<std::fs::Permissions>) -> Result<(), String> {
    let dir = p.parent().ok_or_else(|| "无效路径".to_string())?;
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let tmp = dir.join(format!(".~{}.tmp_{}", name, std::process::id()));
    let res = (|| -> Result<(), String> {
        {
            let mut f = fs::OpenOptions::new()
                .write(true).create(true).truncate(true)
                .open(&tmp).map_err(|e| format!("无法写入临时文件：{}", e))?;
            f.write_all(text.as_bytes()).map_err(|e| format!("写入失败：{}", e))?;
            f.sync_all().map_err(|e| format!("刷盘失败：{}", e))?;
            if let Some(pm) = perm { let _ = f.set_permissions(pm); }
        }
        fs::rename(&tmp, p).map_err(|e| format!("替换文件失败：{}", e))
    })();
    if res.is_err() { let _ = fs::remove_file(&tmp); }
    res
}

pub(crate) fn fs_save_text(input: &str, text: &str, cfg: &Config) -> String {
    let p = match fs_resolve_existing(input, cfg) {
        Ok(p) => p,
        Err(e) => return j_err(&e),
    };
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let md = match fs::metadata(&p) { Ok(m) => m, Err(_) => return j_err("无法读取文件") };
    if !md.is_file() { return j_err("只能编辑文件"); }
    if !fs_editable(&name) { return j_err("仅支持编辑文本文件"); }
    if md.len() > FS_MAX_EDIT_BYTES || text.len() as u64 > FS_MAX_EDIT_BYTES {
        return j_err("文件大小超过 2MB 限制");
    }
    let dir = match p.parent() { Some(d) => d, None => return j_err("无效路径") };
    let bak = dir.join(format!(".~{}.bak", name));
    if fs::copy(&p, &bak).is_err() { return j_err("创建备份失败，已中止保存"); }
    if let Err(e) = fs_atomic_write(&p, text, Some(md.permissions())) {
        let _ = fs::remove_file(&bak);
        return j_err(&e);
    }
    format!("{{\"ok\":true,\"path\":{},\"size\":{},\"backup\":{}}}",
        jstr(&path_display(&p)), text.len(), jstr(&path_display(&bak)))
}

pub(crate) fn fs_create_text(dir_s: &str, name: &str, text: &str, cfg: &Config) -> String {
    let p = match fs_resolve_new(dir_s, name, cfg) {
        Ok(p) => p,
        Err(e) => return j_err(&e),
    };
    if text.len() as u64 > FS_MAX_EDIT_BYTES { return j_err("内容超过 2MB 限制"); }
    if fs::symlink_metadata(&p).is_ok() { return j_err("文件已存在"); }
    if let Err(e) = fs_atomic_write(&p, text, None) { return j_err(&e); }
    format!("{{\"ok\":true,\"path\":{},\"size\":{}}}", jstr(&path_display(&p)), text.len())
}

pub(crate) const FS_MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Streams a raw binary upload body to a temp file in the target directory,
/// then atomically moves it into place (with a hidden backup when overwriting).
pub(crate) fn fs_handle_upload(
    stream: &mut TcpStream,
    query: &str,
    content_length: u64,
    reader: &mut BufReader<TcpStream>,
    cfg: &Config,
) {
    let res = (|| -> Result<String, String> {
        let dir = fs_resolve(&fs_query_get(query, "dir"), cfg)?;
        if !dir.is_dir() { return Err("目标目录不存在".to_string()); }
        let name = fs_query_get(query, "name");
        fs_valid_name(&name)?;
        if content_length > FS_MAX_UPLOAD_BYTES { return Err("文件超过 512MB 上传上限".to_string()); }
        let overwrite = fs_query_get(query, "overwrite") == "1";
        let target = dir.join(&name);
        let exists = fs::symlink_metadata(&target).is_ok();
        if exists && !overwrite { return Err("文件已存在，请确认是否覆盖".to_string()); }
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
        let tmp = dir.join(format!(".~upload_{}_{}.tmp", std::process::id(), uniq));
        let write_res = (|| -> Result<(), String> {
            let mut f = fs::OpenOptions::new().write(true).create_new(true)
                .open(&tmp).map_err(|e| format!("无法创建临时文件：{}", e))?;
            let mut rem = content_length;
            let mut buf = [0u8; 65536];
            while rem > 0 {
                let take = rem.min(buf.len() as u64) as usize;
                match reader.read(&mut buf[..take]) {
                    Ok(0) => break,
                    Ok(n) => {
                        f.write_all(&buf[..n]).map_err(|e| format!("写入失败：{}", e))?;
                        rem -= n as u64;
                    }
                    Err(e) => return Err(format!("读取上传数据失败：{}", e)),
                }
            }
            if rem > 0 { return Err("上传数据不完整".to_string()); }
            f.sync_all().map_err(|e| format!("刷盘失败：{}", e))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if exists {
            let bak = dir.join(format!(".~{}.bak", name));
            if fs::copy(&target, &bak).is_err() {
                let _ = fs::remove_file(&tmp);
                return Err("创建覆盖备份失败".to_string());
            }
        }
        if fs::rename(&tmp, &target).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err("保存上传文件失败".to_string());
        }
        Ok(format!("{{\"ok\":true,\"path\":{},\"name\":{},\"size\":{}}}",
            jstr(&path_display(&target)), jstr(&name), content_length))
    })();
    match res {
        Ok(json) => api_json(stream, "200 OK", &json),
        Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
    }
}

pub(crate) fn fs_create_dir(dir_s: &str, name: &str, cfg: &Config) -> String {
    let res = (|| -> Result<String, String> {
        let dir = fs_resolve(dir_s, cfg)?;
        if !dir.is_dir() { return Err("目标目录不存在".to_string()); }
        fs_valid_name(name)?;
        let target = dir.join(name);
        if fs::symlink_metadata(&target).is_ok() { return Err("名称已存在".to_string()); }
        fs::create_dir(&target).map_err(|e| format!("创建文件夹失败：{}", e))?;
        Ok(format!("{{\"ok\":true,\"path\":{},\"name\":{}}}",
            jstr(&path_display(&target)), jstr(name)))
    })();
    match res { Ok(j) => j, Err(e) => j_err(&e) }
}

pub(crate) fn fs_rename_item(path_s: &str, name: &str, cfg: &Config) -> String {
    let res = (|| -> Result<String, String> {
        let p = fs_resolve_existing(path_s, cfg)?;
        fs_valid_name(name)?;
        let parent = p.parent().ok_or_else(|| "无效路径".to_string())?;
        let target = parent.join(name);
        if target != p {
            if fs::symlink_metadata(&target).is_ok() { return Err("目标名称已存在".to_string()); }
            fs::rename(&p, &target).map_err(|e| format!("重命名失败：{}", e))?;
        }
        Ok(format!("{{\"ok\":true,\"path\":{},\"name\":{}}}",
            jstr(&path_display(&target)), jstr(name)))
    })();
    match res { Ok(j) => j, Err(e) => j_err(&e) }
}

fn fs_resolve_dest(dest_s: &str, cfg: &Config) -> Result<PathBuf, String> {
    let d = fs_resolve_existing(dest_s, cfg)?;
    if !d.is_dir() { return Err("目标必须是目录".to_string()); }
    Ok(d)
}

fn fs_check_pair(src: &Path, dest: &Path) -> Result<PathBuf, String> {
    let name = src.file_name().map(|s| s.to_string_lossy().to_string())
        .ok_or_else(|| "无效源路径".to_string())?;
    fs_valid_name(&name)?;
    let target = dest.join(&name);
    if src == target { return Err("源与目标相同".to_string()); }
    if src.is_dir() && (target.starts_with(src) || src == dest) {
        return Err("不能将目录放入自身或其子目录".to_string());
    }
    Ok(target)
}

fn fs_copy_tree(src: &Path, dst: &Path, count: &mut usize, total: &mut u64) -> Result<(), String> {
    if *count > 2000 { return Err("复制条目超过上限 (2000)".to_string()); }
    let md = fs::symlink_metadata(src).map_err(|_| "无法读取源".to_string())?;
    if md.file_type().is_symlink() { return Err("不允许复制符号链接".to_string()); }
    if md.is_dir() {
        fs::create_dir_all(dst).map_err(|_| "创建目标目录失败".to_string())?;
        let rd = fs::read_dir(src).map_err(|_| "无法读取源目录".to_string())?;
        for e in rd.flatten() {
            let nm = e.file_name().to_string_lossy().to_string();
            if nm.starts_with('.') { continue; }
            if e.file_type().map(|t| t.is_symlink()).unwrap_or(true) { continue; }
            fs_copy_tree(&e.path(), &dst.join(&nm), count, total)?;
        }
    } else {
        *total = total.saturating_add(md.len());
        if *total > FS_MAX_ZIP_BYTES { return Err("复制总大小超过上限 (2GB)".to_string()); }
        if fs::copy(src, dst).is_err() { return Err("复制文件失败".to_string()); }
        *count += 1;
    }
    Ok(())
}

fn fs_remove_tree(p: &Path, count: &mut usize) -> Result<(), String> {
    *count += 1;
    if *count > 2000 { return Err("删除条目超过上限 (2000)".to_string()); }
    let md = fs::symlink_metadata(p).map_err(|_| "无法读取源".to_string())?;
    if md.file_type().is_symlink() { return fs::remove_file(p).map_err(|e| e.to_string()); }
    if md.is_dir() {
        let rd = fs::read_dir(p).map_err(|_| "无法读取源目录".to_string())?;
        for e in rd.flatten() { fs_remove_tree(&e.path(), count)?; }
        fs::remove_dir(p).map_err(|e| e.to_string())
    } else {
        fs::remove_file(p).map_err(|e| e.to_string())
    }
}

pub(crate) fn fs_copy_items(paths: &[String], dest_s: &str, overwrite: bool, cfg: &Config) -> String {
    let res = (|| -> Result<String, String> {
        let dest = fs_resolve_dest(dest_s, cfg)?;
        if paths.is_empty() { return Err("请先选择要复制的项目".to_string()); }
        let mut count = 0usize;
        let mut total = 0u64;
        for s in paths {
            let src = fs_resolve_existing(s, cfg)?;
            let target = fs_check_pair(&src, &dest)?;
            if fs::symlink_metadata(&target).is_ok() {
                if overwrite && !target.is_dir() {
                    let parent = target.parent().ok_or_else(|| "无效路径".to_string())?;
                    let nm = target.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
                    let bak = parent.join(format!(".~{}.bak", nm));
                    if fs::copy(&target, &bak).is_err() { return Err("创建覆盖备份失败".to_string()); }
                    if fs::remove_file(&target).is_err() { return Err("移除旧文件失败".to_string()); }
                } else {
                    let nm = target.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
                    return Err(format!("目标已存在：{}", nm));
                }
            }
            fs_copy_tree(&src, &target, &mut count, &mut total)?;
        }
        Ok(format!("{{\"ok\":true,\"copied\":{},\"bytes\":{}}}", paths.len(), total))
    })();
    match res { Ok(j) => j, Err(e) => j_err(&e) }
}

pub(crate) fn fs_move_items(paths: &[String], dest_s: &str, cfg: &Config) -> String {
    let res = (|| -> Result<String, String> {
        let dest = fs_resolve_dest(dest_s, cfg)?;
        if paths.is_empty() { return Err("请先选择要移动的项目".to_string()); }
        let mut count = 0usize;
        let mut total = 0u64;
        for s in paths {
            let src = fs_resolve_existing(s, cfg)?;
            let target = fs_check_pair(&src, &dest)?;
            if fs::symlink_metadata(&target).is_ok() {
                let nm = target.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
                return Err(format!("目标已存在：{}", nm));
            }
            if fs::rename(&src, &target).is_err() {
                fs_copy_tree(&src, &target, &mut count, &mut total)?;
                let mut removed = 0usize;
                fs_remove_tree(&src, &mut removed)?;
            }
        }
        Ok(format!("{{\"ok\":true,\"moved\":{}}}", paths.len()))
    })();
    match res { Ok(j) => j, Err(e) => j_err(&e) }
}

pub(crate) fn fs_delete_items(paths: &[String], cfg: &Config) -> String {
    let res = (|| -> Result<String, String> {
        if paths.is_empty() { return Err("请先选择要删除的项目".to_string()); }
        let roots = fs_allowed_roots(cfg);
        let mut removed = 0usize;
        for s in paths {
            let p = fs_resolve_existing(s, cfg)?;
            if roots.iter().any(|r| &p == r) { return Err("不允许删除根目录".to_string()); }
            fs_remove_tree(&p, &mut removed)?;
        }
        Ok(format!("{{\"ok\":true,\"deleted\":{}}}", paths.len()))
    })();
    match res { Ok(j) => j, Err(e) => j_err(&e) }
}

pub(crate) fn fs_info_json(path_s: &str, cfg: &Config) -> String {
    let p = match fs_resolve_existing(path_s, cfg) {
        Ok(p) => p,
        Err(e) => return j_err(&e),
    };
    let md = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(_) => return j_err("无法读取文件信息"),
    };
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let parent = p.parent().map(|x| path_display(x)).unwrap_or_default();
    let is_dir = md.is_dir();
    let kind = fs_kind(&name, is_dir);
    let perm = format!("{:04o}", meta_mode(&md) & 0o7777);
    let children = if is_dir { fs::read_dir(&p).map(|r| r.count()).unwrap_or(0) } else { 0 };
    format!(
        "{{\"ok\":true,\"name\":{},\"path\":{},\"parent\":{},\"dir\":{},\"kind\":{},\"size\":{},\"perm\":{},\"uid\":{},\"gid\":{},\"ino\":{},\"nlink\":{},\"mtime\":{},\"atime\":{},\"ctime\":{},\"editable\":{},\"children\":{},\"humanSize\":{}}}",
        jstr(&name), jstr(&path_display(&p)), jstr(&parent), is_dir, jstr(kind),
        if is_dir { 0 } else { md.len() }, jstr(&perm), meta_uid(&md), meta_gid(&md), meta_ino(&md), meta_nlink(&md),
        meta_mtime(&md), meta_atime(&md), meta_ctime(&md),
        !is_dir && fs_editable(&name) && md.len() <= FS_MAX_EDIT_BYTES,
        children, jstr(&fs_human_size(md.len()))
    )
}

pub(crate) fn fs_stream_header(stream: &mut TcpStream, status: &str, ctype: &str, len: u64, extra: &str) {
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n{}\r\n",
        status, ctype, len, extra
    );
    let _ = stream.write_all(head.as_bytes());
}

pub(crate) fn fs_raw(stream: &mut TcpStream, p: &Path, query: &str, headers: &HashMap<String, String>) {
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let mut f = match fs::File::open(p) { Ok(f) => f, Err(_) => return };
    let size = match f.metadata() { Ok(m) => m.len(), Err(_) => return };
    let mut start = 0u64;
    let mut end = size.saturating_sub(1);
    let mut status = "200 OK";
    if let Some(rv) = headers.get("range") {
        if let Some(rest) = rv.strip_prefix("bytes=") {
            let spans: Vec<&str> = rest.split(',').collect();
            if let Some(first) = spans.first() {
                let parts: Vec<&str> = first.split('-').collect();
                if let Ok(s) = parts[0].trim().parse::<u64>() {
                    start = s.min(size.saturating_sub(1));
                    if parts.len() > 1 && !parts[1].trim().is_empty() {
                        if let Ok(e) = parts[1].trim().parse::<u64>() { end = e.min(size.saturating_sub(1)); }
                    }
                    if size > 0 && start <= end { status = "206 Partial Content"; }
                    else { start = 0; end = size.saturating_sub(1); }
                }
            }
        }
    }
    let len = if size == 0 { 0 } else { end - start + 1 };
    let mut extra = String::new();
    if status.starts_with("206") {
        extra.push_str(&format!("Content-Range: bytes {}-{}/{}\r\n", start, end, size));
    }
    if fs_query_get(query, "download") == "1" {
        extra.push_str(&format!("Content-Disposition: attachment; filename*=UTF-8''{}\r\n", url_encode_uri(&name)));
    }
    fs_stream_header(stream, status, fs_content_type(&name), len, &extra);
    if len == 0 { return; }
    if f.seek(SeekFrom::Start(start)).is_err() { return; }
    let mut rem = len;
    let mut buf = [0u8; 65536];
    while rem > 0 {
        let take = rem.min(buf.len() as u64) as usize;
        match f.read(&mut buf[..take]) {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() { break; }
                rem -= n as u64;
            }
            Err(_) => break,
        }
    }
}

pub(crate) const fn fs_crc32_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB88320 } else { c >> 1 };
            j += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
pub(crate) static FS_CRC_TABLE: [u32; 256] = fs_crc32_table();

pub(crate) fn fs_crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = crc;
    for &b in data { c = FS_CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8); }
    c
}

pub(crate) fn fs_dos_datetime(ts: i64) -> (u16, u16) {
    let epoch_1980 = 315532800i64;
    let days = ((ts.max(epoch_1980) - epoch_1980) / 86400) as u64;
    let rem_day = ((ts.max(epoch_1980) - epoch_1980) % 86400) as u64;
    let hours = rem_day / 3600;
    let mins = (rem_day / 60) % 60;
    let secs = rem_day % 60;
    let mut y = 1980u16;
    let mut rem = days;
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let diy = if leap { 366u64 } else { 365u64 };
        if rem >= diy { rem -= diy; y += 1; } else { break; }
    }
    let mut m = 1u16;
    for md in [31u64, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        let dim = if m == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) { 29 } else { md };
        if rem >= dim { rem -= dim; m += 1; } else { break; }
    }
    let day = (rem + 1) as u16;
    let time = ((hours << 11) | (mins << 5) | (secs / 2)) as u16;
    let date = (((y - 1980) << 9) | (m << 5) | day) as u16;
    (time, date)
}

pub(crate) fn le16(v: u16) -> [u8; 2] { [v as u8, (v >> 8) as u8] }
pub(crate) fn le32(v: u32) -> [u8; 4] { [v as u8, (v >> 8) as u8, (v >> 16) as u8, (v >> 24) as u8] }

pub(crate) struct ZipItem {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) is_dir: bool,
    pub(crate) size: u64,
    pub(crate) crc: u32,
    pub(crate) mtime: i64,
}

pub(crate) fn fs_collect_zip(p: &Path, arc: &str, out: &mut Vec<ZipItem>, count: &mut usize, total: &mut u64) -> Result<(), String> {
    if *count > FS_MAX_ZIP_FILES { return Err("打包文件数超过上限 (500)".to_string()); }
    let md = fs::metadata(p).map_err(|_| "无法读取文件或目录".to_string())?;
    if md.is_dir() {
        out.push(ZipItem { name: format!("{}/", arc), path: p.to_path_buf(), is_dir: true, size: 0, crc: 0, mtime: meta_mtime(&md) });
        let rd = fs::read_dir(p).map_err(|_| "无法读取目录".to_string())?;
        let mut kids: Vec<_> = rd.flatten().collect();
        kids.sort_by_key(|e| e.file_name());
        for e in kids {
            let nm = e.file_name().to_string_lossy().to_string();
            if nm.starts_with('.') { continue; }
            if e.file_type().map(|t| t.is_symlink()).unwrap_or(true) { continue; }
            let sub = format!("{}/{}", arc, nm);
            fs_collect_zip(&e.path(), &sub, out, count, total)?;
        }
    } else {
        let sz = md.len();
        *total = total.saturating_add(sz);
        if *total > FS_MAX_ZIP_BYTES { return Err("打包总大小超过上限 (2GB)".to_string()); }
        let mut f = fs::File::open(p).map_err(|_| "无法打开文件".to_string())?;
        let mut buf = [0u8; 65536];
        let mut crc = 0xFFFFFFFFu32;
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => crc = fs_crc32_update(crc, &buf[..n]),
                Err(_) => break,
            }
        }
        out.push(ZipItem { name: arc.to_string(), path: p.to_path_buf(), is_dir: false, size: sz, crc: crc ^ 0xFFFFFFFF, mtime: meta_mtime(&md) });
        *count += 1;
    }
    Ok(())
}

pub(crate) fn fs_send_zip(stream: &mut TcpStream, cfg: &Config, dir: &Path, items: &[String]) -> Result<(), String> {
    let mut collected: Vec<ZipItem> = Vec::new();
    let mut count = 0usize;
    let mut total = 0u64;
    if items.is_empty() {
        let rd = fs::read_dir(dir).map_err(|_| "无法读取目录".to_string())?;
        let mut kids: Vec<_> = rd.flatten().collect();
        kids.sort_by_key(|e| e.file_name());
        for e in kids {
            let nm = e.file_name().to_string_lossy().to_string();
            if nm.starts_with('.') { continue; }
            if e.file_type().map(|t| t.is_symlink()).unwrap_or(true) { continue; }
            fs_collect_zip(&e.path(), &nm, &mut collected, &mut count, &mut total)?;
        }
    } else {
        for nm in items {
            let clean = nm.trim_matches('/');
            if clean.is_empty() || clean.contains("..") { continue; }
            let p = fs_resolve(&format!("{}/{}", dir.display(), clean), cfg)?;
            if !p.starts_with(dir) { return Err("路径越界".to_string()); }
            fs_collect_zip(&p, clean, &mut collected, &mut count, &mut total)?;
        }
    }
    let mut body_len = 0u64;
    for it in &collected { body_len += 30 + it.name.len() as u64 + if it.is_dir { 0 } else { it.size }; }
    let cd_len: u64 = collected.iter().map(|it| 46 + it.name.len() as u64).sum();
    let total_len = body_len + cd_len + 22;
    let zname = dir.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "download".to_string());
    let disp = format!("Content-Disposition: attachment; filename*=UTF-8''{}.zip\r\n", url_encode_uri(&zname));
    fs_stream_header(stream, "200 OK", "application/zip", total_len, &disp);

    let mut cd: Vec<u8> = Vec::with_capacity(cd_len as usize);
    let mut offset = 0u64;
    let mut buf = [0u8; 65536];
    for it in &collected {
        let nb = it.name.as_bytes();
        let (t, d) = fs_dos_datetime(it.mtime);
        let sz32 = it.size.min(u32::MAX as u64) as u32;
        let local_off = offset;
        let mut lh = Vec::with_capacity(30 + nb.len());
        lh.extend_from_slice(&le32(0x04034b50));
        lh.extend_from_slice(&le16(20));
        lh.extend_from_slice(&le16(0x0800));
        lh.extend_from_slice(&le16(0));
        lh.extend_from_slice(&le16(t));
        lh.extend_from_slice(&le16(d));
        lh.extend_from_slice(&le32(it.crc));
        lh.extend_from_slice(&le32(sz32));
        lh.extend_from_slice(&le32(sz32));
        lh.extend_from_slice(&le16(nb.len() as u16));
        lh.extend_from_slice(&le16(0));
        lh.extend_from_slice(nb);
        if stream.write_all(&lh).is_err() { return Ok(()); }
        offset += lh.len() as u64;
        if !it.is_dir && it.size > 0 {
            let mut f = match fs::File::open(&it.path) { Ok(f) => f, Err(_) => return Ok(()) };
            let mut rem = it.size;
            while rem > 0 {
                let take = rem.min(buf.len() as u64) as usize;
                match f.read(&mut buf[..take]) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).is_err() { return Ok(()); }
                        rem -= n as u64;
                    }
                    Err(_) => return Ok(()),
                }
            }
            offset += it.size;
        }
        cd.extend_from_slice(&le32(0x02014b50));
        cd.extend_from_slice(&le16(20));
        cd.extend_from_slice(&le16(20));
        cd.extend_from_slice(&le16(0x0800));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le16(t));
        cd.extend_from_slice(&le16(d));
        cd.extend_from_slice(&le32(it.crc));
        cd.extend_from_slice(&le32(sz32));
        cd.extend_from_slice(&le32(sz32));
        cd.extend_from_slice(&le16(nb.len() as u16));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le32(if it.is_dir { 0x10 } else { 0x20 }));
        cd.extend_from_slice(&le32(local_off as u32));
        cd.extend_from_slice(nb);
    }
    if stream.write_all(&cd).is_err() { return Ok(()); }
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&le32(0x06054b50));
    eocd.extend_from_slice(&le16(0));
    eocd.extend_from_slice(&le16(0));
    eocd.extend_from_slice(&le16(collected.len() as u16));
    eocd.extend_from_slice(&le16(collected.len() as u16));
    eocd.extend_from_slice(&le32(cd.len() as u32));
    eocd.extend_from_slice(&le32(body_len as u32));
    eocd.extend_from_slice(&le16(0));
    let _ = stream.write_all(&eocd);
    Ok(())
}

pub(crate) fn handle_fs_api(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
    content_length: u64,
    reader: &mut BufReader<TcpStream>,
    cfg: &Config,
    headers: &HashMap<String, String>,
) {
    match (method, path) {
        ("POST", "/api/fs/upload") => {
            fs_handle_upload(stream, query, content_length, reader, cfg);
        }
        ("GET", "/api/fs/info") => {
            api_json(stream, "200 OK", &fs_info_json(&fs_query_get(query, "path"), cfg));
        }
        ("GET", "/api/fs/roots") => {
            api_json(stream, "200 OK", &fs_roots_json(cfg));
        }
        ("GET", "/api/fs/list") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => {
                    let sort = fs_query_get(query, "sort");
                    let order = fs_query_get(query, "dir");
                    let folders = fs_query_get(query, "folders");
                    let filter = fs_query_get(query, "filter");
                    let hide_dot = fs_query_get(query, "dot") != "1";
                    api_json(stream, "200 OK", &fs_list_json(&p, &sort, &order, &folders, &filter, hide_dot));
                }
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/tree") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => api_json(stream, "200 OK", &fs_tree_json(&p)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/search") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => {
                    let q = fs_query_get(query, "q");
                    let lim = fs_query_get(query, "limit").parse::<usize>().unwrap_or(200).min(500);
                    api_json(stream, "200 OK", &fs_search_json(&p, &q, lim));
                }
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/preview") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => {
                    let max = fs_query_get(query, "max").parse::<usize>().unwrap_or(262144);
                    api_json(stream, "200 OK", &fs_preview_json(&p, max));
                }
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/raw") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => fs_raw(stream, &p, query, headers),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/edit") => {
            api_json(stream, "200 OK", &fs_edit_json(&fs_query_get(query, "path"), cfg));
        }
        ("POST", "/api/fs/save") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("invalid json")); return; }
            };
            let p = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
            let text = v.get("text").and_then(|x| x.as_str()).unwrap_or("");
            api_json(stream, "200 OK", &fs_save_text(p, text, cfg));
        }
        ("POST", "/api/fs/new") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("invalid json")); return; }
            };
            let dir = v.get("dir").and_then(|x| x.as_str()).unwrap_or("");
            let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("");
            let kind = v.get("type").and_then(|x| x.as_str()).unwrap_or("file");
            if kind == "dir" {
                api_json(stream, "200 OK", &fs_create_dir(dir, name, cfg));
            } else {
                let text = v.get("text").and_then(|x| x.as_str()).unwrap_or("");
                api_json(stream, "200 OK", &fs_create_text(dir, name, text, cfg));
            }
        }
        ("POST", "/api/fs/rename") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("invalid json")); return; }
            };
            let p = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
            let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("");
            api_json(stream, "200 OK", &fs_rename_item(p, name, cfg));
        }
        ("POST", "/api/fs/delete") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("invalid json")); return; }
            };
            let paths: Vec<String> = v.get("paths").and_then(|x| x.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            api_json(stream, "200 OK", &fs_delete_items(&paths, cfg));
        }
        ("POST", "/api/fs/copy") | ("POST", "/api/fs/move") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("invalid json")); return; }
            };
            let dest = v.get("dest").and_then(|x| x.as_str()).unwrap_or("");
            let paths: Vec<String> = v.get("paths").and_then(|x| x.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            if path == "/api/fs/copy" {
                let overwrite = v.get("overwrite").and_then(|x| x.as_bool()).unwrap_or(false);
                api_json(stream, "200 OK", &fs_copy_items(&paths, dest, overwrite, cfg));
            } else {
                api_json(stream, "200 OK", &fs_move_items(&paths, dest, cfg));
            }
        }
        ("POST", "/api/fs/zip") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("invalid json")); return; }
            };
            let dir_s = v.get("dir").and_then(|x| x.as_str()).unwrap_or("");
            let dir = match fs_resolve(dir_s, cfg) {
                Ok(p) => p,
                Err(e) => { api_json(stream, "400 Bad Request", &j_err(&e)); return; }
            };
            if !dir.is_dir() { api_json(stream, "400 Bad Request", &j_err("不是目录")); return; }
            let items: Vec<String> = v.get("items").and_then(|x| x.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            if let Err(e) = fs_send_zip(stream, cfg, &dir, &items) {
                api_json(stream, "400 Bad Request", &j_err(&e));
            }
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}
