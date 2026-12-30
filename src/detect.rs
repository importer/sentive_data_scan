use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;

use anyhow::{Context, Result};
use zip::ZipArchive;

use crate::config::Config;
use crate::model::Finding;
use crate::rules::RuleSet;
use crate::util::sha256_hex;

/// Office 压缩包解压后的总字节上限。
///
/// 原来是 256 MiB，配合“大文件锁只看压缩后大小”会让一个 8 MiB 的 docx
/// 膨胀到数百 MiB；多个扫描线程同时处理即可 OOM。这里压到 64 MiB，
/// 同时 `scan.rs` 会把 Office 文件也纳入大文件串行路径。
const MAX_OFFICE_UNCOMPRESSED: u64 = 64 * 1024 * 1024;

/// 抽取出的纯文本上限（字节）。超过后停止追加，避免 `text` 无界增长。
const MAX_OFFICE_TEXT_BYTES: usize = 32 * 1024 * 1024;

/// 单个 zip 条目一次性读取的上限；超过部分直接丢弃。
const MAX_OFFICE_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

pub struct Detector {
    rules: RuleSet,
    max_file_size: u64,
    office_documents: bool,
    chunk_bytes: usize,
    context_chars: usize,
    store_raw: bool,
}

pub struct Extracted {
    pub text: String,
    pub content_hash: String,
    pub kind: &'static str,
}

pub enum ExtractOutcome {
    Content(Extracted),
    Skip(&'static str),
}

impl Detector {
    pub fn new(rules: RuleSet, config: &Config) -> Self {
        Self {
            rules,
            max_file_size: config.max_file_size_bytes(),
            office_documents: config.scan.office_documents,
            chunk_bytes: config.scan.chunk_kb.saturating_mul(1024),
            context_chars: config.scan.context_chars,
            store_raw: config.storage.store_raw_match
                || (config.syslog.enabled && config.syslog.send_raw),
        }
    }

    pub fn extract_file(&self, path: &Path) -> Result<ExtractOutcome> {
        let metadata =
            fs::metadata(path).with_context(|| format!("无法读取文件信息 {}", path.display()))?;
        if !metadata.is_file() {
            return Ok(ExtractOutcome::Skip("不是普通文件"));
        }
        if metadata.len() > self.max_file_size {
            return Ok(ExtractOutcome::Skip("超过大小上限"));
        }

        let extension = file_extension(path);
        if is_office_extension(&extension) {
            if !self.office_documents {
                return Ok(ExtractOutcome::Skip("Office 抽取已关闭"));
            }
            return self.extract_office(path, &extension);
        }
        if extension == "pdf" {
            if !self.office_documents {
                return Ok(ExtractOutcome::Skip("文档抽取已关闭"));
            }
            return self.extract_pdf(path);
        }
        if matches!(extension.as_str(), "doc" | "xls" | "ppt") {
            return Ok(ExtractOutcome::Skip("旧版 Office 格式暂不支持"));
        }

        let bytes = fs::read(path).with_context(|| format!("无法读取文件 {}", path.display()))?;
        if bytes.is_empty() {
            return Ok(ExtractOutcome::Skip("空文件"));
        }
        if looks_binary(&bytes) {
            return Ok(ExtractOutcome::Skip("二进制文件"));
        }
        let Some(text) = decode_text(&bytes) else {
            return Ok(ExtractOutcome::Skip("无法识别文本编码"));
        };
        if looks_like_garbage(&text) {
            return Ok(ExtractOutcome::Skip("疑似二进制内容"));
        }
        Ok(ExtractOutcome::Content(Extracted {
            text,
            content_hash: sha256_hex(&bytes),
            kind: "text",
        }))
    }

    pub fn detect(&self, text: &str, path: &Path) -> Vec<Finding> {
        self.rules.scan(
            text,
            path,
            self.chunk_bytes,
            self.context_chars,
            self.store_raw,
        )
    }

    fn extract_pdf(&self, path: &Path) -> Result<ExtractOutcome> {
        let bytes =
            fs::read(path).with_context(|| format!("无法读取 PDF 文件 {}", path.display()))?;
        let content_hash = sha256_hex(&bytes);
        let mut text = if has_unsupported_pdf_cmap(&bytes) {
            tracing::debug!(path = %path.display(), "PDF 包含 pdf-extract 不支持的 CJK 编码，直接走兜底抽取");
            safe_pdf_fallback(&bytes)
        } else {
            match catch_unwind_silent(|| pdf_extract::extract_text_from_mem(&bytes)) {
                Ok(Ok(text)) if !text.trim().is_empty() => text,
                Ok(Ok(_)) => safe_pdf_fallback(&bytes),
                Ok(Err(error)) => {
                    tracing::debug!(path = %path.display(), error = %error, "pdf-extract 解析失败，尝试兜底抽取");
                    safe_pdf_fallback(&bytes)
                }
                Err(_) => {
                    tracing::debug!(path = %path.display(), "pdf-extract 遇到不支持的编码，切换兜底抽取");
                    safe_pdf_fallback(&bytes)
                }
            }
        };
        if text.len() > MAX_OFFICE_TEXT_BYTES {
            let cut = crate::util::floor_char_boundary(&text, MAX_OFFICE_TEXT_BYTES);
            text.truncate(cut);
        }
        if text.trim().is_empty() {
            return Ok(ExtractOutcome::Skip("PDF 无可提取文本（可能是扫描图片）"));
        }
        Ok(ExtractOutcome::Content(Extracted {
            text,
            content_hash,
            kind: "pdf",
        }))
    }

    fn extract_office(&self, path: &Path, extension: &str) -> Result<ExtractOutcome> {
        let bytes =
            fs::read(path).with_context(|| format!("无法读取 Office 文件 {}", path.display()))?;
        let content_hash = sha256_hex(&bytes);
        if matches!(extension, "xlsx" | "et") {
            let text = extract_xlsx_text(&bytes)
                .map_err(|error| {
                    anyhow::anyhow!(
                        "解析 Excel 失败，文件：{}，具体原因：{:#}",
                        path.display(),
                        error
                    )
                })?;
        
            if text.trim().is_empty() {
                return Ok(ExtractOutcome::Skip("Excel 工作簿中没有可提取文本"));
            }
        
            return Ok(ExtractOutcome::Content(Extracted {
                text,
                content_hash,
                kind: "office",
            }));
        }
        // XLSX/ET 必须按工作表单元格解析，不能把 XML 标签剥掉后直接拼接。
        // 否则日期序列号、样式编号、行列编号等结构数据会进入手机号正则。
        if matches!(extension, "xlsx" | "et") {
            let text = extract_xlsx_text(&bytes)
                .with_context(|| {format!("解析 Excel 单元格失败 {}", path.display())})?;
            if text.trim().is_empty() {
                return Ok(ExtractOutcome::Skip("Excel 工作簿中没有可提取文本"));
            }
            return Ok(ExtractOutcome::Content(Extracted {
                text,
                content_hash,
                kind: "office",
            }));
        }

        let cursor = Cursor::new(bytes);
        let mut archive = ZipArchive::new(cursor)
            .with_context(|| format!("无法解析 Office 容器 {}", path.display()))?;
        let mut text = String::new();
        let mut total = 0u64;

        for index in 0..archive.len() {
            if text.len() >= MAX_OFFICE_TEXT_BYTES {
                break;
            }
            let mut entry = archive
                .by_index(index)
                .with_context(|| format!("无法读取 Office 内部条目 {}", path.display()))?;
            if !entry.is_file() {
                continue;
            }
            let name = entry.name().to_string();
            if !is_office_content(&name, extension) {
                continue;
            }
            // `entry.size()` 来自压缩包头，完全由文件内容控制，只能当“上限提示”
            // 用；真正的读取量必须被 remaining 夹住。
            let size = entry.size();
            if total.saturating_add(size) > MAX_OFFICE_UNCOMPRESSED {
                return Ok(ExtractOutcome::Skip("Office 解压体积超过上限"));
            }
            let remaining = MAX_OFFICE_UNCOMPRESSED
                .saturating_sub(total)
                .min(MAX_OFFICE_ENTRY_BYTES);
            // 预分配用“实际将被读取的量”，而不是压缩包头声明的大小。
            let mut data = Vec::with_capacity(size.min(remaining).min(8 * 1024 * 1024) as usize);
            entry
                .by_ref()
                .take(remaining)
                .read_to_end(&mut data)
                .with_context(|| format!("读取 Office 条目失败 {}", name))?;
            total += data.len() as u64;
            let xml = String::from_utf8_lossy(&data);
            strip_xml(&xml, &mut text);
            if !text.ends_with('\n') {
                text.push('\n');
            }
        }
        if text.len() > MAX_OFFICE_TEXT_BYTES {
            let cut = crate::util::floor_char_boundary(&text, MAX_OFFICE_TEXT_BYTES);
            text.truncate(cut);
        }

        if text.trim().is_empty() {
            return Ok(ExtractOutcome::Skip("Office 文档中没有可提取文本"));
        }
        Ok(ExtractOutcome::Content(Extracted {
            text,
            content_hash,
            kind: "office",
        }))
    }
}


/// 按 XLSX 单元格结构提取文本。
///
/// 关键原则：
/// 1. 只读取 sharedStrings 和 worksheet 中的单元格值，不扫描 XML 属性/样式/行列元数据。
/// 2. 每个单元格以换行分隔，绝不把相邻单元格数字拼成手机号。
/// 3. 日期格式单元格不扫描底层 Excel 浮点序列号。
/// 4. 数值单元格只扫描整数；带小数的普通数值不作为手机号候选。
/// 5. 文本单元格仍完整扫描，保留文本格式存储的手机号/身份证/银行卡。
fn extract_xlsx_text(bytes: &[u8]) -> Result<String> {
    let cursor = Cursor::new(bytes.to_vec());
    let mut archive = ZipArchive::new(cursor).context("无法打开 XLSX ZIP 容器")?;

    let shared_strings = read_zip_xml(&mut archive, "xl/sharedStrings.xml")?
        .map(|xml| parse_shared_strings(&xml))
        .unwrap_or_default();

    let date_styles = read_zip_xml(&mut archive, "xl/styles.xml")?
        .map(|xml| parse_date_styles(&xml))
        .unwrap_or_default();

    let mut sheet_names: Vec<String> = (0..archive.len())
        .filter_map(|i| archive.by_index(i).ok().map(|e| e.name().to_string()))
        .filter(|name| {
            name.starts_with("xl/worksheets/sheet")
                && name.ends_with(".xml")
                && !name.contains("/_rels/")
        })
        .collect();
    sheet_names.sort();

    let mut out = String::new();
    let mut total = 0u64;

    for sheet_name in sheet_names {
        if out.len() >= MAX_OFFICE_TEXT_BYTES {
            break;
        }
        let Some(xml) = read_zip_xml(&mut archive, &sheet_name)? else {
            continue;
        };

        // 工作表标题只作上下文分隔，不会与单元格内容粘连。
        out.push_str("\n[工作表] ");
        out.push_str(&sheet_name);
        out.push('\n');

        let cell_re = regex::Regex::new(
            r#"(?s)<c\b(?P<attrs>[^>]*?)(?:/>|>(?P<body>.*?)</c\s*>)"#
        )?;
        let v_re = regex::Regex::new(r#"(?s)<v(?:\s[^>]*)?>(.*?)</v\s*>"#)?;
        let t_re = regex::Regex::new(r#"(?s)<t(?:\s[^>]*)?>(.*?)</t\s*>"#)?;
        let f_re = regex::Regex::new(r#"(?s)<f(?:\s[^>]*)?>(.*?)</f\s*>"#)?;

        for cell in cell_re.captures_iter(&xml) {
            if out.len() >= MAX_OFFICE_TEXT_BYTES {
                break;
            }
            let attrs = cell.name("attrs").map(|m| m.as_str()).unwrap_or("");
            let body = cell.name("body").map(|m| m.as_str()).unwrap_or("");

            let attr_map = parse_xml_attributes(attrs);
            let cell_type = attr_map.get("t").map(String::as_str).unwrap_or("");
            let style_index = attr_map
                .get("s")
                .and_then(|s| s.parse::<usize>().ok());

            // Excel 日期/时间单元格的 <v> 是序列号（如 45796.139...），不是用户输入的号码。
            if !matches!(cell_type, "s" | "inlineStr" | "str")
                && style_index.map(|i| date_styles.contains(&i)).unwrap_or(false)
            {
                continue;
            }

            let value = match cell_type {
                "s" => {
                    let index = v_re
                        .captures(body)
                        .and_then(|c| c.get(1))
                        .and_then(|m| m.as_str().trim().parse::<usize>().ok());
                    index.and_then(|i| shared_strings.get(i).cloned())
                }
                "inlineStr" => {
                    let mut value = String::new();
                    for t in t_re.captures_iter(body) {
                        if let Some(m) = t.get(1) {
                            value.push_str(&decode_xml_text(m.as_str()));
                        }
                    }
                    if value.is_empty() { None } else { Some(value) }
                }
                "str" => v_re
                    .captures(body)
                    .and_then(|c| c.get(1))
                    .map(|m| decode_xml_text(m.as_str())),
                "b" | "e" => None,
                _ => {
                    let raw = v_re
                        .captures(body)
                        .and_then(|c| c.get(1))
                        .map(|m| m.as_str().trim());
                    raw.and_then(normalize_excel_numeric)
                }
            };

            if let Some(value) = value {
                if !value.trim().is_empty() {
                    out.push_str(&value);
                    // 单元格边界必须保留，不能跨单元格拼接数字。
                    out.push('\n');
                    total = total.saturating_add(value.len() as u64);
                }
            }

            // 公式文本本身不作为敏感数据；<v> 中的缓存计算结果已按单元格类型读取。
            let _has_formula = f_re.is_match(body);
            if total > MAX_OFFICE_UNCOMPRESSED {
                return Err(anyhow::anyhow!("Excel 可提取内容超过上限"));
            }
        }
    }

    if out.len() > MAX_OFFICE_TEXT_BYTES {
        let cut = crate::util::floor_char_boundary(&out, MAX_OFFICE_TEXT_BYTES);
        out.truncate(cut);
    }
    Ok(out)
}

/// 读取 ZIP 内的单个 XML 条目，严格限制单条目读取量。
fn read_zip_xml<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    name: &str,
) -> Result<Option<String>> {
    let Ok(mut entry) = archive.by_name(name) else {
        return Ok(None);
    };
    if !entry.is_file() {
        return Ok(None);
    }
    let size = entry.size();
    if size > MAX_OFFICE_ENTRY_BYTES {
        return Err(anyhow::anyhow!("Excel 内部条目超过大小上限: {}", name));
    }
    let mut data = Vec::with_capacity(size.min(8 * 1024 * 1024) as usize);
    entry
        .by_ref()
        .take(MAX_OFFICE_ENTRY_BYTES)
        .read_to_end(&mut data)
        .with_context(|| format!("读取 Excel 内部 XML 条目失败: {}", name))?;
    Ok(Some(String::from_utf8_lossy(&data).into_owned()))
}

fn parse_xml_attributes(input: &str) -> std::collections::HashMap<String, String> {
    let Ok(re) = regex::Regex::new(r#"([A-Za-z_:][A-Za-z0-9_.:-]*)\s*=\s*"([^"]*)""#) else {
        return std::collections::HashMap::new();
    };
    re.captures_iter(input)
        .filter_map(|c| Some((c.get(1)?.as_str().to_string(), c.get(2)?.as_str().to_string())))
        .collect()
}

fn parse_shared_strings(xml: &str) -> Vec<String> {
    let Ok(si_re) = regex::Regex::new(r#"(?s)<si(?:\s[^>]*)?>(.*?)</si\s*>"#) else {
        return Vec::new();
    };
    let Ok(t_re) = regex::Regex::new(r#"(?s)<t(?:\s[^>]*)?>(.*?)</t\s*>"#) else {
        return Vec::new();
    };
    si_re
        .captures_iter(xml)
        .map(|si| {
            let body = si.get(1).map(|m| m.as_str()).unwrap_or("");
            let mut value = String::new();
            for t in t_re.captures_iter(body) {
                if let Some(m) = t.get(1) {
                    value.push_str(&decode_xml_text(m.as_str()));
                }
            }
            value
        })
        .collect()
}

/// 返回 cellXfs 中使用日期/时间格式的 style 索引。
fn parse_date_styles(xml: &str) -> std::collections::HashSet<usize> {
    let mut custom_date_ids = std::collections::HashSet::new();

    if let Ok(num_fmt_re) =
        regex::Regex::new(r#"(?s)<numFmt\b([^>]*)/?>"#)
    {
        for cap in num_fmt_re.captures_iter(xml) {
            let attrs = parse_xml_attributes(cap.get(1).map(|m| m.as_str()).unwrap_or(""));
            if let (Some(id), Some(code)) = (attrs.get("numFmtId"), attrs.get("formatCode")) {
                if is_date_format_code(code) {
                    if let Ok(id) = id.parse::<u32>() {
                        custom_date_ids.insert(id);
                    }
                }
            }
        }
    }

    let built_in_date_ids: std::collections::HashSet<u32> =
        (14u32..=22u32).chain(45u32..=47u32).collect();

    let Ok(xfs_re) = regex::Regex::new(r#"(?s)<cellXfs\b[^>]*>(.*?)</cellXfs\s*>"#) else {
        return std::collections::HashSet::new();
    };
    let Ok(xf_re) = regex::Regex::new(r#"<xf\b([^>]*)/?>"#) else {
        return std::collections::HashSet::new();
    };

    let Some(xfs) = xfs_re.captures(xml).and_then(|c| c.get(1)) else {
        return std::collections::HashSet::new();
    };

    let mut dates = std::collections::HashSet::new();
    for (index, xf) in xf_re.captures_iter(xfs.as_str()).enumerate() {
        let attrs = parse_xml_attributes(xf.get(1).map(|m| m.as_str()).unwrap_or(""));
        let num_fmt_id = attrs
            .get("numFmtId")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        if built_in_date_ids.contains(&num_fmt_id) || custom_date_ids.contains(&num_fmt_id) {
            dates.insert(index);
        }
    }
    dates
}

fn is_date_format_code(code: &str) -> bool {
    // 去掉引号内的文字和转义字符，避免把 "days" 等字面量误判为日期格式。
    let mut cleaned = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    for ch in code.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quote = !in_quote;
            continue;
        }
        if !in_quote {
            cleaned.push(ch.to_ascii_lowercase());
        }
    }
    cleaned.contains('y')
        || cleaned.contains('d')
        || cleaned.contains('h')
        || cleaned.contains('s')
        || (cleaned.contains('m') && (cleaned.contains('/') || cleaned.contains(':') || cleaned.contains('-')))
}

/// 数值单元格归一化：保留整数型号码，丢弃小数数值，避免日期时间序列号的小数部分命中手机号。
fn normalize_excel_numeric(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    if let Ok(value) = raw.parse::<f64>() {
        if !value.is_finite() {
            return None;
        }
        if value.fract().abs() > f64::EPSILON {
            return None;
        }
        // 以 13912345678.0 等形式存储的整数手机号仍然保留。
        if value.abs() <= 9_007_199_254_740_991.0 {
            return Some(format!("{:.0}", value));
        }
    }
    // 不能解析为浮点数时不把原始 XML 数值片段送入敏感信息规则。
    None
}

fn decode_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input.as_bytes()[i] == b'&' {
            if let Some(end) = input[i..].find(';') {
                if end <= 12 {
                    let entity = &input[i..i + end + 1];
                    if let Some(ch) = decode_entity(entity) {
                        out.push(ch);
                        i += end + 1;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub fn file_extension(path: &Path) -> String {
    path.extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

pub fn is_office_extension(extension: &str) -> bool {
    matches!(extension, "docx" | "xlsx" | "pptx" | "wps" | "et" | "dps")
}

fn is_office_content(name: &str, extension: &str) -> bool {
    match extension {
        "docx" | "wps" => {
            name == "word/document.xml"
                || name.starts_with("word/header")
                || name.starts_with("word/footer")
                || name.starts_with("word/footnotes")
                || name.starts_with("word/endnotes")
        }
        "xlsx" | "et" => name == "xl/sharedStrings.xml" || name.starts_with("xl/worksheets/sheet"),
        "pptx" | "dps" => name.starts_with("ppt/slides/slide"),
        _ => false,
    }
}

fn has_unsupported_pdf_cmap(bytes: &[u8]) -> bool {
    const UNSUPPORTED_CMAPS: &[&[u8]] = &[
        b"GBK-EUC-H",
        b"GBK-EUC-V",
        b"UniGB-UCS2-H",
        b"UniGB-UCS2-V",
        b"UniGB-UTF16-H",
        b"GBpc-EUC-H",
        b"GB-EUC-H",
        b"B5pc-H",
        b"B5pc-V",
        b"ETen-B5-H",
        b"ETen-B5-V",
        b"UniCNS-UCS2-H",
        b"UniCNS-UTF16-H",
        b"UniJIS-UCS2-H",
        b"UniKS-UCS2-H",
        b"KSC-EUC-H",
    ];
    UNSUPPORTED_CMAPS
        .iter()
        .any(|pat| bytes.windows(pat.len()).any(|w| w == *pat))
}

fn catch_unwind_silent<F, R>(f: F) -> std::thread::Result<R>
where
    F: FnOnce() -> R + std::panic::UnwindSafe,
{
    use std::cell::Cell;
    use std::sync::Once;

    thread_local! {
        static SUPPRESS_PANIC_PRINT: Cell<bool> = const { Cell::new(false) };
    }
    static INIT_HOOK: Once = Once::new();
    INIT_HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let suppressed = SUPPRESS_PANIC_PRINT.with(|flag| flag.get());
            if !suppressed {
                prev(info);
            }
        }));
    });

    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            SUPPRESS_PANIC_PRINT.with(|flag| flag.set(false));
        }
    }

    SUPPRESS_PANIC_PRINT.with(|flag| flag.set(true));
    let _guard = Guard;
    std::panic::catch_unwind(f)
}

fn safe_pdf_fallback(bytes: &[u8]) -> String {
    match catch_unwind_silent(|| extract_pdf_fallback(bytes)) {
        Ok(text) => text,
        Err(_) => {
            tracing::debug!("PDF 兜底解析触发内部 panic，已跳过该文件");
            String::new()
        }
    }
}

/// 当 `pdf-extract` 遇到不支持的 CMap 编码（如 B5pc-H/GBK-EUC-H）时，
/// 用 `lopdf` 直接读取各页面解压后的内容流并提取括号/十六进制文本操作符。
fn extract_pdf_fallback(bytes: &[u8]) -> String {
    let Ok(doc) = lopdf::Document::load_mem(bytes) else {
        return String::new();
    };
    let mut out = String::new();
    for page_id in doc.page_iter() {
        let Ok(content) = doc.get_page_content(page_id) else {
            continue;
        };
        let Ok(decoded) = lopdf::content::Content::decode(&content) else {
            continue;
        };
        for op in decoded.operations {
            match op.operator.as_str() {
                "Tj" | "'" | "\"" => {
                    for operand in op.operands {
                        if let Ok(raw) = operand.as_str() {
                            push_pdf_bytes(&mut out, raw);
                        }
                    }
                }
                "TJ" => {
                    for operand in op.operands {
                        if let Ok(arr) = operand.as_array() {
                            for item in arr {
                                if let Ok(raw) = item.as_str() {
                                    push_pdf_bytes(&mut out, raw);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        out.push('\n');
        if out.len() > MAX_OFFICE_TEXT_BYTES {
            break;
        }
    }
    out
}

fn push_pdf_bytes(out: &mut String, raw: &[u8]) {
    if raw.is_empty() {
        return;
    }
    if raw.starts_with(&[0xFE, 0xFF]) && raw.len() >= 4 {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        out.push_str(&String::from_utf16_lossy(&units));
        out.push(' ');
        return;
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        out.push_str(s);
        out.push(' ');
        return;
    }
    let (decoded, _, _) = encoding_rs::BIG5.decode(raw);
    if !decoded.contains('\u{FFFD}') {
        out.push_str(&decoded);
        out.push(' ');
    } else {
        let (gbk, _, _) = encoding_rs::GB18030.decode(raw);
        out.push_str(&gbk);
        out.push(' ');
    }
}

/// 从旧版 WPS（OLE2 复合文档）中抽取连续可读文本（UTF-16LE 与 ASCII/UTF-8）。
fn extract_ole2_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    // 1. 提取 UTF-16LE 可读段（至少 4 个连续字符，覆盖中文与英文正文）
    let mut utf16_run: Vec<u16> = Vec::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let unit = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        let ch = char::from_u32(unit as u32);
        let readable = matches!(
            ch,
            Some(c) if (c.is_ascii_graphic() || c == ' ' || ('\u{4E00}'..='\u{9FFF}').contains(&c) || ('\u{3000}'..='\u{303F}').contains(&c) || ('\u{FF00}'..='\u{FFEF}').contains(&c))
        );
        if readable {
            utf16_run.push(unit);
            i += 2;
        } else {
            if utf16_run.len() >= 4 {
                out.push_str(&String::from_utf16_lossy(&utf16_run));
                out.push('\n');
            }
            utf16_run.clear();
            i += 2;
        }
    }
    if utf16_run.len() >= 4 {
        out.push_str(&String::from_utf16_lossy(&utf16_run));
        out.push('\n');
    }

    // 2. 提取单字节 ASCII 可读段（至少 6 个连续字符，兜底数字/邮箱/密钥）
    let mut ascii_run: Vec<u8> = Vec::new();
    for &b in bytes {
        if b.is_ascii_graphic() || b == b' ' {
            ascii_run.push(b);
        } else {
            if ascii_run.len() >= 6 {
                out.push_str(&String::from_utf8_lossy(&ascii_run));
                out.push('\n');
            }
            ascii_run.clear();
        }
    }
    if ascii_run.len() >= 6 {
        out.push_str(&String::from_utf8_lossy(&ascii_run));
        out.push('\n');
    }

    if out.len() > MAX_OFFICE_TEXT_BYTES {
        let cut = crate::util::floor_char_boundary(&out, MAX_OFFICE_TEXT_BYTES);
        out.truncate(cut);
    }
    out
}

pub fn looks_binary(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return false;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.is_empty() {
        return false;
    }
    if sample.contains(&0) {
        return true;
    }
    let control = sample
        .iter()
        .filter(|byte| **byte < 0x09 || (**byte > 0x0d && **byte < 0x20))
        .count();
    control * 100 / sample.len() > 10
}

pub fn looks_like_garbage(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    let sample: String = text.chars().take(4096).collect();
    let control = sample
        .chars()
        .filter(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        .count();
    control * 100 / sample.chars().count().max(1) > 10
}

pub fn decode_text(bytes: &[u8]) -> Option<String> {
    if let Some((encoding, bom_length)) = encoding_rs::Encoding::for_bom(bytes) {
        let (decoded, _, _) = encoding.decode(&bytes[bom_length..]);
        return Some(decoded.into_owned());
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Some(text.to_string());
    }

    let mut detector = chardetng::EncodingDetector::new();
    detector.feed(bytes, true);
    let encoding = detector.guess(None, true);
    let (decoded, _, had_errors) = encoding.decode(bytes);
    if had_errors {
        let replacement = decoded.chars().filter(|ch| *ch == '\u{FFFD}').count();
        if replacement > decoded.chars().count() / 20 {
            return None;
        }
    }
    Some(decoded.into_owned())
}

/// Strip XML tags while keeping human-visible text and paragraph breaks.
fn strip_xml(xml: &str, out: &mut String) {
    let bytes = xml.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'<' => {
                let Some(relative_end) = xml[index..].find('>') else {
                    break;
                };
                let end = index + relative_end;
                let tag = &xml[index + 1..end];
                let tag_lower = tag.to_ascii_lowercase();
                if tag_lower.starts_with("/w:p")
                    || tag_lower.starts_with("/a:p")
                    || tag_lower.starts_with("/text:p")
                    || tag_lower.starts_with("/w:tr")
                {
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                } else if tag_lower.starts_with("w:tab")
                    || tag_lower.starts_with("w:br")
                    || tag_lower.starts_with("a:br")
                    || !(out.ends_with(' ') || out.ends_with('\n') || out.ends_with('\t'))
                {
                    out.push(' ');
                }
                index = end + 1;
            }
            b'&' => {
                if let Some(relative_end) = xml[index..].find(';') {
                    if relative_end <= 12 {
                        let entity = &xml[index..index + relative_end + 1];
                        if let Some(ch) = decode_entity(entity) {
                            out.push(ch);
                            index += relative_end + 1;
                            continue;
                        }
                    }
                }
                out.push('&');
                index += 1;
            }
            byte if byte.is_ascii() => {
                out.push(byte as char);
                index += 1;
            }
            _ => {
                if let Some(ch) = xml[index..].chars().next() {
                    out.push(ch);
                    index += ch.len_utf8();
                } else {
                    break;
                }
            }
        }
    }
    if out.len() > 256 * 1024 * 1024 {
        let cut = crate::util::floor_char_boundary(out, 256 * 1024 * 1024);
        out.truncate(cut);
    }
}

fn decode_entity(entity: &str) -> Option<char> {
    match entity {
        "&amp;" => Some('&'),
        "&lt;" => Some('<'),
        "&gt;" => Some('>'),
        "&quot;" => Some('"'),
        "&apos;" => Some('\''),
        "&nbsp;" => Some(' '),
        _ if entity.starts_with("&#x") || entity.starts_with("&#X") => {
            u32::from_str_radix(&entity[3..entity.len() - 1], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if entity.starts_with("&#") => entity[2..entity.len() - 1]
            .parse::<u32>()
            .ok()
            .and_then(char::from_u32),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_sniff() {
        assert!(looks_binary(&[0, 1, 2, 3, 4]));
        assert!(!looks_binary("普通文本\n第二行".as_bytes()));
        assert!(!looks_binary(&[0xFF, 0xFE, b'h', 0, b'i', 0]));
    }

    #[test]
    fn decode_utf8_and_bom() {
        assert_eq!(decode_text("密码abc".as_bytes()).unwrap(), "密码abc");
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in "身份证".encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(decode_text(&utf16).unwrap(), "身份证");
    }

    #[test]
    fn xml_text_extraction() {
        let xml = r#"<w:document><w:body><w:p><w:r><w:t>身份证：</w:t></w:r><w:r><w:t>11010519491231002X</w:t></w:r></w:p></w:body></w:document>"#;
        let mut out = String::new();
        strip_xml(xml, &mut out);
        assert!(out.contains("身份证："));
        assert!(out.contains("11010519491231002X"));
    }

    #[test]
    fn office_extension_check() {
        assert!(is_office_extension("docx"));
        assert!(is_office_extension("wps"));
        assert!(is_office_extension("et"));
        assert!(is_office_extension("dps"));
        assert!(!is_office_extension("doc"));
        assert!(is_office_content("word/document.xml", "docx"));
        assert!(is_office_content("word/document.xml", "wps"));
        assert!(!is_office_content("word/styles.xml", "docx"));
    }

    #[test]
    fn excel_numeric_date_fraction_is_not_scanned_as_phone() {
        assert_eq!(normalize_excel_numeric("45796.1391234564073"), None);
        assert_eq!(normalize_excel_numeric("45796.9168171296"), None);
    }

    #[test]
    fn excel_integer_phone_is_preserved() {
        assert_eq!(normalize_excel_numeric("13912345678"), Some("13912345678".to_string()));
        assert_eq!(normalize_excel_numeric("13912345678.0"), Some("13912345678".to_string()));
    }

    #[test]
    fn excel_date_format_codes_are_detected() {
        assert!(is_date_format_code("yyyy-mm-dd"));
        assert!(is_date_format_code("m/d/yy h:mm"));
        assert!(is_date_format_code("hh:mm:ss"));
        assert!(!is_date_format_code("#,##0.00"));
    }

    #[test]
    fn excel_shared_strings_keep_rich_text_runs() {
        let xml = r#"<sst><si><r><t>手机号：</t></r><r><t>13912345678</t></r></si><si><t>普通文本</t></si></sst>"#;
        let values = parse_shared_strings(xml);
        assert_eq!(values[0], "手机号：13912345678");
        assert_eq!(values[1], "普通文本");
    }

    #[test]
    fn excel_xml_entities_are_decoded() {
        assert_eq!(decode_xml_text("A&amp;B&#x4E2D;&#25991;"), "A&B中文");
    }

    #[test]
    fn ole2_text_extraction_finds_utf16_and_ascii() {
        let mut raw = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0x00, 0x00];
        for unit in "身份证 11010519491231002X".encode_utf16() {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
        raw.extend_from_slice(&[0x00, 0x00]);
        let extracted = extract_ole2_text(&raw);
        assert!(extracted.contains("11010519491231002X"));
    }
}
