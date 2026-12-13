use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use oxc_allocator::Allocator;
use oxc_codegen::{Codegen, CodegenOptions};
use oxc_minifier::{
    CompressOptions, CompressOptionsKeepNames, MangleOptions, MangleOptionsKeepNames, Minifier,
    MinifierOptions,
};
use oxc_parser::Parser;
use oxc_span::SourceType;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

fn etag(bytes: &[u8]) -> String {
    let hash = bytes.iter().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    });
    format!("\"{:x}-{:x}\"", bytes.len(), hash)
}

fn pack(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut writer = GzEncoder::new(Vec::new(), Compression::best());
    writer.write_all(bytes)?;
    let standard = writer.finish()?;

    // Дополнительные проходы выполняются при сборке, формат ответа остаётся gzip.
    let options = zopfli::Options {
        iteration_count: NonZeroU64::new(5).unwrap(),
        iterations_without_improvement: NonZeroU64::new(2).unwrap(),
        ..zopfli::Options::default()
    };
    let packing_error = |error| io::Error::other(format!("не удалось сжать ресурс: {error:?}"));
    let mut writer = zopfli::GzipEncoder::new(options, zopfli::BlockType::Dynamic, Vec::new())
        .map_err(packing_error)?;
    zopfli::Write::write_all(&mut writer, bytes).map_err(packing_error)?;
    let compact = writer.finish().map_err(packing_error)?;
    Ok(if compact.len() < standard.len() {
        compact
    } else {
        standard
    })
}

// Build-time only. Keep quoted text, escapes, license comments, descendant
// combinators and the spaces around +/- in calc(). Do not rewrite selectors.
fn compact_css(source: &[u8]) -> Vec<u8> {
    let mut css = Vec::with_capacity(source.len());
    let mut bytes = source.iter().copied().peekable();
    let mut quote = None;
    let mut space = Vec::new();
    let separator = |b| matches!(b, b'{' | b'}' | b';');
    while let Some(b) = bytes.next() {
        if quote.is_none() {
            if b.is_ascii_whitespace() {
                space.push(b);
                continue;
            }
            if b == b'/' && bytes.peek() == Some(&b'*') {
                bytes.next();
                let keep = bytes.peek() == Some(&b'!');
                if keep {
                    css.extend_from_slice(b"/*!");
                    bytes.next();
                }
                while let Some(c) = bytes.next() {
                    if keep {
                        css.push(c);
                    }
                    if c == b'*' && bytes.peek() == Some(&b'/') {
                        bytes.next();
                        if keep {
                            css.push(b'/');
                        }
                        break;
                    }
                }
                continue;
            }
            if !space.is_empty()
                && !separator(b)
                && css.last().is_some_and(|&prev| !separator(prev))
            {
                css.extend_from_slice(&space);
            }
            space.clear();
            if matches!(b, b'"' | b'\'') {
                quote = Some(b);
            }
        } else if quote == Some(b) {
            quote = None;
        }
        css.push(b);
        if b == b'\\' {
            css.extend(bytes.next());
        }
    }
    css
}

fn prepare_script(path: &Path, bytes: Vec<u8>) -> io::Result<Vec<u8>> {
    let allocator = Allocator::default();
    let source = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
    let parsed = Parser::new(&allocator, source, SourceType::unambiguous()).parse();
    if !parsed.diagnostics.is_empty() {
        return Err(io::Error::other(format!(
            "не удалось разобрать {}: {:?}",
            path.display(),
            parsed.diagnostics
        )));
    }
    let mut program = parsed.program;
    // Имена функций, классов и полей сохраняются для диагностики и связи между модулями.
    let options = MinifierOptions {
        compress: Some(CompressOptions {
            keep_names: CompressOptionsKeepNames::all_true(),
            ..CompressOptions::default()
        }),
        mangle: Some(MangleOptions {
            keep_names: MangleOptionsKeepNames::all_true(),
            ..MangleOptions::default()
        }),
        mangle_properties: None,
    };
    let minified = Minifier::new(options).minify(&allocator, &mut program);
    let generated = Codegen::new()
        .with_options(CodegenOptions::minify())
        .with_scoping(minified.scoping)
        .with_private_member_mappings(minified.class_private_mappings)
        .build(&program);
    Ok(generated.code.into_bytes())
}

fn main() -> io::Result<()> {
    // option_env! не отслеживается Cargo: без этих строк смена release-метаданных
    // не пересобирает бинарник и панель показывает устаревшую версию.
    for key in [
        "R2O_RELEASE_ID",
        "R2O_RELEASE_TITLE",
        "R2O_COMMIT",
        "R2O_BUILT",
    ] {
        println!("cargo:rerun-if-env-changed={key}");
    }

    println!("cargo:rerun-if-changed=assets");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo передаёт OUT_DIR"));
    let mut assets = Vec::new();
    for (directory, extensions) in [
        ("assets", &["html", "css", "js", "svg", "png"][..]),
        ("assets/fonts", &["woff2"][..]),
    ] {
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if path
                .extension()
                .and_then(OsStr::to_str)
                .is_some_and(|ext| extensions.contains(&ext))
            {
                assets.push(path);
            }
        }
    }
    assets.sort_unstable();
    let mut manifest = File::create(out.join("embedded_assets.rs"))?;
    writeln!(
        manifest,
        "fn embedded_asset(name: &str) -> Option<EmbeddedAsset> {{\n    Some(match name {{"
    )?;
    for path in assets {
        let name = path
            .strip_prefix(Path::new("assets"))
            .expect("ресурс находится в assets")
            .to_string_lossy()
            .replace('\\', "/");
        let mut bytes = fs::read(&path)?;
        if name == "index.html"
            && let Ok(release) = std::env::var("R2O_RELEASE_ID")
            && release.starts_with("r2o-")
            && release
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            let releases = "https://github.com/t0fox/r2o/releases";
            let html = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
            bytes = html
                .replacen(
                    releases,
                    &format!("{releases}/download/{release}/r2o-source.tar.xz"),
                    1,
                )
                .into_bytes();
        }
        if path.extension() == Some(OsStr::new("js"))
            && !matches!(name.as_str(), "gsap.js" | "marked.js")
        {
            bytes = prepare_script(&path, bytes)?;
        } else if path.extension() == Some(OsStr::new("css")) {
            bytes = compact_css(&bytes);
        }
        let (payload, tag, plain) = if matches!(
            path.extension().and_then(OsStr::to_str),
            Some("html" | "css" | "js")
        ) {
            let packed_name = format!("{name}.gz");
            let compressed = pack(&bytes)?;
            // Декодер панели получает только собственный DEFLATE из gzip с фиксированным заголовком.
            if !compressed.starts_with(&[0x1f, 0x8b, 8, 0]) || compressed.len() < 18 {
                return Err(io::Error::other("неожиданный формат встроенного gzip"));
            }
            let mut verified = Vec::new();
            GzDecoder::new(compressed.as_slice()).read_to_end(&mut verified)?;
            if verified != bytes {
                return Err(io::Error::other("содержимое встроенного gzip не совпадает"));
            }
            fs::write(out.join(&packed_name), &compressed)?;
            (
                format!("concat!(env!(\"OUT_DIR\"), \"/\", {packed_name:?})"),
                etag(&compressed),
                format!("Some(({:?}, {}))", etag(&bytes), bytes.len()),
            )
        } else {
            (
                format!("concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/assets/\", {name:?})"),
                etag(&bytes),
                "None".to_owned(),
            )
        };
        writeln!(
            manifest,
            "        {name:?} => EmbeddedAsset {{ bytes: include_bytes!({payload}), etag: {tag:?}, plain: {plain} }},"
        )?;
    }
    writeln!(manifest, "        _ => return None,\n    }})\n}}")?;
    Ok(())
}
