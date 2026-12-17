//! Developer and packaging CLI for TrustAV: engine scan harness, link checker
//! and rules-pack signing tools.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use trustav_core::{Engine, ScanResult, Verdict};
use trustav_platform::cleanup;
use trustav_rules::{
    builtin_pubkey, generate_keypair, load_signing_key, update_pack_url, verifying_key_from_hex,
    RulePack,
};

#[derive(Parser)]
#[command(name = "trustav-tool", version, about = "TrustAV engine and rules tooling")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan files or directories with the TrustAV engine.
    Scan {
        paths: Vec<PathBuf>,
        /// Use built-in rules even if a pack is specified elsewhere.
        #[arg(long)]
        builtin: bool,
        /// Verified unpacked rules directory.
        #[arg(long)]
        rules_dir: Option<PathBuf>,
        /// Verified .tavpack file.
        #[arg(long)]
        pack: Option<PathBuf>,
        /// PEM/hex public key override for verification.
        #[arg(long)]
        pubkey: Option<String>,
        #[arg(long)]
        json: bool,
        /// Only print findings at or above this verdict.
        #[arg(long, default_value = "notice")]
        min: String,
        /// Print only the final counters (for clean-corpus checks).
        #[arg(long)]
        summary: bool,
        #[arg(long)]
        cache: Option<PathBuf>,
    },
    /// Check a URL against the offline link heuristics and feed.
    CheckLink {
        url: String,
        #[arg(long)]
        rules_dir: Option<PathBuf>,
    },
    /// Signing-key and rules-pack utilities.
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
    /// Print cleanup base categories and their current sizes.
    CleanupPreview,
    /// Print edition/version and sign key fingerprint info.
    Info,
    /// Restore a quarantine entry through the same flow as the UI (QA helper).
    Restore {
        #[arg(long, default_value = "TrustAV.Service.v1")]
        pipe: String,
        #[arg(long)]
        id: String,
        /// Destination file; defaults to the original path from the vault.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Send a raw JSON request to a running service pipe (QA helper).
    Ipc {
        #[arg(long, default_value = "TrustAV.Service.v1")]
        pipe: String,
        /// Request JSON, e.g. '{"op":"list_quarantine"}'.
        request: String,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// Generate a new Ed25519 key pair; writes the 32-byte seed as hex.
    Keygen {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Build a signed .tavpack from a directory with the six pack files.
    Pack {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        version_code: u64,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "")]
        notes: String,
    },
    /// Verify a .tavpack against the built-in or provided public key.
    Verify {
        #[arg(long)]
        pack: PathBuf,
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Extract a verified pack into a directory (for inspection).
    Unpack {
        #[arg(long)]
        pack: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Print the public key embedded in this build.
    Pubkey,
}

fn load_pack(rules_dir: Option<&Path>, pack: Option<&Path>, pubkey_hex: Option<&str>) -> Result<RulePack> {
    let key = match pubkey_hex {
        Some(hex) => verifying_key_from_hex(hex).map_err(|e| anyhow::anyhow!(e.to_string()))?,
        None => builtin_pubkey().map_err(|e| anyhow::anyhow!(e.to_string()))?,
    };
    if let Some(dir) = rules_dir {
        return RulePack::from_dir(dir, &key).map_err(|e| anyhow::anyhow!(e.to_string()));
    }
    if let Some(path) = pack {
        let bytes = fs::read(path).with_context(|| format!("чтение {}", path.display()))?;
        return RulePack::from_tavpack(&bytes, &key).map_err(|e| anyhow::anyhow!(e.to_string()));
    }
    Ok(RulePack::builtin())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Ошибка: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Scan {
            paths,
            builtin,
            rules_dir,
            pack,
            pubkey,
            json,
            min,
            summary,
            cache,
        } => {
            let pack_data = if builtin {
                RulePack::builtin()
            } else {
                load_pack(rules_dir.as_deref(), pack.as_deref(), pubkey.as_deref())?
            };
            let cache = match cache {
                Some(p) => Some(std::sync::Arc::new(trustav_core::ScanCache::open(&p)?)),
                None => None,
            };
            let engine = Engine::new(pack_data, cache).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let started = Instant::now();
            let mut files = Vec::new();
            for p in &paths {
                collect_files(p, &mut files)?;
            }
            let mut results = Vec::new();
            for f in &files {
                results.push(engine.scan_path(f));
            }
            let elapsed = started.elapsed();
            if json {
                println!("{}", serde_json::to_string_pretty(&results)?);
                return Ok(());
            }
            let min_v = match min.to_lowercase().as_str() {
                "clean" => Verdict::Clean,
                "notice" => Verdict::Notice,
                "suspicious" => Verdict::Suspicious,
                "threat" => Verdict::Threat,
                _ => Verdict::Notice,
            };
            let threats = results.iter().filter(|r| r.verdict == Verdict::Threat).count();
            let suspicious = results.iter().filter(|r| r.verdict == Verdict::Suspicious).count();
            let notices = results.iter().filter(|r| r.verdict == Verdict::Notice).count();
            if !summary {
                for r in results.iter().filter(|r| r.verdict >= min_v) {
                    print_result(r);
                }
            }
            println!(
                "Проверено файлов: {}, угроз: {}, подозрительных: {}, наблюдений: {}, время: {:.2} с",
                files.len(),
                threats,
                suspicious,
                notices,
                elapsed.as_secs_f64()
            );
            if threats > 0 {
                std::process::exit(2);
            }
            Ok(())
        }
        Cmd::CheckLink { url, rules_dir } => {
            let pack = if let Some(dir) = rules_dir {
                load_pack(Some(&dir), None, None)?
            } else {
                RulePack::builtin()
            };
            let engine = Engine::new(pack, None).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let res = engine.check_link(&url).map_err(|e| anyhow::anyhow!(e))?;
            println!(
                "{} (уверенность {}/5, балл {}) — {}",
                res.verdict.label_ru(),
                res.confidence,
                res.score,
                res.normalized_url.clone().unwrap_or_default()
            );
            if let Some(d) = &res.display_host {
                println!("Домен: {d}");
            }
            for r in &res.reasons {
                println!("  • {}: {} (+{})", r.title, r.detail, r.points);
            }
            println!("{}", res.disclaimer);
            Ok(())
        }
        Cmd::Rules { cmd } => run_rules(cmd),
        Cmd::CleanupPreview => {
            for def in cleanup::base_defs() {
                let a = cleanup::analyze_base(&def.id);
                println!(
                    "{:<16} {:>10}  {}",
                    def.id,
                    format_bytes(a.size_bytes),
                    def.title
                );
            }
            Ok(())
        }
        Cmd::Restore { pipe, id, out } => {
            let (header, data) = trustav_ipc::restore_download(&pipe, &id, std::time::Duration::from_secs(20))
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let dest = out.unwrap_or_else(|| PathBuf::from(&header.original_path));
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, &data)?;
            let confirm = trustav_ipc::call_timeout(
                &pipe,
                &trustav_ipc::Request::QuarantineRestoreConfirm { id: id.clone(), add_exclusion: true },
                std::time::Duration::from_secs(10),
            )
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            match confirm {
                trustav_ipc::Response::Ok => {
                    println!("Восстановлено: {} ({} байт, sha256 {})", dest.display(), data.len(), header.sha256);
                    println!("SHA-256 добавлен в исключения; запись карантина удалена.");
                    Ok(())
                }
                trustav_ipc::Response::Error { message } => bail!("подтверждение не прошло: {message}"),
                other => bail!("неожиданный ответ: {other:?}"),
            }
        }
        Cmd::Ipc { pipe, request } => {
            let req: trustav_ipc::Request = serde_json::from_str(&request)
                .map_err(|e| anyhow::anyhow!("Некорректный JSON запроса: {e}"))?;
            let resp = trustav_ipc::call_timeout(&pipe, &req, std::time::Duration::from_secs(15))
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        Cmd::Info => {
            println!("TrustAV tool {}", env!("CARGO_PKG_VERSION"));
            match builtin_pubkey() {
                Ok(k) => println!("Встроенный ключ правил: {}", trustav_rules::verifying_key_hex(&k)),
                Err(e) => println!("Встроенный ключ правил: ошибка ({e})"),
            }
            println!("URL обновлений по умолчанию: {:?}", update_pack_url(trustav_rules::DEFAULT_UPDATE_URL));
            println!("Встроенный набор правил: {}", trustav_rules::BUILTIN_VERSION);
            Ok(())
        }
    }
}

fn run_rules(cmd: RulesCmd) -> Result<()> {
    match cmd {
        RulesCmd::Keygen { out, force } => {
            if out.exists() && !force {
                bail!("файл {} уже существует (используйте --force, чтобы перезаписать)", out.display());
            }
            let (_sk, seed_hex, pub_hex) = generate_keypair();
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, format!("{seed_hex}\n"))?;
            println!("Секретный ключ сохранён: {} (не добавляйте его в git)", out.display());
            println!("Публичный ключ (hex): {pub_hex}");
            println!("Публичный ключ (SSH-like SHA256): {}", sha256_fingerprint(&pub_hex));
            Ok(())
        }
        RulesCmd::Pack {
            dir,
            key,
            version,
            version_code,
            out,
            notes,
        } => {
            let signing = load_signing_key(&key).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let bytes = RulePack::build_tavpack(&dir, &signing, &version, version_code, &notes)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, &bytes)?;
            println!("Пакет собран: {} ({} байт)", out.display(), bytes.len());
            println!("SHA-256: {}", trustav_rules::sha256_hex(&bytes));
            println!("Версия: {version} (код {version_code})");
            Ok(())
        }
        RulesCmd::Verify { pack, pubkey } => {
            let key = match pubkey {
                Some(hex) => verifying_key_from_hex(&hex).map_err(|e| anyhow::anyhow!(e.to_string()))?,
                None => builtin_pubkey().map_err(|e| anyhow::anyhow!(e.to_string()))?,
            };
            let bytes = fs::read(&pack)?;
            let p = RulePack::from_tavpack(&bytes, &key).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!(
                "Подпись верна. Версия {} (код {}), правил: {} строк, фид: {} записей, брендов: {}",
                p.manifest.version,
                p.manifest.version_code,
                p.rules_source.lines().count(),
                p.phishing.len(),
                p.brands.len()
            );
            Ok(())
        }
        RulesCmd::Unpack { pack, out, pubkey } => {
            let key = match pubkey {
                Some(hex) => verifying_key_from_hex(&hex).map_err(|e| anyhow::anyhow!(e.to_string()))?,
                None => builtin_pubkey().map_err(|e| anyhow::anyhow!(e.to_string()))?,
            };
            let bytes = fs::read(&pack)?;
            let p = RulePack::from_tavpack(&bytes, &key).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            p.write_to_dir(&out).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!("Распаковано в {}", out.display());
            Ok(())
        }
        RulesCmd::Pubkey => {
            match builtin_pubkey() {
                Ok(k) => println!("{}", trustav_rules::verifying_key_hex(&k)),
                Err(e) => println!("ошибка: {e}"),
            }
            Ok(())
        }
    }
}

fn sha256_fingerprint(pub_hex: &str) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let bytes = hex::decode(pub_hex).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest))
}

fn format_bytes(n: u64) -> String {
    if n >= 1024 * 1024 * 1024 {
        format!("{:.2} ГБ", n as f64 / 1024.0 / 1024.0 / 1024.0)
    } else if n >= 1024 * 1024 {
        format!("{:.1} МБ", n as f64 / 1024.0 / 1024.0)
    } else if n >= 1024 {
        format!("{:.1} КБ", n as f64 / 1024.0)
    } else {
        format!("{n} Б")
    }
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("путь недоступен: {}", path.display()))?;
    if meta.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if !meta.is_dir() {
        return Ok(());
    }
    for entry in walkdir::WalkDir::new(path).follow_links(false).into_iter().flatten() {
        if entry.file_type().is_file() {
            out.push(entry.path().to_path_buf());
        }
    }
    Ok(())
}

fn print_result(r: &ScanResult) {
    let tag = match r.verdict {
        Verdict::Threat => "УГРОЗА",
        Verdict::Suspicious => "ПОДОЗРИТЕЛЬНО",
        Verdict::Notice => "НАБЛЮДЕНИЕ",
        Verdict::Clean => "ЧИСТО",
    };
    println!(
        "[{tag} {}/5, {}] {} — {}",
        r.confidence, r.file_type, r.path, r.family.clone().unwrap_or_default()
    );
    for e in r.evidence.iter().take(4) {
        println!("    • {}: {} ({:+})", e.title, e.detail, e.points);
    }
    for n in r.notes.iter().take(2) {
        println!("    · {n}");
    }
}
