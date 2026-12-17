//! Offline link reputation: URL syntax and look-alike heuristics plus an
//! offline phishing feed from the signed rule pack. Nothing is fetched.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use trustav_rules::{BrandRule, RulePack};
use url::{Host, Url};

use crate::model::{Evidence, ScoreResult, Verdict};
use crate::score;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkCheckResult {
    pub input: String,
    pub normalized_url: Option<String>,
    pub host: Option<String>,
    pub display_host: Option<String>,
    pub verdict: Verdict,
    pub confidence: u8,
    pub score: u8,
    pub reasons: Vec<Evidence>,
    pub disclaimer: String,
}

pub struct LinkChecker {
    phishing: Vec<String>,
    brands: Vec<PreparedBrand>,
    shorteners: HashSet<String>,
    suspicious_tlds: HashSet<String>,
}

struct PreparedBrand {
    tokens: Vec<String>,
    official_domains: Vec<String>,
}

const DISCLAIMER: &str = "Локальная проверка не гарантирует безопасность сайта: она не открывает ссылку и не обращается к сети.";
const GENERIC_BRAND_TOKENS: &[&str] = &[
    "mail", "ok", "t", "ya", "go", "www", "com", "net", "org", "ru", "login", "account", "my", "web",
    "online", "secure", "support", "app", "pay", "cloud", "drive", "docs",
];
const SECOND_LEVEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "com.ru", "net.ru", "org.ru", "msk.ru", "spb.ru", "com.ua", "org.ua",
    "com.kz", "com.by", "co.jp", "com.au", "com.br", "co.in", "com.tr",
];

impl LinkChecker {
    pub fn new(pack: &RulePack) -> Self {
        let brands = pack
            .brands
            .iter()
            .map(|BrandRule { brand: _, official_domains }| {
                let mut tokens = Vec::new();
                for domain in official_domains {
                    if let Some(label) = domain.split('.').next() {
                        if label.len() >= 2 && !GENERIC_BRAND_TOKENS.contains(&label) {
                            tokens.push(label.to_string());
                        }
                    }
                }
                tokens.sort();
                tokens.dedup();
                PreparedBrand {
                    tokens,
                    official_domains: official_domains.clone(),
                }
            })
            .filter(|b| !b.tokens.is_empty())
            .collect();
        Self {
            phishing: pack.phishing.clone(),
            brands,
            shorteners: pack.shorteners.iter().cloned().collect(),
            suspicious_tlds: pack.suspicious_tlds.iter().cloned().collect(),
        }
    }

    pub fn check(&self, input: &str) -> Result<LinkCheckResult, String> {
        let input = input.trim().to_string();
        if input.is_empty() {
            return Err("Введите ссылку".into());
        }
        if input.len() > 4096 {
            return Err("Ссылка слишком длинная".into());
        }
        let with_scheme = if input.contains("://") {
            input.clone()
        } else {
            format!("https://{input}")
        };
        let url = Url::parse(&with_scheme).map_err(|_| "Не удалось разобрать ссылку".to_string())?;
        let scheme = url.scheme().to_lowercase();
        let mut evidence: Vec<Evidence> = Vec::new();

        if scheme != "http" && scheme != "https" {
            evidence.push(Evidence::heuristic(
                "link",
                "Необычная схема ссылки",
                format!("Ссылка использует схему «{scheme}», а не http или https"),
                60,
            ));
            let res = score::finalize(&evidence, None, None);
            return Ok(self.finish(input, Some(with_scheme), None, None, evidence, res));
        }

        let Some(host) = url.host() else {
            return Err("В ссылке не найден домен".into());
        };
        let host_lower = match &host {
            Host::Domain(d) => d.trim_end_matches('.').to_lowercase(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        let host_str = Some(host_lower.clone());

        let (unicode_host, idna_result) = idna::domain_to_unicode(&host_lower);
        let idna_ok = idna_result.is_ok();
        let unicode_host = unicode_host.trim_end_matches('.').to_lowercase();
        let display = Some(unicode_host.clone());

        // --- IP literal instead of a domain name ---
        let is_ip = matches!(host, Host::Ipv4(_) | Host::Ipv6(_));
        if is_ip {
            let private = match &host {
                Host::Ipv4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
                Host::Ipv6(ip) => ip.is_loopback() || ip.is_unique_local(),
                _ => false,
            };
            evidence.push(Evidence::heuristic(
                "link",
                "IP-адрес вместо домена",
                if private {
                    String::from("Ссылка ведёт на локальный или частный IP-адрес")
                } else {
                    String::from("Адрес сайта — числовой IP, а не доменное имя")
                },
                if private { 5 } else { 25 },
            ));
        }

        // --- userinfo before host ---
        if !url.username().is_empty() || url.password().is_some() {
            evidence.push(Evidence::heuristic(
                "link",
                "Данные перед @ в адресе",
                "Всё, что стоит перед «@», может маскировать настоящий домен",
                45,
            ));
        }

        // --- non-standard port ---
        if let Some(port) = url.port() {
            if !(port == 80 && scheme == "http") && !(port == 443 && scheme == "https") {
                evidence.push(Evidence::heuristic(
                    "link",
                    "Нестандартный порт",
                    format!("Ссылка использует порт {port}"),
                    8,
                ));
            }
        }

        // --- punycode / mixed scripts / invisible characters ---
        let has_xn = host_lower.split('.').any(|l| l.starts_with("xn--"));
        if has_xn || !idna_ok {
            let decoded = unicode_host != host_lower;
            evidence.push(Evidence::heuristic(
                "link",
                "Punycode или некорректный IDN",
                if decoded {
                    format!("Домен в punycode: {host_lower} → {unicode_host}")
                } else {
                    "Домен содержит punycode-метку или некорректную IDN-запись".to_string()
                },
                15,
            ));
        }
        let has_cyrillic = unicode_host.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));
        let has_latin = unicode_host.chars().any(|c| c.is_ascii_alphabetic());
        if !is_ip && has_cyrillic && has_latin {
            evidence.push(Evidence::heuristic(
                "link",
                "Смешение алфавитов в домене",
                format!("В домене {unicode_host} одновременно есть кириллица и латиница — возможны омоглифы"),
                45,
            ));
        }
        if unicode_host.chars().any(|c| matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}' | '\u{feff}')) {
            evidence.push(Evidence::heuristic(
                "link",
                "Невидимые символы в домене",
                "Домен содержит управляющие или невидимые Unicode-символы",
                45,
            ));
        }

        // --- URL length, encoding, nested URLs ---
        if input.len() > 200 {
            evidence.push(Evidence::heuristic(
                "link",
                "Очень длинная ссылка",
                format!("Длина адреса — {} символов", input.len()),
                8,
            ));
        }
        let percent_count = input.matches('%').count();
        if percent_count >= 10 {
            evidence.push(Evidence::heuristic(
                "link",
                "Много percent-кодирования",
                format!("В ссылке {percent_count} последовательностей вида %XX — возможна маскировка адреса"),
                10,
            ));
        }
        let lower_full = url.as_str().to_lowercase();
        let http_count = lower_full.matches("http://").count() + lower_full.matches("https://").count();
        if http_count > 1 {
            evidence.push(Evidence::heuristic(
                "link",
                "Вложенная ссылка",
                "В адресе встречается ещё одна ссылка — проверьте, куда вы попадёте на самом деле",
                15,
            ));
        }

        if !is_ip && !host_lower.is_empty() {
            let reg = registrable_domain(&host_lower);

            // --- offline phishing feed match (strong evidence) ---
            let feed_match = self.phishing.iter().find(|entry| {
                if entry.starts_with("http://") || entry.starts_with("https://") {
                    lower_full.starts_with(entry.as_str())
                } else {
                    let e = entry.trim_end_matches('/').trim_start_matches("*.");
                    host_lower == e || host_lower.ends_with(&format!(".{e}"))
                }
            });
            if let Some(entry) = feed_match {
                evidence.push(Evidence::strong_rule(
                    "PHISHING_FEED",
                    "Совпадение с базой фишинга",
                    format!("Домен или адрес найден в офлайн-фиде: {entry}"),
                    5,
                ));
            }

            // --- shorteners ---
            let is_short = self
                .shorteners
                .iter()
                .any(|s| host_lower == *s || host_lower.ends_with(&format!(".{s}")));
            if is_short {
                evidence.push(Evidence::heuristic(
                    "link",
                    "Сокращённая ссылка",
                    "Сервис сокращения ссылок скрывает конечный адрес; TrustAV не открывает его",
                    20,
                ));
            }

            // --- suspicious TLD ---
            let tld = host_lower.rsplit('.').next().unwrap_or("");
            if self.suspicious_tlds.contains(tld) {
                evidence.push(Evidence::heuristic(
                    "link",
                    "Домен в зоне повышенного риска",
                    format!("Зона .{tld} часто используется в фишинговых рассылках"),
                    12,
                ));
            }

            // --- too many subdomains / hyphens ---
            let labels: Vec<&str> = host_lower.split('.').collect();
            if labels.len() > 4 {
                evidence.push(Evidence::heuristic(
                    "link",
                    "Слишком много поддоменов",
                    format!("В домене {} уровней: {host_lower}", labels.len()),
                    10,
                ));
            }
            let main_label = reg.split('.').next().unwrap_or("");
            let hyphens = main_label.matches('-').count();
            if hyphens >= 3 {
                evidence.push(Evidence::heuristic(
                    "link",
                    "Много дефисов в домене",
                    format!("Основная часть домена «{main_label}» содержит {hyphens} дефисов"),
                    10,
                ));
            }

            // --- brand imitation ---
            for brand in &self.brands {
                let official = brand
                    .official_domains
                    .iter()
                    .any(|d| host_lower == *d || host_lower.ends_with(&format!(".{d}")));
                if official {
                    continue;
                }
                let reg_tokens: HashSet<&str> = main_label.split('-').collect();
                let label_tokens: Vec<&str> = labels
                    .iter()
                    .flat_map(|l| l.split('-'))
                    .filter(|t| !t.is_empty())
                    .collect();
                let hit = brand
                    .tokens
                    .iter()
                    .find(|tok| reg_tokens.contains(tok.as_str()) || label_tokens.iter().any(|t| t == tok));
                if let Some(tok) = hit {
                    let where_ = if reg_tokens.contains(tok.as_str()) {
                        format!("Домен {host_lower} содержит «{tok}», но не является официальным доменом бренда")
                    } else {
                        format!("Бренд «{tok}» указан в поддомене {host_lower}, а основной домен — {reg}")
                    };
                    evidence.push(Evidence::heuristic(
                        "link",
                        "Возможная имитация бренда",
                        where_,
                        40,
                    ));
                    break;
                }
            }

            // --- direct executable download ---
            let path_lower = url.path().to_lowercase();
            if [".exe", ".scr", ".bat", ".cmd", ".msi", ".ps1", ".vbs", ".js", ".hta", ".apk", ".com"]
                .iter()
                .any(|ext| path_lower.ends_with(ext))
            {
                evidence.push(Evidence::heuristic(
                    "link",
                    "Ссылка на исполняемый файл",
                    "Адрес заканчивается расширением файла, который может быть запущен",
                    12,
                ));
            }
        }

        score::sort_evidence(&mut evidence);
        let strong = evidence
            .iter()
            .filter(|e| e.strong)
            .map(|e| (e.points / 20).clamp(4, 5) as u8)
            .max();
        let res = score::finalize(&evidence, strong, None);
        Ok(self.finish(input, Some(with_scheme), host_str, display, evidence, res))
    }

    fn finish(
        &self,
        input: String,
        normalized_url: Option<String>,
        host: Option<String>,
        display_host: Option<String>,
        mut reasons: Vec<Evidence>,
        res: ScoreResult,
    ) -> LinkCheckResult {
        score::sort_evidence(&mut reasons);
        LinkCheckResult {
            input,
            normalized_url,
            host,
            display_host,
            verdict: res.verdict,
            confidence: res.confidence,
            score: res.score,
            reasons,
            disclaimer: DISCLAIMER.to_string(),
        }
    }
}

fn registrable_domain(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if SECOND_LEVEL_SUFFIXES.contains(&last_two.as_str()) && labels.len() >= 3 {
        format!("{}.{}", labels[labels.len() - 3], last_two)
    } else {
        last_two
    }
}

#[allow(dead_code)]
fn _ip(_: IpAddr) {}
