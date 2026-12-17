//! Signed rule updates: download/verify/atomic install with rollback and
//! anti-downgrade protection, plus manual `.tavpack` import.

use std::fs;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use trustav_core::Engine;
use trustav_ipc::UpdateOutcome;
use trustav_rules::{builtin_pubkey, update_pack_url, RulePack, MAX_PACK_BYTES};

use crate::state::AppState;
use crate::util::now;

fn version_tuple(v: &str) -> (u64, u64, u64) {
    let mut it = v.split(|c| c == '.' || c == '-').filter_map(|p| p.parse::<u64>().ok());
    (it.next().unwrap_or(0), it.next().unwrap_or(0), it.next().unwrap_or(0))
}

impl AppState {
    fn record_update_result(&self, ok: bool, message: &str, checked_at: i64) {
        if let Ok(mut s) = self.settings.lock() {
            s.update.last_check_at = Some(checked_at);
            if ok {
                s.update.last_success_at = Some(checked_at);
            }
            s.update.last_result = Some(message.to_string());
        }
        self.persist_settings();
    }

    fn install_pack(self: &Arc<Self>, pack: RulePack) -> Result<String, String> {
        let current = self.engine();
        if pack.manifest.version_code <= current.version_code() {
            return Err(format!(
                "Установлена более новая или та же версия правил ({} ≥ {})",
                current.pack().manifest.version, pack.manifest.version
            ));
        }
        if version_tuple(&pack.manifest.min_app_version) > version_tuple(trustav_ipc::SERVICE_VERSION) {
            return Err(format!(
                "Пакет требует версию приложения {} или новее",
                pack.manifest.min_app_version
            ));
        }
        let new_engine = Engine::new(pack.clone(), Some(self.cache.clone()))
            .map_err(|e| format!("Правила не компилируются: {e}"))?;
        let new_version = pack.manifest.version.clone();
        let new_code = pack.manifest.version_code;

        let rules_root = self.data_dir.join("rules");
        fs::create_dir_all(&rules_root).map_err(|e| format!("каталог правил: {e}"))?;
        let staging = rules_root.join(format!("new-{new_code}"));
        if staging.exists() {
            fs::remove_dir_all(&staging).map_err(|e| format!("очистка временного каталога: {e}"))?;
        }
        pack.write_to_dir(&staging)
            .map_err(|e| format!("запись правил: {e}"))?;
        // Re-read from disk and verify before switching.
        let key = builtin_pubkey().map_err(|e| e.to_string())?;
        RulePack::from_dir(&staging, &key).map_err(|e| format!("проверка записанного пакета: {e}"))?;

        let installed = rules_root.join("installed");
        let old = rules_root.join("installed.old");
        if old.exists() {
            let _ = fs::remove_dir_all(&old);
        }
        let had_old = installed.exists();
        if had_old {
            fs::rename(&installed, &old).map_err(|e| format!("замена правил: {e}"))?;
        }
        if let Err(e) = fs::rename(&staging, &installed) {
            if had_old {
                let _ = fs::rename(&old, &installed);
            }
            let _ = fs::remove_dir_all(&staging);
            return Err(format!("замена правил: {e}"));
        }
        if had_old {
            let _ = fs::remove_dir_all(&old);
        }
        {
            let mut lock = self.engine.write().map_err(|_| "движок занят".to_string())?;
            *lock = Arc::new(new_engine);
        }
        self.cache.flush();
        self.events.add(
            "update",
            "success",
            "Правила обновлены",
            format!("Установлена версия {new_version} (код {new_code}). Новые проверки используют её сразу."),
            None,
            None,
        );
        Ok(format!("Правила обновлены до версии {new_version}"))
    }

    pub fn import_rule_pack(self: &Arc<Self>, path: &std::path::Path) -> UpdateOutcome {
        let checked_at = now();
        let before = self.rules_info().version;
        let result = (|| -> Result<String, String> {
            let meta = fs::metadata(path).map_err(|_| "Файл пакета недоступен".to_string())?;
            if meta.len() as usize > MAX_PACK_BYTES {
                return Err("Файл пакета слишком большой".into());
            }
            let bytes = fs::read(path).map_err(|e| format!("не удалось прочитать пакет: {e}"))?;
            let key = builtin_pubkey().map_err(|e| e.to_string())?;
            let pack = RulePack::from_tavpack(&bytes, &key).map_err(|e| format!("Пакет отклонён: {e}"))?;
            self.install_pack(pack)
        })();
        let after = self.rules_info().version;
        let (ok, message) = match result {
            Ok(m) => (true, m),
            Err(e) => (false, e),
        };
        self.record_update_result(ok, &message, checked_at);
        if !ok {
            self.events.add(
                "update",
                "warning",
                "Пакет правил не установлен",
                message.clone(),
                None,
                None,
            );
        }
        UpdateOutcome {
            ok,
            message,
            version_before: before,
            version_after: after,
            checked_at,
        }
    }

    pub fn check_rule_update(self: &Arc<Self>) -> UpdateOutcome {
        let checked_at = now();
        let before = self.rules_info().version;
        let _guard = match self.update_guard.try_lock() {
            Ok(g) => g,
            Err(_) => {
                return UpdateOutcome {
                    ok: false,
                    message: "Проверка обновлений уже выполняется".into(),
                    version_before: before.clone(),
                    version_after: before,
                    checked_at,
                }
            }
        };
        let base = self.effective_update_url();
        let Some(url) = update_pack_url(&base) else {
            let msg = "Источник обновлений не настроен".to_string();
            self.record_update_result(false, &msg, checked_at);
            return UpdateOutcome {
                ok: false,
                message: msg,
                version_before: before.clone(),
                version_after: before,
                checked_at,
            };
        };
        let result = (|| -> Result<String, String> {
            let agent = ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(8))
                .timeout_read(Duration::from_secs(25))
                .timeout_write(Duration::from_secs(10))
                .build();
            let resp = agent
                .get(&url)
                .set("User-Agent", concat!("TrustAV/", env!("CARGO_PKG_VERSION")))
                .call()
                .map_err(|e| format!("Не удалось получить обновления: {e}"))?;
            if resp.status() != 200 {
                return Err(format!("Сервер обновлений ответил кодом {}", resp.status()));
            }
            let mut bytes = Vec::new();
            resp.into_reader()
                .take(MAX_PACK_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("Ошибка загрузки пакета: {e}"))?;
            if bytes.len() > MAX_PACK_BYTES {
                return Err("Пакет обновления превышает допустимый размер".into());
            }
            let key = builtin_pubkey().map_err(|e| e.to_string())?;
            let pack = RulePack::from_tavpack(&bytes, &key).map_err(|e| format!("Пакет отклонён: {e}"))?;
            let current = self.engine();
            if pack.manifest.version_code <= current.version_code() {
                return Ok(format!(
                    "Обновления не требуются: установлена версия {}",
                    current.pack().manifest.version
                ));
            }
            self.install_pack(pack)
        })();
        let after = self.rules_info().version;
        let (ok, message) = match result {
            Ok(m) => (true, m),
            Err(e) => (false, e),
        };
        self.record_update_result(ok, &message, checked_at);
        if ok {
            // install_pack already logged its own success event; log only the
            // "already up to date" case as an informational check.
            if before == after {
                self.events.add(
                    "update",
                    "info",
                    "Проверка обновлений",
                    message.clone(),
                    None,
                    None,
                );
            }
        } else {
            self.events.add(
                "update",
                "warning",
                "Не удалось обновить правила",
                message.clone(),
                None,
                None,
            );
        }
        UpdateOutcome {
            ok,
            message,
            version_before: before,
            version_after: after,
            checked_at,
        }
    }
}
