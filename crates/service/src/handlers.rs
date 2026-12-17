//! Request dispatcher for the named-pipe API. All privileged behavior is
//! expressed as allowlisted operations on identifiers; arbitrary filesystem
//! writes/deletes are never accepted from clients.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use trustav_core::model::Verdict;
use trustav_ipc::{
    AmsiResult, Request, Response, ScanControl, ScanKind, ScanSource,
};
use trustav_platform::autostart;
use trustav_platform::pipe::{ClientIdentity, PipeConn};

use crate::scan::{auto_quarantine_result, handle_realtime_result};
use crate::state::AppState;
use crate::util::now;

pub fn handle_connection(state: Arc<AppState>, mut conn: PipeConn, identity: ClientIdentity) {
    loop {
        let data = match conn.read_frame() {
            Ok(d) => d,
            Err(_) => break,
        };
        let req: Request = match serde_json::from_slice(&data) {
            Ok(r) => r,
            Err(e) => {
                if write_response(&mut conn, &Response::error(format!("Некорректный запрос: {e}"))).is_err() {
                    break;
                }
                continue;
            }
        };
        match handle_request(&state, &identity, req, &mut conn) {
            Ok(Some(resp)) => {
                let resp = match &resp {
                    Response::Error { .. } => resp,
                    _ => resp,
                };
                if let Err(e) = write_response(&mut conn, &resp) {
                    tracing::warn!("pipe response write failed: {e}");
                    break;
                }
            }
            Ok(None) => {}
            Err(e) => {
                if let Err(we) = write_response(&mut conn, &Response::error(e)) {
                    tracing::warn!("pipe error response write failed: {we}");
                    break;
                }
            }
        }
    }
}

fn write_response(conn: &mut PipeConn, resp: &Response) -> Result<(), String> {
    let bytes = match serde_json::to_vec(resp) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("response serialization failed: {e}");
            serde_json::to_vec(&Response::error(format!(
                "Не удалось сериализовать ответ службы: {e}"
            )))
            .map_err(|e| e.to_string())?
        }
    };
    conn.write_frame(&bytes).map_err(|e| e.to_string())
}

fn handle_request(
    state: &Arc<AppState>,
    identity: &ClientIdentity,
    req: Request,
    conn: &mut PipeConn,
) -> Result<Option<Response>, String> {
    let sid = identity.sid_or_empty();
    let is_admin = identity.is_admin;
    let resp = match req {
        Request::Ping => Response::Pong {
            version: trustav_ipc::SERVICE_VERSION.to_string(),
            pid: std::process::id(),
        },
        Request::GetOverview => Response::Overview(state.overview(identity)),
        Request::GetState => Response::State(state.state_snapshot(identity)),
        Request::StartScan { kind, path, source } => {
            let source = match source {
                ScanSource::Schedule => return Err("Плановые проверки запускает только планировщик".into()),
                other => other,
            };
            let id = state.start_scan(kind, path, source, &sid)?;
            Response::ScanStarted { scan_id: id }
        }
        Request::ControlScan { action } => {
            state.control_scan(action)?;
            Response::Ok
        }
        Request::GetScanReport { scan_id } => Response::ScanReport(state.reports.get(&scan_id)),
        Request::GetHistory { limit } => Response::History(state.reports.history(limit.clamp(1, 50) as usize)),
        Request::ListEvents { kind, limit } => {
            Response::Events(state.events.recent(limit.clamp(1, 500) as usize, kind.as_deref()))
        }
        Request::ListQuarantine => Response::Quarantine(state.quarantine.list(&sid, is_admin)),
        Request::QuarantineAdd { path, sha256 } => {
            if sid.is_empty() {
                return Err("Не удалось определить пользователя".into());
            }
            let p = Path::new(path.trim().trim_matches('"'));
            if !p.is_file() {
                return Err("Файл не найден".into());
            }
            if state.is_excluded_path(p) {
                return Err("Файл находится в исключении".into());
            }
            let engine = state.engine();
            let result = engine.scan_path(p);
            if let Some(expected) = sha256 {
                if let Some(actual) = &result.sha256 {
                    if !expected.eq_ignore_ascii_case(actual) {
                        return Err("Файл изменился после проверки — проверьте его заново".into());
                    }
                }
            }
            if result.verdict < Verdict::Suspicious {
                return Err("Файл больше не определяется как подозрительный".into());
            }
            let entry = auto_quarantine_result(state, &result, &sid, "manual")?
                .ok_or_else(|| "Файл уже отсутствует на диске".to_string())?;
            state.mark_path_quarantined(&result.path, &entry.id);
            state.events.add(
                "quarantine",
                "notice",
                format!("Файл помещён в карантин: {}", entry.name),
                "Решение принято пользователем",
                Some(entry.original_path.clone()),
                None,
            );
            Response::QuarantineEntry(entry)
        }
        Request::QuarantineRestoreBegin { id } => {
            let (view, plaintext) = state.quarantine.read_for_restore(&id, &sid, is_admin)?;
            let header = trustav_ipc::QuarantineStreamHeader {
                id: view.id.clone(),
                name: view.name.clone(),
                original_path: view.original_path.clone(),
                size: plaintext.len() as u64,
                sha256: view.sha256.clone(),
            };
            write_response(conn, &Response::QuarantineStream(header))?;
            for chunk in plaintext.chunks(64 * 1024) {
                conn.write_all(&(chunk.len() as u32).to_le_bytes()).map_err(|e| e.to_string())?;
                conn.write_all(chunk).map_err(|e| e.to_string())?;
            }
            conn.write_all(&0u32.to_le_bytes()).map_err(|e| e.to_string())?;
            return Ok(None);
        }
        Request::QuarantineRestoreConfirm { id, add_exclusion } => {
            let removed = state.quarantine.confirm_restore(&id, &sid, is_admin)?;
            let mut detail = format!("Файл возвращён в {}", removed.original_path);
            if add_exclusion {
                match state.add_exclusion("sha256", &removed.sha256) {
                    Ok(_) => detail.push_str("; хеш добавлен в исключения"),
                    Err(e) => detail.push_str(&format!("; исключение не добавлено: {e}")),
                }
            }
            state.events.add(
                "quarantine",
                "success",
                format!("Файл возвращён из карантина: {}", removed.name),
                detail,
                Some(removed.original_path.clone()),
                None,
            );
            Response::Ok
        }
        Request::QuarantineDelete { id } => {
            let removed = state.quarantine.delete(&id, &sid, is_admin)?;
            state.events.add(
                "quarantine",
                "info",
                format!("Файл удалён из карантина: {}", removed.name),
                "Удаление подтверждено пользователем",
                Some(removed.original_path.clone()),
                None,
            );
            Response::Ok
        }
        Request::ListExclusions => {
            let list = state
                .settings
                .lock()
                .map(|s| s.exclusions.clone())
                .unwrap_or_default();
            Response::Exclusions(list)
        }
        Request::AddExclusion { kind, value } => {
            state.add_exclusion(&kind, &value)?;
            Response::Ok
        }
        Request::RemoveExclusion { kind, value } => {
            state.remove_exclusion(&kind, &value)?;
            Response::Ok
        }
        Request::CleanupAnalyzeDeep => Response::DeepAnalysis(state.cleanup_analyze_deep()),
        Request::CleanupStartDeep { categories } => {
            state.cleanup_start_deep(categories)?;
            Response::Ok
        }
        Request::CleanupStatus => Response::CleanupStatus(state.cleanup_status()),
        Request::SetWatcher { enabled } => {
            {
                let mut s = state.settings.lock().map_err(|_| "настройки заняты".to_string())?;
                s.watcher_enabled = enabled;
            }
            state.persist_settings();
            state.events.add(
                "protection",
                if enabled { "success" } else { "warning" },
                if enabled { "Файловый монитор включён" } else { "Файловый монитор отключён" },
                if enabled {
                    "Новые файлы в папках пользователя снова проверяются автоматически"
                } else {
                    "Автоматическая проверка новых файлов приостановлена"
                },
                None,
                None,
            );
            Response::Ok
        }
        Request::SetPause { mode } => {
            state.set_pause(&mode)?;
            Response::Ok
        }
        Request::SetSchedule { schedule } => {
            if !(1..=7).contains(&schedule.quick_weekday)
                || schedule.quick_hour >= 24
                || schedule.quick_minute >= 60
                || !(1..=28).contains(&schedule.full_day)
                || schedule.full_hour >= 24
                || schedule.full_minute >= 60
            {
                return Err("Некорректные параметры расписания".into());
            }
            {
                let mut s = state.settings.lock().map_err(|_| "настройки заняты".to_string())?;
                let mut next = schedule;
                next.last_quick_at = s.schedule.last_quick_at;
                next.last_full_at = s.schedule.last_full_at;
                s.schedule = next;
            }
            state.persist_settings();
            state.events.add(
                "schedule",
                "info",
                "Расписание проверок изменено",
                "Новые параметры вступят в силу при следующей проверке",
                None,
                None,
            );
            Response::Ok
        }
        Request::SetUpdateSettings { auto_check, custom_base_url } => {
            let url = custom_base_url.trim().trim_end_matches('/').to_string();
            if !url.is_empty() && trustav_rules::update_pack_url(&url).is_none() {
                return Err("Адрес обновлений должен быть корректным http(s)-адресом".into());
            }
            {
                let mut s = state.settings.lock().map_err(|_| "настройки заняты".to_string())?;
                s.update.auto_check = auto_check;
                if s.update.custom_base_url != url {
                    s.update.custom_base_url = url;
                }
            }
            state.persist_settings();
            Response::Ok
        }
        Request::RulesCheckUpdate => Response::UpdateResult(state.check_rule_update()),
        Request::RulesImport { path } => {
            let outcome = state.import_rule_pack(Path::new(path.trim().trim_matches('"')));
            Response::UpdateResult(outcome)
        }
        Request::AutostartSetMachine { id, enabled } => {
            if !is_admin {
                return Err("Для изменения системной автозагрузки требуются права администратора".into());
            }
            if !autostart::id_requires_admin(&id) {
                return Err("Эта запись изменяется без участия службы".into());
            }
            autostart::set_enabled(&id, enabled)?;
            state.events.add(
                "protection",
                "info",
                if enabled { "Системная автозагрузка включена" } else { "Системная автозагрузка отключена" },
                "Изменение выполнено администратором",
                None,
                None,
            );
            Response::Ok
        }
        Request::CheckLink { url } => {
            let engine = state.engine();
            let result = engine.check_link(&url)?;
            Response::LinkResult(result)
        }
        Request::AmsiScan { name, content_b64 } => {
            // Per-user rate limit protects the service from pipe flooding.
            let key = if sid.is_empty() { "system".to_string() } else { sid.clone() };
            {
                let mut lim = state.amsi_limiter.lock().map_err(|_| "лимитер занят".to_string())?;
                let now_i = Instant::now();
                let entry = lim.entry(key).or_insert((now_i, 0));
                if now_i.duration_since(entry.0).as_secs() >= 10 {
                    *entry = (now_i, 0);
                }
                entry.1 += 1;
                if entry.1 > 300 {
                    return Ok(Some(Response::AmsiResult(AmsiResult {
                        detected: false,
                        verdict: Verdict::Clean,
                        confidence: 0,
                        family: None,
                    })));
                }
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(content_b64.as_bytes())
                .map_err(|_| "Некорректные данные AMSI".to_string())?;
            if bytes.len() > 2 * 1024 * 1024 {
                return Err("Слишком большой объём AMSI".into());
            }
            let engine = state.engine();
            let display = if name.trim().is_empty() { "Скрипт" } else { name.trim() };
            let result = engine.inspect_bytes(display, &bytes);
            let detected = result.verdict == Verdict::Threat;
            if result.verdict >= Verdict::Suspicious {
                handle_realtime_result(state, &result, Some(&sid), "amsi");
            }
            Response::AmsiResult(AmsiResult {
                detected,
                verdict: result.verdict,
                confidence: result.confidence,
                family: result.family,
            })
        }
    };
    Ok(Some(resp))
}

#[allow(dead_code)]
fn _unused(_: ScanControl, _: ScanKind, _: fn() -> i64) {
    let _ = now;
}
