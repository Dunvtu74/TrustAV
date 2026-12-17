# TrustAV — сторонние компоненты

TrustAV использует следующие открытые компоненты и материалы. Полные тексты
лицензий поставляются вместе с соответствующими пакетами.

| Компонент | Назначение | Лицензия |
|---|---|---|
| YARA-X (VirusTotal) | Компиляция и выполнение правил обнаружения | BSD-3-Clause |
| egui / eframe | Пользовательский интерфейс | MIT OR Apache-2.0 |
| tray-icon, muda | Значок и меню в области уведомлений | MIT OR Apache-2.0 |
| Fira Sans | Основной шрифт интерфейса | SIL Open Font License 1.1 |
| JetBrains Mono | Моноширинный шрифт для чисел и путей | SIL Open Font License 1.1 |
| Lucide | Набор линейных иконок | ISC License |
| windows-rs | Привязки к Windows API | MIT OR Apache-2.0 |
| windows-service | Интеграция со службой Windows | MIT OR Apache-2.0 |
| rusqlite отсутствует; хранилище — JSON | — | — |
| goblin | Разбор PE-файлов | MIT |
| zip, flate2, tar, sevenz-rust | Работа с архивами | MIT / Apache-2.0 / BSD |
| aes-gcm, ed25519-dalek, sha2 | Шифрование карантина и подписи правил | MIT OR Apache-2.0 |
| ureq, native-tls | Загрузка подписанных обновлений правил | MIT OR Apache-2.0 |
| notify-rust | Системные уведомления Windows | MIT |
| rfd | Диалоги выбора файлов и папок | MIT |
| clap, serde, chrono, tracing, uuid, winreg | Вспомогательные библиотеки | MIT OR Apache-2.0 |

Правила обнаружения в `crates/rules/builtin/rules.yar` написаны для TrustAV.
Открытые фиды фишинга подключаются только при наличии совместимой лицензии и
не входят в исходный репозиторий.

TrustAV не является продуктом Microsoft, Google, VirusTotal или иных
упомянутых правообладателей. Названия используются только для описания
совместимости.
