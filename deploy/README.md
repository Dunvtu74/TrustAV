# Обновления правил TrustAV на сервере

Скрипты в этой папке предназначены для отдельного домена (например,
`updates.example.ru`), указывающего A-записью на сервер. Они не изменяют и не
перезапускают «Траст-Деталь», её Telegram-компоненты и другие сервисы.

## 1. Подготовка сервера (один раз)

```bash
# На сервере, от root
DOMAIN=updates.example.ru EMAIL=admin@example.ru bash deploy/setup_trustav_updates.sh
```

Скрипт:

1. только читает список слушающих сокетов и отказывается работать, если
   порты 80/443 заняты не nginx;
2. ставит `nginx` и `certbot`;
3. создаёт `/var/www/trustav-updates/{stable,packs}` (владелец `www-data`);
4. выпускает сертификат Let's Encrypt через webroot и включает HTTPS;
5. подключает только сайт `trustav-updates`, не удаляя другие сайты.

## 2. Публикация подписанного пакета

```powershell
# На машине сборки
$env:TRUSTAV_SSH_PASSWORD = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText  # или используйте ключ
$env:TRUSTAV_SSH_HOSTKEY_SHA256 = "SHA256:..."   # отпечаток host key сервера
dist\tools\trustav-tool.exe rules keygen --out "$env:LOCALAPPDATA\TrustAV-keys\rules_signing.key"
powershell -ExecutionPolicy Bypass -File deploy\build_rules_pack.ps1
python deploy\deploy_rules.py --pack dist\rules\trustav-rules-<версия>.tavpack --domain updates.example.ru
```

`deploy_rules.py` проверяет отпечаток host key, загружает пакет в
`/var/www/trustav-updates/packs/` и атомарно заменяет
`/var/www/trustav-updates/stable/trustav-rules.tavpack`, после чего при
указанном `--domain` сверяет SHA-256 скачанного по HTTPS файла с локальным.

Пароль и приватный ключ не записываются в файлы репозитория. После настройки
рекомендуется сменить пароль SSH и перейти на ключи.

## 3. Адрес в приложении

При сборке приложения адрес канала обновлений задаётся переменной
`TRUSTAV_UPDATE_URL` (без `/stable/...`):

```powershell
$env:TRUSTAV_UPDATE_URL = "https://updates.example.ru"
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Version 0.1.0
```

Служба запрашивает `https://updates.example.ru/stable/trustav-rules.tavpack`.
Адрес можно переопределить в «Настройки → Обновления правил».
