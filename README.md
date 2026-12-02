# Relay Agent

## RU

Агент пересылки TCP/UDP с защищённым API управления.

Требования: Debian/Ubuntu, Python 3.11+, systemd, публичный IPv4 и root.
После авторизованного клонирования репозитория:

```bash
sudo bash install.sh --public-ip PUBLIC_IPV4
sudo systemctl status vps-control-relay-agent
sudo python3 /usr/local/lib/vps-control-relay-agent/credentials.py
```

Сохраните выданные параметры подключения: они содержат секретный токен.
Параметры установки: `--api-port`, `--domain`, `--cdn-domain`.

Ветки: `agent` — стабильная, `test-agent` — разработка.
Обновления проверяются ежедневно. Для приватных выпусков нужен токен чтения
этого репозитория в `/etc/vps-control-relay-agent/github-token`,
владелец `root:root`, права `0600`. Конфигурация и маршруты сохраняются.

Зависимости: [dependencies.json](dependencies.json).
Проверки: `python3 -m unittest discover -s tests -p '*_test.py'`.
Удаление агента и его данных: `sudo bash protocol-images/relay-agent/uninstall.sh`.

## EN

TCP/UDP forwarding agent with an authenticated management API.

Requirements: Debian/Ubuntu, Python 3.11+, systemd, public IPv4 and root.
After cloning the repository with authentication, run the commands above.
Keep the exported connection settings private: they contain a secret token.
Installer options: `--api-port`, `--domain`, `--cdn-domain`.

Branches: `agent` is stable; `test-agent` is development.
Updates are checked daily. Private releases require a read-only token for this
repository in `/etc/vps-control-relay-agent/github-token`, owned by
`root:root` with mode `0600`. Settings and routes are preserved.

Dependencies: [dependencies.json](dependencies.json).
Tests and removal commands are listed above; removal deletes the agent's data.

[MIT](LICENSE)
