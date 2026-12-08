# Relay Agent

**Версия / Version:** [1.7.2](protocol-images/relay-agent/manifest.json)

## RU

Пересылка TCP/UDP с защищённым API. Требования: Debian/Ubuntu,
Python 3.11+, systemd, публичный IPv4 и root.

**Установка.** Выполните в авторизованно клонированном репозитории.

```bash
sudo bash install.sh --public-ip PUBLIC_IPV4
```

**Версия и состояние.**

```bash
sudo python3 /usr/local/lib/vps-control-relay-agent/agent.py --version
sudo systemctl status vps-control-relay-agent
```

**Параметры подключения.** Вывод содержит секретный токен.

```bash
sudo python3 /usr/local/lib/vps-control-relay-agent/credentials.py
```

**Проверки.** Зависимости перечислены в [dependencies.json](dependencies.json).

```bash
python3 -m pip install -r scripts/requirements-build.txt
python3 -m unittest discover -s tests -p '*_test.py'
```

**Удаление.** Удаляет агент и его данные.

```bash
sudo bash protocol-images/relay-agent/uninstall.sh
```

## EN

TCP/UDP forwarding with an authenticated API. Requirements: Debian/Ubuntu,
Python 3.11+, systemd, public IPv4 and root.

**Install.** Run inside an authenticated clone.

```bash
sudo bash install.sh --public-ip PUBLIC_IPV4
```

**Version and status.**

```bash
sudo python3 /usr/local/lib/vps-control-relay-agent/agent.py --version
sudo systemctl status vps-control-relay-agent
```

**Connection settings.** Output contains a secret token.

```bash
sudo python3 /usr/local/lib/vps-control-relay-agent/credentials.py
```

**Tests.** Dependencies are listed in [dependencies.json](dependencies.json).

```bash
python3 -m pip install -r scripts/requirements-build.txt
python3 -m unittest discover -s tests -p '*_test.py'
```

**Remove.** Deletes the agent and its data.

```bash
sudo bash protocol-images/relay-agent/uninstall.sh
```

[MIT](LICENSE)
