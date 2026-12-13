<div align="center">

# 🔁 Relay Agent

### TCP / UDP forwarding · Authenticated control

Independent service · Signed updates · Panel integration

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white) ![Platform](https://img.shields.io/badge/Platform-Linux-333333?style=flat-square&logo=linux&logoColor=white) ![Service](https://img.shields.io/badge/Service-systemd-6B7280?style=flat-square) [![License](https://img.shields.io/badge/License-MIT-2563EB?style=flat-square)](LICENSE)

[English](#en) · [Русский](#ru) · [📚 Documentation](docs/README.md) · [📦 Releases](https://github.com/aske312/agent-relay/releases) · [1.7.5](protocol-images/relay-agent/manifest.json)

</div>

---

## EN

TCP/UDP forwarding with an authenticated API. Requirements: Debian/Ubuntu,
Python 3.11+, systemd, public IPv4 and root.
There is no standalone web panel; control is provided through the authenticated
API and a compatible panel. See [updates and channels](docs/UPDATES.md).

### ✨ At a glance

| Feature | Use |
| --- | --- |
| 🔀 Forwarding | TCP and UDP traffic through Agent nodes |
| 🔐 Control | Authenticated API managed from a panel |
| 📦 Delivery | Verified signed packages and separate update channels |

<a id="en-install"></a>

### 🚀 Install

Run inside an authenticated clone.

```bash
sudo bash install.sh --public-ip PUBLIC_IPV4
```

<a id="en-status"></a>

### ⚙️ Version and status

```bash
sudo python3 /usr/local/lib/vps-control-relay-agent/agent.py --version
sudo systemctl status vps-control-relay-agent
```

<a id="en-credentials"></a>

### 🔑 Connection settings

Output contains a secret token.

```bash
sudo python3 /usr/local/lib/vps-control-relay-agent/credentials.py
```

<a id="en-checks"></a>

### 🧪 Checks

Dependencies are listed in [dependencies.json](dependencies.json).

```bash
python3 -m pip install -r scripts/requirements-build.txt
python3 -m unittest discover -s tests -p '*_test.py'
```

<a id="en-remove"></a>

### 🧹 Remove

Deletes the agent and its data.

```bash
sudo bash protocol-images/relay-agent/uninstall.sh
```

---

## RU

Пересылка TCP/UDP с защищённым API. Требования: Debian/Ubuntu,
Python 3.11+, systemd, публичный IPv4 и root.
Отдельного веб-интерфейса нет; управление — через защищённый API и совместимую
панель. См. [обновления и каналы](docs/UPDATES.md#ru).

### ✨ Возможности

| Возможность | Назначение |
| --- | --- |
| 🔀 Пересылка | TCP- и UDP-трафик через узлы Agent |
| 🔐 Управление | Защищённый API, доступный из панели |
| 📦 Поставка | Проверяемые подписанные пакеты и отдельные каналы обновлений |

<a id="ru-install"></a>

### 🚀 Установка

Выполните в авторизованно клонированном репозитории.

```bash
sudo bash install.sh --public-ip PUBLIC_IPV4
```

<a id="ru-status"></a>

### ⚙️ Версия и состояние

```bash
sudo python3 /usr/local/lib/vps-control-relay-agent/agent.py --version
sudo systemctl status vps-control-relay-agent
```

<a id="ru-credentials"></a>

### 🔑 Параметры подключения

Вывод содержит секретный токен.

```bash
sudo python3 /usr/local/lib/vps-control-relay-agent/credentials.py
```

<a id="ru-checks"></a>

### 🧪 Проверки

Зависимости перечислены в [dependencies.json](dependencies.json).

```bash
python3 -m pip install -r scripts/requirements-build.txt
python3 -m unittest discover -s tests -p '*_test.py'
```

<a id="ru-remove"></a>

### 🧹 Удаление

Удаляет агент и его данные.

```bash
sudo bash protocol-images/relay-agent/uninstall.sh
```

---

[MIT](LICENSE)
