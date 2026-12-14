[🏠 Relay Agent](../README.md) · [📚 Documentation / Документация](README.md)

---

# Updates and channels / Обновления и каналы

## EN

`aske312/agent-relay` is public. Compatible panels read signed packages over HTTPS
without a GitHub token or deploy key. Manage installation, update channel and
automatic updates in the panel. An Agent retains its authenticated panel-delivery
access; making the source public does not grant node control to other users.

Stable and test are separate delivery channels. A channel setting, a source
commit and a published package do not prove installation. Check the node's
installed version, update status and forwarding after an update.

Source/download/verification failures reject the update. The installer preserves
node identity, certificates, routes and activation state, and attempts runtime
restoration on a failed health check. This recovery is distinct from selecting
an arbitrary older release; controller delivery rejects version downgrades.
Keep protected backups for recovery and inspect an ambiguous or failed operation
before retrying it. Do not copy controller GitHub credentials onto nodes.

## RU

`aske312/agent-relay` публичный. Совместимые панели получают подписанные пакеты по HTTPS
без GitHub token и deploy key. Управляйте установкой, каналом и автообновлением
через панель. Agent сохраняет свой защищённый доступ к поставке панели;
публичность исходников не открывает другим пользователям управление узлом.

Stable и test — разные каналы поставки. Выбор канала, коммит исходников и
опубликованный пакет не доказывают установку. После обновления проверьте
установленную версию узла, состояние операции и пересылку трафика.

Ошибка источника, загрузки или проверки отклоняет обновление. Установщик
сохраняет идентичность, сертификаты, маршруты и состояние пересылки; при
неудачной проверке запуска пытается восстановить runtime. Такое восстановление
отличается от выбора произвольного старого выпуска: поставка через контроллер
отклоняет понижение версии. Храните защищённые резервные копии и проверяйте
неопределённый или ошибочный результат до повторной попытки. Не копируйте
GitHub-доступы контроллера на узлы.
