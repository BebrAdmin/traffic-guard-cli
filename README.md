# TrafficGuard CLI

Утилита для фильтрации входящих IPv4- и IPv6-пакетов по спискам адресов и сетей. Основана на [TrafficGuard 0.0.5](https://github.com/dotX12/traffic-guard/tree/0594f8241a37d20876ebafada6e80ca2fa597900), коммит `0594f82`. Фильтрация выполняется в ядре через iptables и ipset. Управление, статус и просмотр журналов доступны в одной команде `traffic-guard`.

## Содержание

- [Сборка и установка](#сборка-и-установка)
- [Быстрый старт](#быстрый-старт)
- [Команды](#команды)
- [Совместимость](#совместимость)
- [Логирование](#логирование)
- [Системные файлы и удаление](#системные-файлы-и-удаление)
- [Тестирование](#тестирование)
- [Лицензия](#лицензия)

## Сборка и установка

### Из публичного GitHub Release

После публикации релиза дождитесь, пока в Assets появятся `install.sh`, бинарники и `checksums.txt`. GitHub Actions подставляет в релизный установщик имя репозитория и тег. Установщик выбирает бинарник по архитектуре и проверяет SHA-256.

Только установить или обновить программу:

```bash
set -o pipefail
curl -fsSL https://github.com/BebrAdmin/traffic-guard-cli/releases/latest/download/install.sh | sudo bash
```

Установить и применить профиль **Comprehensive** с логированием:

```bash
set -o pipefail
curl -fsSL https://github.com/BebrAdmin/traffic-guard-cli/releases/latest/download/install.sh |
  sudo bash -s -- --start-comprehensive
```

Для установки конкретной версии используйте URL вида `https://github.com/BebrAdmin/traffic-guard-cli/releases/download/v0.1.1/install.sh`. Эти команды берут установщик из **Assets**. Для запуска шаблона непосредственно из дерева исходников по-прежнему доступны `--binary` и `TRAFFIC_GUARD_REPO`. Если запускаете применение по SSH, при доступной настройке sudo используйте `sudo --preserve-env=SSH_CONNECTION bash -s -- --start-comprehensive`, чтобы проверка адреса SSH-клиента получила нужную переменную.

### Вручную из локальной копии

Установить готовый бинарник на Linux x86-64:

```bash
(cd dist && grep '  traffic-guard-linux-amd64$' checksums.txt | sha256sum -c -) &&
  sudo bash install.sh --binary ./dist/traffic-guard-linux-amd64
```

Установить локальный бинарник и сразу применить профиль:

```bash
sudo bash install.sh --binary ./dist/traffic-guard-linux-amd64 --start-comprehensive
```

После любой установки без профиля запустите его отдельно:

```bash
sudo traffic-guard start comprehensive --enable-logging
sudo traffic-guard status --verbose
```

Для применения тех же двух источников через исходный интерфейс:

```bash
sudo traffic-guard full \
  -u https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/government_networks.list \
  -u https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/antiscanner.list \
  --enable-logging
```

Используйте Go версии из go.mod для локальной сборки x86-64:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/traffic-guard-linux-amd64 ./cmd
sudo bash install.sh --binary ./dist/traffic-guard-linux-amd64
traffic-guard version
```

Другие цели — `GOARCH=arm64`, `GOARCH=386` и `GOARCH=arm GOARM=6`. Для готовых артефактов сверяйте нужный бинарник с `dist/checksums.txt`. Установщик размещает бинарник в `/usr/local/bin/traffic-guard`. Повторный запуск заменяет бинарник отдельно от правил и сохранённого профиля.

Установщик генерирует Bash completion из установленного бинарника в `/usr/share/bash-completion/completions/traffic-guard`. Если загрузчик bash-completion активен, подсказки доступны в новой Bash-сессии без изменений `.bashrc`. Генератор для ручной настройки других оболочек доступен через `traffic-guard completion --help`.


## Быстрый старт

```bash
sudo traffic-guard
sudo traffic-guard start comprehensive --enable-logging
sudo traffic-guard status --verbose
```

Без аргументов в терминале открывается меню, при перенаправленном stdin выводится справка. Цвет зависит от терминала. `NO_COLOR=1` и `TERM=dumb` дают монохромный вывод. В подменю `0` возвращает назад, в главном меню завершает сеанс. Ctrl+C во время потока журнала возвращает в подменю логов. Меню использует отдельный экран терминала. Подробные результаты показываются с доступом к прокрутке и остаются до Enter.

`antiscanner` использует [список сканеров](https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/antiscanner.list), `government` — [список government networks](https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/government_networks.list), `comprehensive` — оба. Для `custom` укажите собственные источники через повторяемый `-u`.

```bash
sudo traffic-guard start custom -u file:///absolute/path/networks.list --enable-logging=false
sudo traffic-guard full -u https://example.com/ipv4.list -u https://example.com/ipv6.list --enable-logging
```

Поддерживаются HTTP(S) и абсолютные URL `file:///`. Записи IP/CIDR нормализуются и объединяются без дубликатов. Недоступный, пустой, некорректный источник и совпадение с адресом SSH-клиента из `SSH_CONNECTION` останавливают применение до замены наборов. Для этой проверки при необходимости сохраняйте переменную при запуске через sudo.

## Команды

| Команда | Действие |
|---|---|
| `help`, `version`, `presets` | Меню, справка, версия и доступные профили |
| `start [PROFILE]` | Применить встроенный или ранее сохранённый профиль. Новые пресеты по умолчанию включают логирование |
| `full -u URL` | Совместимая команда. Обязателен хотя бы один `-u`, логирование по умолчанию выключено |
| `restart`, `update` | Заново загрузить сохранённые источники и применить профиль |
| `stop` | Убрать живые переходы в цепочку, сохранив наборы, профиль и настройку автозагрузки |
| `enable`, `disable` | Изменить восстановление при загрузке. Существующие живые переходы сохраняются |
| `status [--verbose]` | Живая фильтрация, автозагрузка, профиль, правила логирования, доставка логов и агрегация |
| `logs [aggregate / ipv4 / ipv6 / service]` | Просмотр CSV, пакетных логов и журнала агрегатора |
| `aggregator status`, `aggregator logs` | Состояние таймера и журнал oneshot-службы |
| `doctor [--network]` | Проверка окружения. Фиды скачиваются только по запросу `--network` |
| `reset [--yes]` | Снять управляемую конфигурацию, сохранив бинарник и логи |
| `uninstall [--yes] [--remove-binary] [--remove-logs]` | Снять управляемые компоненты, по флагам удалить бинарник или логи |

После временного `stop` защита может вернуться при перезагрузке или при reload активного UFW с сохранённым блоком. Для постоянной остановки выполните `disable`, затем `stop`, либо выберите **Stop persistently** в меню. Профиль остаётся доступен для повторного применения.

В Maintenance обычный сброс и обычный uninstall объединены в одно действие. Обе прямые команды сохранены. Полное удаление предлагает выбрать судьбу логов и требует отдельного подтверждения.

## Совместимость

| Окружение | Поведение |
|---|---|
| UFW активен | Живые переходы в UFW; восстановление из помеченных блоков в `before.rules` и `before6.rules` |
| UFW установлен, но выключен | Прямые переходы INPUT и управляемые файлы boot restore. Если впоследствии включаете UFW, повторите `traffic-guard start` для переноса переходов в UFW |
| UFW отсутствует | Прямые переходы INPUT; для восстановления используется netfilter-persistent |
| systemd работает | Доступны boot restore и плановая агрегация |
| systemd недоступен | Явно запустите `start PROFILE --runtime-only --enable-logging=false` или `full -u URL --runtime-only`. Нужны установленные iptables и ipset и доступ к netfilter |
| IPv4 и IPv6 доступны | Полный двухстековый режим |
| IPv6 отключён только в UFW | Трафик IPv6 фильтруется через прямой INPUT при доступной таблице ядра |
| IPv6 отключён в ядре или таблица недоступна | Применение останавливается до замены рабочих наборов. Отдельный IPv4-only режим отсутствует |

`--runtime-only` пропускает запись boot-конфигурации при применении. На машине с ранее включённым boot restore используйте `disable` для снятия старых сохранённых правил. Смена бэкенда внешним администратором требует повторного применения профиля. WiFi, прокси и контейнерный трафик фильтруются только в той мере, в которой они используют управляемую входящую цепочку INPUT.

## Логирование

Пакетные правила LOG сохраняют исходные ограничения 10 сообщений в минуту и burst 5 на семейство. Rsyslog записывает `/var/log/iptables-scanners-ipv4.log` и `/var/log/iptables-scanners-ipv6.log`. Агрегатор обновляет `/var/log/iptables-scanners-aggregate.csv` через systemd, с интервалом порядка **30 секунд** после активации и с учётом времени выполнения. Формат CSV остаётся `IP_TYPE|IP_ADDRESS|ASN|NETNAME|COUNT|LAST_SEEN`. WHOIS используется для необязательного обогащения ASN и NETNAME.

```bash
sudo traffic-guard logs                         # поток CSV
sudo traffic-guard logs --lines 50              # последние 50 строк CSV
sudo traffic-guard logs ipv4 --lines 20          # снимок IPv4
sudo traffic-guard logs ipv6 --follow            # поток с учётом ротации
sudo traffic-guard aggregator logs --follow    # journal
```

Для явно выбранного журнала по умолчанию показывается снимок. Флаг `--follow` переключает его в поток. Успешная oneshot-служба может быть `inactive` между запусками; главное меню показывает **Healthy**, когда таймер активен и уже есть успешное завершение. Подробный статус показывает дату или интервал до следующего запуска, когда systemd его публикует.

## Системные файлы и удаление

Живые цепочки `SCANNERS-BLOCK` и наборы `SCANNERS-BLOCK-V4/V6` совместимы с предыдущими установками. Профиль хранится в `/etc/traffic-guard/profile.json`. Для загрузки используются применимые файлы UFW, netfilter-persistent и `antiscan-ipset-restore.service`. Для логирования используются существующие пути rsyslog, logrotate, `antiscan-aggregate.service` и `antiscan-aggregate.timer`.

```bash
sudo traffic-guard reset --yes
sudo traffic-guard uninstall --yes --remove-binary
sudo traffic-guard uninstall --yes --remove-binary --remove-logs
```

Удаляются собственные правила, блоки и записи наборов. Остальные строки `/etc/ipset.conf` и файлов netfilter-persistent сохраняются, как и настройки UFW и установленные системные пакеты.

## Тестирование

```bash
go test ./...
go vet ./...
# Сетевой сценарий предназначен для выделенной VM или отдельного namespace с собственной ФС
sudo bash tests/integration/full_uninstall_flow.sh
```

Сценарий проверяет управление UFW и жизненный цикл исходных команд, поэтому используйте выделенное тестовое окружение. Для передачи готового бинарника задайте `TRAFFIC_GUARD_BIN` с абсолютным путём.

Фактические результаты, вывод терминала и размер сборки приведены в [отчёте о проверке](TESTING.md).

## Лицензия

MIT. [Лицензия и авторство оригинального проекта](LICENSE).
