#!/usr/bin/env bash

set -e

# Цвета для вывода
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Константы
RELEASE_REPO='@RELEASE_REPO@'
RELEASE_TAG='@RELEASE_TAG@'
REPO="${TRAFFIC_GUARD_REPO:-$RELEASE_REPO}"
LOCAL_BINARY=""
STAGE=""
BINARY_NAME="traffic-guard"
INSTALL_DIR="/usr/local/bin"
LATEST_RELEASE_URL="https://github.com/${REPO}/releases/latest/download"
DEV_MODE=false
START_COMPREHENSIVE=false

# Функция для вывода сообщений
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1" >&2
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1" >&2
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

# Проверка прав root
check_root() {
    if [ "$EUID" -ne 0 ]; then
        log_error "Необходимо запустить скрипт с правами root (sudo)"
        exit 1
    fi
}

# Определение архитектуры и ОС
detect_system() {
    local os=""
    local arch=""

    # Определение ОС
    case "$(uname -s)" in
        Linux*)
            os="linux"
            ;;
        *)
            log_error "Неподдерживаемая ОС: $(uname -s). Поддерживается только Linux"
            exit 1
            ;;
    esac

    # Определение архитектуры
    case "$(uname -m)" in
        x86_64|amd64)
            arch="amd64"
            ;;
        i386|i686)
            arch="386"
            ;;
        armv7l|armv6l)
            arch="arm"
            ;;
        aarch64|arm64)
            arch="arm64"
            ;;
        *)
            log_error "Неподдерживаемая архитектура: $(uname -m)"
            exit 1
            ;;
    esac

    echo "${os}-${arch}"
}

# Получение последнего релиза (включая pre-release если --dev)
get_latest_release_tag() {
    local api_url="https://api.github.com/repos/${REPO}/releases"

    if [ "$DEV_MODE" = true ]; then
        log_info "Режим DEV: поиск последнего релиза (включая pre-release)..."
        api_url="${api_url}?per_page=1"
    else
        api_url="${api_url}/latest"
    fi

    local tag=""
    if command -v curl &> /dev/null; then
        tag=$(curl -fsSL "${api_url}" | grep -o '"tag_name": *"[^"]*"' | head -1 | sed 's/"tag_name": *"\(.*\)"/\1/')
    elif command -v wget &> /dev/null; then
        tag=$(wget -qO- "${api_url}" | grep -o '"tag_name": *"[^"]*"' | head -1 | sed 's/"tag_name": *"\(.*\)"/\1/')
    else
        log_error "Не найден curl или wget. Установите один из них"
        exit 1
    fi

    if [ -z "$tag" ]; then
        log_error "Не удалось определить версию релиза"
        exit 1
    fi

    echo "$tag"
}

# Fetch the asset and its release checksum into a private directory.
fetch() {
    if command -v curl >/dev/null; then
        curl -fsSL "$1" -o "$2"
    else
        wget -qO "$2" "$1"
    fi
}

download_binary() {
    local asset="${BINARY_NAME}-$1"
    local base="$LATEST_RELEASE_URL"
    if [ "$DEV_MODE" = true ]; then
        local tag
        tag=$(get_latest_release_tag) || return 1
        base="https://github.com/${REPO}/releases/download/${tag}"
    elif [[ "$REPO" == "$RELEASE_REPO" && "$RELEASE_TAG" != @* ]]; then
        base="https://github.com/$REPO/releases/download/$RELEASE_TAG"
    fi
    fetch "$base/$asset" "$STAGE/$asset" || return 1
    fetch "$base/checksums.txt" "$STAGE/checksums.txt" || return 1
    (cd "$STAGE" && awk -v asset="$asset" '$2 == asset || $2 == "*" asset { print; found++ } END { if (found != 1) exit 1 }' checksums.txt > selected.sha256 && sha256sum --strict -c selected.sha256) >&2 || return 1
    printf '%s\n' "$STAGE/$asset"
}

install_binary() {
    local source="$1"
    mkdir -p "$INSTALL_DIR"
    local target
    target=$(mktemp "$INSTALL_DIR/.traffic-guard.XXXXXXXX")
    if ! install -m 0755 -- "$source" "$target" || ! "$target" --version >&2 || ! mv -fT -- "$target" "$INSTALL_DIR/$BINARY_NAME"; then
        rm -f -- "$target"
        return 1
    fi
}

install_completion() {
    local dir=/usr/share/bash-completion/completions
    local target="$dir/traffic-guard" temp
    if ! mkdir -p "$dir" || ! temp=$(mktemp "$dir/.traffic-guard.XXXXXXXX"); then
        log_warn "Не удалось подготовить каталог Bash completion."
        return 0
    fi
    if { printf '# Installed by TrafficGuard CLI\n'; "$INSTALL_DIR/$BINARY_NAME" completion bash; } >"$temp" &&
       chmod 0644 "$temp" && mv -fT -- "$temp" "$target"; then
        if [ -r /usr/share/bash-completion/bash_completion ]; then
            log_info "Bash completion установлен. Откройте новую сессию Bash с включённым bash-completion."
        else
            log_info "Bash completion установлен. Для загрузки подсказок нужен активный bash-completion."
        fi
    else
        rm -f -- "$temp"
        log_warn "Не удалось установить Bash completion."
    fi
}

# Проверка установки
verify_installation() {
    local installed="$INSTALL_DIR/$BINARY_NAME" version
    if version=$("$installed" --version 2>&1); then
        log_info "${BINARY_NAME} успешно установлен"
        log_info "Версия: ${version}"
        log_info "Путь: $installed"
        return 0
    else
        log_error "Установка не удалась"
        return 1
    fi
}

# Вывод информации об использовании
show_usage() {
    log_info ""
    log_info "ВАЖНО: Откройте меню командой traffic-guard или выберите пресет через traffic-guard start"
    echo "" >&2
    log_info "Публичные списки доступны здесь:"
    echo "  https://github.com/shadow-netlab/traffic-guard-lists/tree/main" >&2
    log_info "Для получения полной справки:"
    echo "" >&2
    echo "  ${BINARY_NAME} --help" >&2
    echo "" >&2
}

# Вывод справки
show_help() {
    echo "Использование: $0 [OPTIONS]" >&2
    echo "" >&2
    echo "Опции:" >&2
    echo "  --binary PATH          Установить локальный бинарник" >&2
    echo "  --start-comprehensive  После установки применить Comprehensive с логированием" >&2
    echo "  --dev       Установить последний релиз (включая pre-release)" >&2
    echo "  --help      Показать эту справку" >&2
    echo "" >&2
    exit 0
}

# Парсинг аргументов
parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            --binary)
                [[ $# -ge 2 ]] || { log_error "Нужен путь после --binary"; exit 1; }
                LOCAL_BINARY="$2"
                shift 2
                ;;
            --dev)
                DEV_MODE=true
                shift
                ;;
            --start-comprehensive)
                START_COMPREHENSIVE=true
                shift
                ;;
            --help|-h)
                show_help
                ;;
            *)
                log_error "Неизвестный параметр: $1"
                echo "Используйте --help для справки" >&2
                exit 1
                ;;
        esac
    done
}

# Главная функция
main() {
    # Парсинг аргументов
    parse_args "$@"

    log_info "=== Установка Traffic Guard ==="
    if [ "$DEV_MODE" = true ]; then
        log_warn "Режим DEV: будет установлена последняя версия (включая pre-release)"
    fi
    echo "" >&2

    # Проверка прав
    check_root

    # Определение системы
    local platform=$(detect_system)
    log_info "Определена система: ${platform}"

    if [[ -n "$LOCAL_BINARY" ]]; then
        [[ -f "$LOCAL_BINARY" && "$DEV_MODE" == false ]] || { log_error "Нужен обычный файл и режим без --dev"; exit 1; }
        install_binary "$LOCAL_BINARY"
    else
        [[ "$REPO" =~ ^[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+$ && "${REPO,,}" != dotx12/traffic-guard ]] ||
            { log_error "Используйте install.sh из GitHub Release, --binary PATH или задайте TRAFFIC_GUARD_REPO"; exit 1; }
        STAGE=$(mktemp -d)
        trap 'rm -rf -- "$STAGE"' EXIT
        local downloaded
        downloaded=$(download_binary "$platform") || exit 1
        install_binary "$downloaded"
    fi

    install_completion

    # Проверка
    if verify_installation; then
        if [ "$START_COMPREHENSIVE" = true ]; then
            "$INSTALL_DIR/$BINARY_NAME" start comprehensive --enable-logging </dev/null
            return
        fi
        echo "" >&2
        show_usage
        exit 0
    else
        exit 1
    fi
}

# Запуск
main "$@"
