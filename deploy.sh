#!/usr/bin/env bash
#
# deploy.sh — GHOST OSINT Engine op osintserver.abelsoftware123.com
#
# Doet alles in één keer, zonder vragen, zonder wachtwoord of gebruikersnaam:
#   - installeert pakketten (python3, venv, nginx, certbot, rsync)
#   - kopieert de app naar /opt/osint en zet een venv + dependencies op
#   - maakt de systemd-service  osint.service
#   - zet nginx als reverse proxy neer voor osintserver.abelsoftware123.com
#   - vraagt een HTTPS-certificaat aan met certbot (zonder e-mailadres)
#
# Gebruik (als root, bv. via de Strato VNC console):
#   ./deploy.sh              = volledige deploy (zelfde als "install")
#   ./deploy.sh install      Volledige deploy / update (idempotent)
#   ./deploy.sh start|stop|restart|status|logs
#   ./deploy.sh uninstall    Verwijdert service + nginx-site (bestanden blijven)
#
set -euo pipefail

# ---------- Configuratie ----------
DOMAIN="osintserver.abelsoftware123.com"
SERVER_IP="95.98.49.233"
APP_NAME="osint"
SERVICE_NAME="osint.service"
APP_PORT="5001"                       # moet gelijk zijn aan de poort in api.py
INSTALL_DIR="/opt/${APP_NAME}"
SERVICE_USER="${APP_NAME}"            # dedicated systeemgebruiker, geen login, geen wachtwoord

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}"
NGINX_AVAILABLE="/etc/nginx/sites-available/${DOMAIN}"
NGINX_ENABLED="/etc/nginx/sites-enabled/${DOMAIN}"

export DEBIAN_FRONTEND=noninteractive

# ---------- Helpers ----------
log()  { echo -e "\033[1;32m[deploy]\033[0m $*"; }
warn() { echo -e "\033[1;33m[deploy]\033[0m $*"; }
err()  { echo -e "\033[1;31m[deploy]\033[0m $*" >&2; }

require_root() {
    if [[ $EUID -ne 0 ]]; then
        err "Draai dit script als root (je zit in de VNC console, of gebruik sudo)."
        exit 1
    fi
}

# ---------- Stappen ----------
install_packages() {
    log "Pakketten installeren..."
    apt-get update -qq
    apt-get install -y -qq python3 python3-venv python3-pip rsync curl nginx certbot python3-certbot-nginx
}

setup_app() {
    if [[ ! -f "${SCRIPT_DIR}/api.py" ]]; then
        err "api.py niet gevonden naast deploy.sh (${SCRIPT_DIR})."
        exit 1
    fi

    if ! id "${SERVICE_USER}" &>/dev/null; then
        log "Systeemgebruiker '${SERVICE_USER}' aanmaken (geen login, geen wachtwoord)..."
        useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
    fi

    log "Bestanden kopiëren naar ${INSTALL_DIR}..."
    mkdir -p "${INSTALL_DIR}"
    rsync -a --delete \
        --exclude 'venv' --exclude '__pycache__' --exclude '*.pyc' \
        --exclude '.git' --exclude '.env' \
        "${SCRIPT_DIR}/" "${INSTALL_DIR}/"

    # Frontend wijst hardcoded naar osint.abelsoftware123.com; laat hem dezelfde host gebruiken.
    sed -i "s#apiBase: 'https://osint.abelsoftware123.com'#apiBase: ''#" "${INSTALL_DIR}/script.js"

    if [[ ! -d "${INSTALL_DIR}/venv" ]]; then
        log "Virtualenv aanmaken..."
        python3 -m venv "${INSTALL_DIR}/venv"
    fi
    log "Python dependencies installeren..."
    "${INSTALL_DIR}/venv/bin/pip" install --upgrade pip --quiet
    "${INSTALL_DIR}/venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt" --quiet

    chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}"
    chmod -R u+rwX,go+rX,go-w "${INSTALL_DIR}"
}

write_service() {
    log "Service schrijven: ${SERVICE_FILE}"
    cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=GHOST OSINT Engine (${DOMAIN})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
Environment=PYTHONUNBUFFERED=1
ExecStart=${INSTALL_DIR}/venv/bin/python3 ${INSTALL_DIR}/api.py
Restart=on-failure
RestartSec=3

# --- Hardening ---
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${INSTALL_DIR}
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" >/dev/null
    systemctl restart "${SERVICE_NAME}"
}

write_nginx() {
    log "nginx-site schrijven voor ${DOMAIN}..."
    cat > "${NGINX_AVAILABLE}" <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN};

    # Frontend (alleen deze bestanden worden uit de installatiemap geserveerd)
    root ${INSTALL_DIR};
    index index.html;
    location = / { try_files /index.html =404; }
    location = /index.html { try_files /index.html =404; }
    location = /style.css { try_files /style.css =404; }
    location = /script.js { try_files /script.js =404; }

    # API (streaming NDJSON, niet bufferen)
    location = /status {
        proxy_pass http://127.0.0.1:${APP_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }

    location = /scan {
        proxy_pass http://127.0.0.1:${APP_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;

        # Server-Sent Events (live scanresultaten) mogen niet gebufferd worden
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
EOF
    ln -sf "${NGINX_AVAILABLE}" "${NGINX_ENABLED}"
    nginx -t
    systemctl enable nginx >/dev/null
    systemctl reload nginx || systemctl restart nginx
}

setup_https() {
    local resolved
    resolved="$(getent ahostsv4 "${DOMAIN}" | awk '{print $1; exit}' || true)"
    if [[ "${resolved}" != "${SERVER_IP}" ]]; then
        warn "DNS: ${DOMAIN} wijst naar '${resolved:-niets}', verwacht ${SERVER_IP}."
        warn "Zet bij Strato een A-record  ${DOMAIN} -> ${SERVER_IP}  en draai daarna opnieuw: ./deploy.sh install"
        warn "HTTPS wordt nu overgeslagen; de site draait wel op http://${DOMAIN}"
        return 0
    fi
    log "HTTPS-certificaat aanvragen met certbot..."
    if certbot --nginx -d "${DOMAIN}" \
            --non-interactive --agree-tos --register-unsafely-without-email --redirect; then
        log "HTTPS actief op https://${DOMAIN}"
    else
        warn "certbot is mislukt (staan poort 80/443 open in firewall/router?). Probeer later opnieuw."
    fi
}

cmd_install() {
    require_root
    install_packages
    setup_app
    write_service
    write_nginx
    setup_https
    log "Klaar. Open https://${DOMAIN}  (of http://${SERVER_IP}:${APP_PORT} direct)"
    cmd_status
}

cmd_start()   { require_root; systemctl start   "${SERVICE_NAME}"; cmd_status; }
cmd_stop()    { require_root; systemctl stop    "${SERVICE_NAME}"; log "Service gestopt."; }
cmd_restart() { require_root; systemctl restart "${SERVICE_NAME}"; cmd_status; }
cmd_logs()    { journalctl -u "${SERVICE_NAME}" -f; }

cmd_status() {
    systemctl status "${SERVICE_NAME}" --no-pager || true
    echo ""
    if command -v curl &>/dev/null; then
        sleep 1
        curl -s -o /dev/null -w "Health check: HTTP %{http_code}\n" "http://127.0.0.1:${APP_PORT}/status" \
            || warn "Kon health endpoint niet bereiken."
    fi
}

cmd_uninstall() {
    require_root
    warn "Service en nginx-site verwijderen (bestanden in ${INSTALL_DIR} blijven staan)..."
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
    rm -f "${SERVICE_FILE}" "${NGINX_ENABLED}" "${NGINX_AVAILABLE}"
    systemctl daemon-reload
    systemctl reload nginx 2>/dev/null || true
    log "Verwijderd. Handmatig opruimen: rm -rf ${INSTALL_DIR}; userdel ${SERVICE_USER}"
}

# ---------- Entry point ----------
case "${1:-install}" in
    install)   cmd_install ;;
    start)     cmd_start ;;
    stop)      cmd_stop ;;
    restart)   cmd_restart ;;
    status)    cmd_status ;;
    logs)      cmd_logs ;;
    uninstall) cmd_uninstall ;;
    *) echo "Gebruik: ./deploy.sh [install|start|stop|restart|status|logs|uninstall]"; exit 1 ;;
esac
