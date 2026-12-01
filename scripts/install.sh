#!/bin/sh
# EMPRIT installer (Linux, macOS).
#
#   sudo ./scripts/install.sh                                  interactive
#   sudo ./scripts/install.sh --email you@example.com --name "Your Name" \
#        --public-url https://emprit.example.com --yes         unattended
#
# Steps: 1) checks and installs the dependencies (Docker Engine + Compose plugin, openssl, curl)
#        2) creates .env with freshly generated secrets   3) builds and starts the stack
#        4) creates the first Superadmin with a TEMPORARY password, printed once on this terminal.
# The temporary password is never written to a file or log; it must be replaced at first sign-in
# (after mandatory MFA enrolment) and expires unused after --valid-hours (default 24).
# Re-running the installer is safe: an existing .env and existing Superadmins are kept.
set -eu
cd "$(dirname "$0")/.."

EMAIL=""; NAME=""; PUBLIC_URL=""; YES=0; SKIP_DEPS=0; VALID_HOURS=24
usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --email) EMAIL="$2"; shift 2;;
    --name) NAME="$2"; shift 2;;
    --public-url) PUBLIC_URL="$2"; shift 2;;
    --valid-hours) VALID_HOURS="$2"; shift 2;;
    --yes|-y) YES=1; shift;;
    --skip-deps) SKIP_DEPS=1; shift;;
    -h|--help) usage 0;;
    *) echo "Unknown option: $1" >&2; usage 2;;
  esac
done

say()  { printf '\n\033[1m== %s\033[0m\n' "$1"; }
info() { printf '   %s\n' "$1"; }
die()  { printf '\nERROR: %s\n' "$1" >&2; exit 1; }
SUDO=""
if [ "$(id -u)" -ne 0 ]; then command -v sudo >/dev/null 2>&1 && SUDO="sudo"; fi
need_root() { [ "$(id -u)" -eq 0 ] || [ -n "$SUDO" ] || die "installing dependencies needs root (run with sudo) or use --skip-deps"; }

# ------------------------------------------------------------------ 1. dependencies
say "Checking dependencies"
OS="$(uname -s)"
have_compose() { docker compose version >/dev/null 2>&1; }

install_docker_linux() {
  need_root
  [ -r /etc/os-release ] || die "cannot detect the Linux distribution; install Docker Engine + Compose plugin manually"
  . /etc/os-release
  family="${ID_LIKE:-} $ID"
  case "$family" in
    *debian*|*ubuntu*)
      repo_id="$ID"; [ "$ID" = "ubuntu" ] || [ "$ID" = "debian" ] || repo_id="$(echo "$ID_LIKE" | grep -q ubuntu && echo ubuntu || echo debian)"
      codename="${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}"
      [ -n "$codename" ] || die "cannot determine the release codename"
      $SUDO apt-get update -qq
      $SUDO apt-get install -y -qq ca-certificates curl gnupg openssl >/dev/null
      $SUDO install -m 0755 -d /etc/apt/keyrings
      $SUDO curl -fsSL "https://download.docker.com/linux/$repo_id/gpg" -o /etc/apt/keyrings/docker.asc
      $SUDO chmod a+r /etc/apt/keyrings/docker.asc
      echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$repo_id $codename stable" \
        | $SUDO tee /etc/apt/sources.list.d/docker.list >/dev/null
      $SUDO apt-get update -qq
      $SUDO apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
      ;;
    *rhel*|*fedora*|*centos*)
      repo="centos"; [ "$ID" = "fedora" ] && repo="fedora"
      $SUDO dnf -y -q install dnf-plugins-core curl openssl >/dev/null
      $SUDO dnf config-manager --add-repo "https://download.docker.com/linux/$repo/docker-ce.repo" >/dev/null 2>&1 \
        || $SUDO dnf config-manager addrepo --from-repofile="https://download.docker.com/linux/$repo/docker-ce.repo"
      $SUDO dnf -y -q install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
      ;;
    *) die "unsupported distribution '$ID': install Docker Engine 24+ with the Compose plugin, then re-run with --skip-deps";;
  esac
  $SUDO systemctl enable --now docker >/dev/null
  if [ -n "${SUDO_USER:-}" ] && ! id -nG "$SUDO_USER" | grep -qw docker; then
    $SUDO usermod -aG docker "$SUDO_USER" && info "added $SUDO_USER to the docker group (takes effect at next login)"
  fi
}

if command -v docker >/dev/null 2>&1 && have_compose; then
  info "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo '?') with Compose $(docker compose version --short 2>/dev/null)"
elif [ "$SKIP_DEPS" -eq 1 ]; then
  die "Docker with the Compose plugin is required (--skip-deps was given)"
elif [ "$OS" = "Darwin" ]; then
  die "install Docker Desktop for Mac (https://docs.docker.com/desktop/ or 'brew install --cask docker'), start it, then re-run"
else
  info "Docker Engine / Compose plugin not found: installing from the official Docker repository"
  install_docker_linux
  have_compose || die "Docker Compose plugin still not available"
fi
for tool in openssl curl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    [ "$SKIP_DEPS" -eq 0 ] && [ "$OS" = "Linux" ] || die "$tool is required"
    need_root
    if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get install -y -qq "$tool" >/dev/null; else $SUDO dnf -y -q install "$tool" >/dev/null; fi
  fi
done
docker info >/dev/null 2>&1 || die "the Docker daemon is not running or this user cannot reach it (start Docker, or run with sudo)"

# resources (warnings only)
if [ "$OS" = "Linux" ]; then
  mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
  [ "$mem_mb" -ge 7500 ] || info "WARNING: ${mem_mb} MB RAM; 8 GB is recommended"
fi
disk_gb=$(df -Pk . | awk 'NR==2 {print int($4/1048576)}')
[ "$disk_gb" -ge 20 ] || info "WARNING: ${disk_gb} GB free disk; 50 GB is recommended"

# ------------------------------------------------------------------ 2. configuration
say "Configuration"
if [ -f .env ]; then
  info ".env exists: keeping its secrets"
else
  sh scripts/generate-env.sh >/dev/null
  info "generated .env with new secrets (chmod 600). Keep a copy of EMPRIT_DATA_KEY with your backups."
fi
if [ -z "$PUBLIC_URL" ] && [ "$YES" -eq 0 ] && [ -t 0 ]; then
  cur="$(grep -E '^EMPRIT_PUBLIC_URL=' .env | cut -d= -f2-)"
  printf '   Public URL users will open [%s]: ' "$cur"; read -r PUBLIC_URL || true
fi
if [ -n "$PUBLIC_URL" ]; then
  case "$PUBLIC_URL" in https://*) ;; *) die "--public-url must start with https://";; esac
  host="$(echo "$PUBLIC_URL" | sed -E 's#^https://([^/:]+).*#\1#')"
  sed -i.bak -e "s#^EMPRIT_PUBLIC_URL=.*#EMPRIT_PUBLIC_URL=$PUBLIC_URL#" -e "s#^EMPRIT_TLS_CN=.*#EMPRIT_TLS_CN=$host#" .env && rm -f .env.bak
  chmod 600 .env
  info "public URL: $PUBLIC_URL"
fi

# ------------------------------------------------------------------ 3. build and start
say "Building and starting EMPRIT (first build takes several minutes)"
docker compose up -d --build
info "waiting for the services to become healthy"
i=0
until [ "$(docker compose ps --format '{{.Service}} {{.Status}}' | grep -E '^(api|web|worker) ' | grep -c 'healthy')" -ge 3 ]; do
  i=$((i+1)); [ $i -le 120 ] || { docker compose ps; die "services did not become healthy within 10 minutes (see: docker compose logs api)"; }
  sleep 5
done
info "all core services are healthy"

# ------------------------------------------------------------------ 4. first Superadmin
say "First Superadmin"
CREATED=0
existing="$(docker compose exec -T api python -c "from sqlalchemy import func, select; from app.db import system_tx; from app.models import User
with system_tx() as db: print(db.scalar(select(func.count()).select_from(User).where(User.role == 'superadmin')))" 2>/dev/null | tail -1)"
if [ "${existing:-0}" -gt 0 ] 2>/dev/null; then
  info "a Superadmin already exists: none created. Additional administrators are invited from User Management."
else
  if [ -z "$EMAIL" ] && [ -t 0 ]; then printf '   Superadmin email: '; read -r EMAIL; fi
  if [ -z "$NAME" ] && [ -t 0 ]; then printf '   Superadmin full name: '; read -r NAME; fi
  [ -n "$EMAIL" ] && [ -n "$NAME" ] || die "--email and --name are required for the first Superadmin"
  echo
  # printed straight to this terminal only (not captured, not logged)
  docker compose exec -T api python -m app.cli create-superadmin --email "$EMAIL" --name "$NAME" \
    --temporary-password --valid-hours "$VALID_HOURS" --if-none
  CREATED=1
fi

URL="$(grep -E '^EMPRIT_PUBLIC_URL=' .env | cut -d= -f2-)"
say "Done"
info "Open: $URL"
[ "$CREATED" -eq 1 ] && info "Sign in with the email and temporary password above, enrol MFA, then set your own password."
info "Before production: ./scripts/preflight.sh (TLS certificate, SMTP, backups) — see docs/operations.md"
