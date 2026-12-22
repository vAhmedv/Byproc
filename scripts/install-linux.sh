#!/usr/bin/env bash
# Single-command installer/uninstaller for Byproc on Linux (x86_64).
# Works across Debian, Ubuntu, Mint, Pop!_OS, Fedora, Arch, Manjaro, CachyOS,
# EndeavourOS, and openSUSE. Supports both local binary and curl | sudo bash.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/vAhmedv/Byproc/main/scripts/install-linux.sh | sudo bash
#   sudo ./scripts/install-linux.sh [path/to/byproc-engine]
#   sudo ./scripts/install-linux.sh --uninstall
set -euo pipefail

REPO="vAhmedv/Byproc"
ASSET_NAME="byproc-engine-linux-x86_64"
RELEASE_URL="https://github.com/${REPO}/releases/latest/download/${ASSET_NAME}"
BIN_DST="/usr/local/bin/byproc-engine"
LINK_DST="/usr/local/bin/byproc"
TMP_DIR=""

cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "Hata: Root yetkisi gerekli. Lütfen 'sudo' ile çalıştırın." >&2
  exit 1
fi

find_nft() {
  for p in "$(command -v nft 2>/dev/null || true)" /usr/sbin/nft /usr/bin/nft /sbin/nft; do
    if [ -n "$p" ] && [ -x "$p" ]; then
      echo "$p"
      return 0
    fi
  done
  return 1
}

pkg_install_hint() {
  local pkg="$1"
  if command -v apt-get >/dev/null 2>&1; then
    echo "sudo apt-get update && sudo apt-get install -y $pkg"
  elif command -v dnf >/dev/null 2>&1; then
    echo "sudo dnf install -y $pkg"
  elif command -v pacman >/dev/null 2>&1; then
    echo "sudo pacman -S --needed $pkg"
  elif command -v zypper >/dev/null 2>&1; then
    echo "sudo zypper install -y $pkg"
  else
    echo "Lütfen paket yöneticinizle '$pkg' paketini kurun."
  fi
}

if [ "${1:-}" = "--uninstall" ]; then
  if [ -x "$BIN_DST" ]; then
    "$BIN_DST" --uninstall-service || true
  else
    NFT_BIN="$(find_nft || true)"
    if [ -n "$NFT_BIN" ]; then
      "$NFT_BIN" delete table inet byproc 2>/dev/null || true
    fi
  fi
  rm -f "$LINK_DST" "$BIN_DST"
  echo "Byproc temiz şekilde kaldırıldı. (Ayar dosyaları: /etc/byproc/)"
  exit 0
fi

# 1. Architecture check (static musl build targets x86_64).
ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ] && [ "$ARCH" != "amd64" ]; then
  echo "Hata: Hazır Byproc Linux ikilisi şu an yalnızca x86_64 (amd64) içindir (algılanan: $ARCH)." >&2
  echo "Kaynaktan derlemek için: cargo build --release -p byproc-engine" >&2
  exit 1
fi

# 2. Required dependency: nftables.
if ! find_nft >/dev/null; then
  echo "Hata: 'nft' (nftables) bulunamadı." >&2
  echo "Kurmak için: $(pkg_install_hint nftables)" >&2
  exit 1
fi

# 3. Optional dependency: curl (needed for encrypted DoH DNS recovery & remote download).
if ! command -v curl >/dev/null 2>&1; then
  echo "Uyarı: 'curl' bulunamadı; şifreli DNS (DoH) kurtarma devre dışı kalır." >&2
  echo "Kurmak için: $(pkg_install_hint curl)" >&2
fi

# 4. Locate local binary OR download latest GitHub release binary.
SRC_BIN="${1:-}"
if [ -z "$SRC_BIN" ]; then
  SCRIPT_PATH="${BASH_SOURCE[0]:-}"
  if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
    SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
    for candidate in \
      "$SCRIPT_DIR/../target/x86_64-unknown-linux-musl/release/byproc-engine" \
      "$SCRIPT_DIR/../target/release/byproc-engine" \
      "$SCRIPT_DIR/${ASSET_NAME}" \
      "$SCRIPT_DIR/byproc-engine"; do
      if [ -f "$candidate" ]; then
        SRC_BIN="$candidate"
        break
      fi
    done
  fi
fi

if [ -z "$SRC_BIN" ]; then
  TMP_DIR="$(mktemp -d)"
  DL_BIN="$TMP_DIR/${ASSET_NAME}"
  echo "Son Byproc Linux sürümü indiriliyor: $RELEASE_URL"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$DL_BIN" "$RELEASE_URL"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$DL_BIN" "$RELEASE_URL"
  else
    echo "Hata: İndirmek için 'curl' veya 'wget' gerekli." >&2
    echo "Kurmak için: $(pkg_install_hint curl)" >&2
    exit 1
  fi

  # Verify SHA-256 using release .sha256 file first, then GitHub API digest.
  if command -v sha256sum >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then
    EXPECTED="$(curl -fsSL "${RELEASE_URL}.sha256" 2>/dev/null | awk '{print $1}' | grep -E '^[0-9a-f]{64}$' | head -n 1 || true)"
    if [ -z "$EXPECTED" ]; then
      API_JSON="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null || true)"
      if command -v python3 >/dev/null 2>&1 && [ -n "$API_JSON" ]; then
        EXPECTED="$(printf '%s' "$API_JSON" | python3 -c '
import json, sys
target = sys.argv[1]
try:
    for a in json.load(sys.stdin).get("assets", []):
        if a.get("name") == target:
            d = a.get("digest") or ""
            if d.startswith("sha256:"):
                print(d[7:])
                break
except Exception:
    pass
' "${ASSET_NAME}" || true)"
      elif command -v jq >/dev/null 2>&1 && [ -n "$API_JSON" ]; then
        EXPECTED="$(printf '%s' "$API_JSON" | jq -r --arg n "${ASSET_NAME}" '.assets[] | select(.name == $n) | .digest // empty' | sed 's/^sha256://' | head -n 1 || true)"
      fi
    fi
    if [ -n "$EXPECTED" ]; then
      ACTUAL="$(sha256sum "$DL_BIN" | awk '{print $1}')"
      if [ "$ACTUAL" != "$EXPECTED" ]; then
        echo "Hata: SHA-256 doğrulaması başarısız! (beklenen: $EXPECTED, alınan: $ACTUAL)" >&2
        exit 1
      fi
      echo "SHA-256 doğrulandı: $ACTUAL"
    fi
  fi
  SRC_BIN="$DL_BIN"
fi

if [ ! -f "$SRC_BIN" ]; then
  echo "Hata: Binary bulunamadı: $SRC_BIN" >&2
  exit 1
fi

# 5. Atomic install (avoids ETXTBSY when upgrading a running service).
install -m 0755 "$SRC_BIN" "${BIN_DST}.new"
mv -f "${BIN_DST}.new" "$BIN_DST"
ln -sf "$BIN_DST" "$LINK_DST"

# 6. Register and start systemd service if systemd is PID 1.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  "$BIN_DST" --install-service
  echo ""
  echo "Byproc başarıyla kuruldu ve başlatıldı!"
  echo "  Durum kontrol : sudo byproc status"
  echo "  Auto-Tune     : sudo byproc autotune"
  echo "  Uygulama ekle : sudo byproc add discord"
  echo "  Günlükler     : sudo byproc logs"
  echo "  Kaldır        : sudo /usr/local/bin/byproc-engine --uninstall-service && sudo rm -f /usr/local/bin/byproc /usr/local/bin/byproc-engine"
else
  echo ""
  echo "Byproc ikilisi /usr/local/bin/byproc içine kuruldu (systemd aktif değil)."
  echo "Elle çalıştırmak için: sudo byproc --console"
fi
