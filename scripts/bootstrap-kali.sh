#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="${AWM_PROJECT_ROOT:-/app/applet}"
KALI_ROOT="${AWM_KALI_ROOT:-${KALI_ROOT:-/opt/awm-kali/rootfs}}"
KALI_BASE_DIR="$(dirname "$KALI_ROOT")"
WORKSPACES_DIR="${WORKSPACES_DIR:-$PROJECT_ROOT/data/workspaces}"
KALI_HOME_DIR="${KALI_HOME_DIR:-$PROJECT_ROOT/data/kali-home}"
PACKAGES_STATE="${PACKAGES_STATE:-$PROJECT_ROOT/data/kali-packages.json}"
KALI_UID=10001
KALI_GID=10001
KALI_USER="awmkali"

HOST_ARCH=$(uname -m)
case "$HOST_ARCH" in
  x86_64|amd64) OCI_ARCH="amd64" ;;
  aarch64|arm64) OCI_ARCH="arm64" ;;
  *) echo "[AWM Kali Bootstrap] Unsupported host architecture: $HOST_ARCH" >&2; exit 1 ;;
esac

mkdir -p "$KALI_BASE_DIR/keys" "$KALI_ROOT" "$WORKSPACES_DIR" "$KALI_HOME_DIR"

FREE_KB=$(df -Pk "$KALI_BASE_DIR" | awk 'NR==2 {print $4}')
if [[ -n "$FREE_KB" && "$FREE_KB" -lt 1572864 ]]; then
  echo "[AWM Kali Bootstrap] Insufficient disk space on $KALI_BASE_DIR (${FREE_KB}KB free, require >= 1.5GB)." >&2
  exit 1
fi

if [[ ! -f "$KALI_ROOT/etc/os-release" ]] || ! grep -qi "kali" "$KALI_ROOT/etc/os-release" 2>/dev/null; then
  echo "[AWM Kali Bootstrap] Fetching official kalilinux/kali-rolling ($OCI_ARCH) OCI rootfs..."
  TMP_OCI=$(mktemp -d /tmp/awm-kali-oci-XXXXXX)
  trap 'rm -rf "$TMP_OCI"' EXIT

  node -e '
    const fs = require("node:fs");
    const path = require("node:path");
    const { Readable } = require("node:stream");
    const { pipeline } = require("node:stream/promises");
    const targetArch = process.argv[2] || "amd64";

    async function fetchJson(url, headers = {}) {
      const res = await fetch(url, { headers });
      if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
      return res.json();
    }

    (async () => {
      const tok = await fetchJson("https://auth.docker.io/token?service=registry.docker.io&scope=repository:kalilinux/kali-rolling:pull");
      const headers = {
        Authorization: `Bearer ${tok.token}`,
        Accept: "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json"
      };
      let manifest = await fetchJson("https://registry-1.docker.io/v2/kalilinux/kali-rolling/manifests/latest", headers);
      if (Array.isArray(manifest.manifests)) {
        const archMatch = manifest.manifests.find(m => m.platform && m.platform.architecture === targetArch && m.platform.os === "linux") || manifest.manifests[0];
        manifest = await fetchJson(`https://registry-1.docker.io/v2/kalilinux/kali-rolling/manifests/${archMatch.digest}`, {
          Authorization: `Bearer ${tok.token}`,
          Accept: "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
        });
      }
      const outDir = process.argv[1];
      let idx = 0;
      for (const layer of manifest.layers || []) {
        const layerFile = path.join(outDir, `layer-${idx++}.tar.gz`);
        const res = await fetch(`https://registry-1.docker.io/v2/kalilinux/kali-rolling/blobs/${layer.digest}`, {
          headers: { Authorization: `Bearer ${tok.token}` }
        });
        if (!res.ok || !res.body) throw new Error(`Layer download failed: ${res.status}`);
        await pipeline(Readable.fromWeb(res.body), fs.createWriteStream(layerFile));
        const st = fs.statSync(layerFile);
        console.log(`Downloaded ${layerFile} (${st.size} bytes)`);
      }
    })().catch(e => { console.error(e); process.exit(1); });
  ' "$TMP_OCI" "$OCI_ARCH"

  for tarf in "$TMP_OCI"/layer-*.tar.gz; do
    tar --numeric-owner -xzf "$tarf" -C "$KALI_ROOT"
  done
  rm -rf "$TMP_OCI"
fi

# Sync DNS resolver & mount chroot filesystems safely
cp /etc/resolv.conf "$KALI_ROOT/etc/resolv.conf"
mkdir -p "$KALI_ROOT/proc" "$KALI_ROOT/dev" "$KALI_ROOT/dev/pts" "$KALI_ROOT/workspace" "$KALI_ROOT/home/awmkali" "$KALI_ROOT/tmp/.X11-unix"
chmod 1777 "$KALI_ROOT/tmp" "$KALI_ROOT/tmp/.X11-unix"

mountpoint -q "$KALI_ROOT/proc" || mount -t proc proc "$KALI_ROOT/proc"
mountpoint -q "$KALI_ROOT/dev" || mount --bind /dev "$KALI_ROOT/dev"
mountpoint -q "$KALI_ROOT/dev/pts" || mount --bind /dev/pts "$KALI_ROOT/dev/pts"
mountpoint -q "$KALI_ROOT/workspace" || mount --bind "$WORKSPACES_DIR" "$KALI_ROOT/workspace"
mountpoint -q "$KALI_ROOT/home/awmkali" || mount --bind "$KALI_HOME_DIR" "$KALI_ROOT/home/awmkali"

# Ensure Kali apt sources include main contrib non-free non-free-firmware without duplication
if [[ -f "$KALI_ROOT/etc/apt/sources.list.d/kali.sources" ]]; then
  rm -f "$KALI_ROOT/etc/apt/sources.list"
  sed -i 's|https://http.kali.org/kali|http://http.kali.org/kali|g' "$KALI_ROOT/etc/apt/sources.list.d/kali.sources" || true
else
  cat > "$KALI_ROOT/etc/apt/sources.list" << 'EOF'
deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware
EOF
fi

if [[ -f "$KALI_ROOT/usr/share/keyrings/kali-archive-keyring.gpg" ]]; then
  cp -f "$KALI_ROOT/usr/share/keyrings/kali-archive-keyring.gpg" "$KALI_BASE_DIR/keys/kali-archive-keyring.gpg"
  mkdir -p "$KALI_ROOT/etc/apt/trusted.gpg.d"
  if [[ ! -e "$KALI_ROOT/etc/apt/trusted.gpg.d/kali-archive-keyring.gpg" && ! -L "$KALI_ROOT/etc/apt/trusted.gpg.d/kali-archive-keyring.gpg" ]]; then
    cp -f "$KALI_ROOT/usr/share/keyrings/kali-archive-keyring.gpg" "$KALI_ROOT/etc/apt/trusted.gpg.d/kali-archive-keyring.gpg"
  fi
fi

EXTRA_PKGS=""
if [[ -f "$PACKAGES_STATE" ]]; then
  EXTRA_PKGS=$(node -e '
    try {
      const fs = require("node:fs");
      const data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      const list = Array.isArray(data.packages) ? data.packages.filter(p => /^[a-z0-9][a-z0-9+.-]+$/.test(p)) : [];
      if (data.policy === "auto_core") {
        for (const p of ["tshark", "hydra", "binwalk", "libimage-exiftool-perl", "strace", "ltrace"]) {
          if (!list.includes(p)) list.push(p);
        }
      }
      process.stdout.write(list.join(" "));
    } catch {}
  ' "$PACKAGES_STATE")
fi

echo "[AWM Kali Bootstrap] Updating APT and installing Kali CLI + XFCE4 Desktop environment ($OCI_ARCH)..."
chroot "$KALI_ROOT" /usr/bin/env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  /bin/bash -c "
    set -e
    apt-get update -qq
    apt-get install -y --no-install-recommends \
      ca-certificates locales bash curl wget git jq \
      python3 python3-pip netcat-openbsd whois bind9-dnsutils \
      nmap ffuf gobuster sqlmap nuclei nikto whatweb john sslscan
    apt-get clean
    rm -rf /var/cache/apt/archives/*.deb
    apt-get install -y --no-install-recommends \
      xfce4 xfce4-terminal dbus-x11 tigervnc-standalone-server tigervnc-common tigervnc-tools \
      xclip xdotool autocutsel fonts-dejavu-core
    apt-get clean
    rm -rf /var/cache/apt/archives/*.deb
    apt-get install -y --no-install-recommends firefox-esr mesa-utils $EXTRA_PKGS
    apt-get clean
    rm -rf /var/cache/apt/archives/*.deb /var/lib/apt/lists/*
    sed -i 's/^# *en_US.UTF-8/en_US.UTF-8/' /etc/locale.gen || true
    locale-gen en_US.UTF-8 || true
    if ! getent group awmkali >/dev/null; then
      groupadd -g 10001 awmkali
    fi
    if ! id -u awmkali >/dev/null 2>&1; then
      useradd -m -u 10001 -g 10001 -s /bin/bash awmkali
    fi
    mkdir -p /home/awmkali /workspace
    chown -R 10001:10001 /home/awmkali
  "

chown -R "$KALI_UID:$KALI_GID" "$WORKSPACES_DIR" "$KALI_HOME_DIR"
echo "[AWM Kali Bootstrap] Completed successfully (CLI + XFCE4 Desktop + TigerVNC)."
chroot "$KALI_ROOT" /usr/bin/setpriv --reuid=10001 --regid=10001 --init-groups /usr/bin/env -i HOME=/home/awmkali USER=awmkali LOGNAME=awmkali LC_ALL=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  /bin/bash -c 'whoami && id && grep -E "^(PRETTY_NAME|VERSION_ID)=" /etc/os-release && which Xtigervnc startxfce4 xfce4-terminal firefox-esr nmap ffuf nuclei'
