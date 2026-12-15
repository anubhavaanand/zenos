#!/bin/bash
# Build the ZENOS Clean Copy server package (all architectures; Python only).
#   packaging/build-cleancopy-deb.sh   -> build/zenos-cleancopy_<version>_all.deb
# Installs a service that rebuilds files from outside in a sandbox (docs/DISARM.md, "Clean Copy for servers").
# It listens on 127.0.0.1:8743 until /etc/zenos/cleancopy.env names a certificate.
set -euo pipefail
SRC="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
VER="${VER:-0.1.0~preview$(date +%Y%m%d)}"
OUT="${OUT:-$SRC/build}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$SRC" log -1 --format=%ct 2>/dev/null || date +%s)}"
export TZ=UTC LC_ALL=C.UTF-8
umask 022
P="$OUT/cleancopy-pkg"
mkdir -p "$OUT"; rm -rf "$P"
S="$P/usr/share/zenos-cleancopy"
mkdir -p "$S" "$P/usr/bin" "$P/lib/systemd/system" "$P/etc/zenos" "$P/usr/share/doc/zenos-cleancopy"
install -m 755 "$SRC/system/sbin/zenos_cleancopy.py" "$S/"
install -m 644 "$SRC/system/lib/zdisarm.py" "$SRC/system/lib/zsandbox.py" "$SRC/system/lib/zverify.py" \
    "$SRC/system/lib/ztls.py" "$S/"
ln -sf ../share/zenos-cleancopy/zenos_cleancopy.py "$P/usr/bin/zenos-cleancopy"
install -m 644 "$SRC/packaging/cleancopy/zenos-cleancopy.service" "$P/lib/systemd/system/"
install -m 644 "$SRC/packaging/cleancopy/cleancopy.env" "$P/etc/zenos/cleancopy.env"
cp "$SRC/docs/DISARM.md" "$SRC/LICENSE" "$SRC/NOTICE" "$P/usr/share/doc/zenos-cleancopy/"
find "$P" -name __pycache__ -prune -exec rm -rf {} +

mkdir -p "$P/DEBIAN"
echo "/etc/zenos/cleancopy.env" > "$P/DEBIAN/conffiles"
SIZE=$(du -sk "$P" | cut -f1)
cat > "$P/DEBIAN/control" <<EOF
Package: zenos-cleancopy
Version: $VER
Section: net
Priority: optional
Architecture: all
Installed-Size: $SIZE
Maintainer: The ZENOS Authors <zenos-authors@users.noreply.invalid>
Depends: python3 (>= 3.11), bubblewrap, ffmpeg, python3-pil, python3-gi, python3-gi-cairo, gir1.2-poppler-0.18,
 adduser
Recommends: runsc, python3-cryptography, libreoffice-writer, libreoffice-calc, libreoffice-impress,
 tesseract-ocr, tesseract-ocr-eng, tesseract-ocr-jpn
Homepage: https://zenos-os.org
Description: ZENOS Clean Copy for servers: files from outside, rebuilt in a sandbox (Developer Preview)
 A small HTTPS service for servers, mail and messaging gateways and upload forms.
 Each file is read only inside a sandbox (gVisor when runsc is installed,
 otherwise bubblewrap), and what is passed on is a copy rebuilt from plain values:
 pictures, PDFs, Word, Excel and PowerPoint, sound, video, text and ZIP. A file
 that claims another format, or that two decoders read differently, is refused.
 .
 Listens on 127.0.0.1:8743 until /etc/zenos/cleancopy.env names a certificate.
 Tested; not yet audited by a third party.
EOF
cat > "$P/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    if ! getent passwd zenos-cleancopy >/dev/null; then
        adduser --system --group --home /var/lib/zenos-cleancopy --no-create-home zenos-cleancopy >/dev/null
    fi
    install -d -m 0700 -o zenos-cleancopy -g zenos-cleancopy /var/lib/zenos-cleancopy
    if [ ! -f /etc/zenos/cleancopy.token ]; then
        /usr/bin/python3 -I /usr/share/zenos-cleancopy/zenos_cleancopy.py --new-token /etc/zenos/cleancopy.token >/dev/null
        chown zenos-cleancopy:zenos-cleancopy /etc/zenos/cleancopy.token
        chmod 0600 /etc/zenos/cleancopy.token
    fi
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        systemctl enable zenos-cleancopy.service >/dev/null 2>&1 || true
        systemctl restart zenos-cleancopy.service || true
    fi
fi
EOF
cat > "$P/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
    systemctl disable --now zenos-cleancopy.service >/dev/null 2>&1 || true
fi
EOF
chmod 755 "$P/DEBIAN/postinst" "$P/DEBIAN/prerm"
find "$P" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group -Zxz --build "$P" "$OUT/zenos-cleancopy_${VER}_all.deb" >/dev/null
ls -la "$OUT/zenos-cleancopy_${VER}_all.deb"
