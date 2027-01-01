#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build and pack custom PlaidBox v2 addons (singbox.proxy & meta.muse).

Zero third-party Python dependencies (Python 3 stdlib + Go toolchain for singbox-ctl).
Usage:
  python3 addons/build_addons.py
  python3 addons/build_addons.py --install-to /path/to/Tesla-USB-Maker-Windows
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zlib
from pathlib import Path

ADDONS_DIR = Path(__file__).resolve().parent
APPS_DIR = ADDONS_DIR / "apps"
CTL_SRC_DIR = ADDONS_DIR / "singbox-ctl-src"
DIST_DIR = ADDONS_DIR / "dist"
CACHE_DIR = ADDONS_DIR / ".cache"

SINGBOX_VERSION = "1.14.13"
SINGBOX_ARCHIVE = f"sing-box-{SINGBOX_VERSION}-linux-amd64-musl.tar.gz"
SINGBOX_URL = f"https://github.com/SagerNet/sing-box/releases/download/v{SINGBOX_VERSION}/{SINGBOX_ARCHIVE}"
SINGBOX_SHA256 = "a80076c89e8f9fcd49c74cf8a75e3a4625fe5d0e8061d65780fba3be595e4d55"

WEBAPP_ID_RE = re.compile(r"^[a-z][a-z\-]*\.[a-z][a-z\-]*$")
ASCII_PRINTABLE_RE = re.compile(r"^[\x20-\x7e]{1,40}$")


def die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    raise SystemExit(1)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def encode_rgba_png(w: int, h: int, pixels: bytearray) -> bytes:
    raw = bytearray()
    stride = w * 4
    for y in range(h):
        raw.append(0)
        raw.extend(pixels[y * stride : (y + 1) * stride])

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b"")


def render_icon(
    path: Path,
    w: int,
    h: int,
    c1: tuple[int, int, int],
    c2: tuple[int, int, int],
    glyph: str,
    oem_dock_padding: bool,
) -> None:
    """4x4 supersampled anti-aliased RGBA PNG icon matching Tesla INFOZ 160x160 (82x82 inner squircle)."""
    if oem_dock_padding:
        bx0, by0, bw, bh, rad = 39.0 * (w / 160.0), 39.0 * (h / 160.0), 82.0 * (w / 160.0), 82.0 * (h / 160.0), 16.0 * (min(w, h) / 160.0)
    else:
        bx0, by0, bw, bh, rad = 0.0, 0.0, float(w), float(h), min(w, h) * 0.22

    def in_rounded_box(px: float, py: float) -> bool:
        if px < bx0 or px > bx0 + bw or py < by0 or py > by0 + bh:
            return False
        lx = max(bx0 + rad - px, 0.0, px - (bx0 + bw - rad))
        ly = max(by0 + rad - py, 0.0, py - (by0 + bh - rad))
        return (lx * lx + ly * ly) <= rad * rad

    def in_glyph(u: float, v: float) -> bool:
        if glyph == "shield":
            # Crisp split-tunnel shield + central arrow chevron
            dx = abs(u - 0.50)
            in_outer = (0.20 <= v <= 0.55 and dx <= 0.27) or (
                0.55 < v <= 0.80 and dx <= 0.27 * (1.0 - ((v - 0.55) / 0.26) ** 1.35)
            )
            in_inner = (0.27 <= v <= 0.53 and dx <= 0.19) or (
                0.53 < v <= 0.72 and dx <= 0.19 * (1.0 - ((v - 0.53) / 0.20) ** 1.35)
            )
            # Small glowing node dot in center
            d_dot = ((u - 0.50) ** 2 + (v - 0.48) ** 2) ** 0.5
            return (in_outer and not in_inner) or d_dot <= 0.085
        if glyph == "muse":
            # Crisp geometric 'M' + AI spark dot
            if 0.26 <= v <= 0.76:
                if abs(u - 0.26) <= 0.055 or abs(u - 0.74) <= 0.055:
                    return True
                t = (v - 0.26) / 0.34
                if 0.26 <= v <= 0.60:
                    lx = 0.26 + t * 0.24
                    rx = 0.74 - t * 0.24
                    if abs(u - lx) <= 0.052 or abs(u - rx) <= 0.052:
                        return True
            # Spark star at top center
            if ((u - 0.50) ** 2 + (v - 0.24) ** 2) ** 0.5 <= 0.055:
                return True
            return False
        return False

    pixels = bytearray(w * h * 4)
    offsets = (0.125, 0.375, 0.625, 0.875)
    for y in range(h):
        for x in range(w):
            r_acc = g_acc = b_acc = a_acc = 0.0
            for oy in offsets:
                py = y + oy
                for ox in offsets:
                    px = x + ox
                    if not in_rounded_box(px, py):
                        continue
                    u = (px - bx0) / bw
                    v = (py - by0) / bh
                    if in_glyph(u, v):
                        r_acc += 255.0
                        g_acc += 255.0
                        b_acc += 255.0
                        a_acc += 255.0
                    else:
                        t = max(0.0, min(1.0, (u + v) * 0.5))
                        r_acc += c1[0] + (c2[0] - c1[0]) * t
                        g_acc += c1[1] + (c2[1] - c1[1]) * t
                        b_acc += c1[2] + (c2[2] - c1[2]) * t
                        a_acc += 255.0
            i = (y * w + x) * 4
            if a_acc > 0:
                pixels[i] = int(round(r_acc / (a_acc / 255.0)))
                pixels[i + 1] = int(round(g_acc / (a_acc / 255.0)))
                pixels[i + 2] = int(round(b_acc / (a_acc / 255.0)))
                pixels[i + 3] = int(round(a_acc / 16.0))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encode_rgba_png(w, h, pixels))


def build_singbox_ctl(out_bin: Path) -> None:
    if not shutil.which("go"):
        die("未检测到 Go 编译器，请安装 Go 1.22+ 后重试")
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "CGO_ENABLED": "0",
        "GOOS": "linux",
        "GOARCH": "amd64",
        "GOAMD64": "v1",
    })
    print(f"[1/4] 编译 singbox-ctl (CGO_ENABLED=0 linux/amd64 GOAMD64=v1) -> {out_bin}")
    subprocess.run(
        ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", str(out_bin), "."],
        cwd=str(CTL_SRC_DIR),
        env=env,
        check=True,
    )
    out_bin.chmod(0o755)


def ensure_singbox_bin(out_bin: Path, local_bin: str | None) -> None:
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    if local_bin:
        src = Path(local_bin).resolve()
        if not src.is_file():
            die(f"指定的 sing-box 二进制不存在: {src}")
        shutil.copy2(src, out_bin)
        out_bin.chmod(0o755)
        print(f"[2/4] 使用本地 sing-box 二进制 -> {out_bin}")
        return

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    archive = CACHE_DIR / SINGBOX_ARCHIVE
    if not archive.is_file() or sha256_file(archive) != SINGBOX_SHA256:
        print(f"[2/4] 下载官方静态版 {SINGBOX_ARCHIVE} ...")
        tmp = archive.with_suffix(".tmp")
        urllib.request.urlretrieve(SINGBOX_URL, tmp)
        got = sha256_file(tmp)
        if got != SINGBOX_SHA256:
            tmp.unlink(missing_ok=True)
            die(f"sing-box SHA-256 校验失败: got {got}, expected {SINGBOX_SHA256}")
        tmp.replace(archive)
    else:
        print(f"[2/4] 命中本地缓存且 SHA-256 校验通过: {archive.name}")

    with tarfile.open(archive, "r:gz") as tf:
        member = None
        for m in tf.getmembers():
            if m.isfile() and os.path.basename(m.name) == "sing-box":
                member = m
                break
        if member is None:
            die("sing-box 压缩包内未找到 sing-box 可执行文件")
        with tf.extractfile(member) as src_f, open(out_bin, "wb") as dst_f:
            shutil.copyfileobj(src_f, dst_f)
    out_bin.chmod(0o755)


def validate_elf_x86_64(fp: Path) -> None:
    data = fp.read_bytes()[:20]
    if len(data) >= 20 and data[:4] == b"\x7fELF":
        if data[4] != 2:
            die(f"{fp} 不是 64 位 ELF")
        e_machine = struct.unpack("<H", data[18:20])[0]
        if e_machine != 62:
            die(f"{fp} 不是 x86_64 ELF (e_machine={e_machine})")


def pack_tpkg(app_dir: Path, out_dir: Path) -> Path:
    tpkg_path = app_dir / "tpkg.json"
    if not tpkg_path.is_file():
        die(f"缺少 tpkg.json: {app_dir}")
    meta = json.loads(tpkg_path.read_text(encoding="utf-8"))
    app_id = meta.get("app_id", "")
    version = meta.get("version", "")
    if app_dir.name != app_id:
        die(f"目录名 {app_dir.name} 与 tpkg.json app_id {app_id} 不一致")
    if not WEBAPP_ID_RE.match(app_id):
        die(f"非法 app_id: {app_id}")

    wj_path = app_dir / "webapp.json"
    if not wj_path.is_file() or not (app_dir / "config").is_file():
        die(f"{app_id} 缺少 webapp.json 或 config")
    wj = json.loads(wj_path.read_text(encoding="utf-8"))
    if app_id not in wj:
        die(f"{app_id}/webapp.json 顶层 key 必须为 {app_id}")
    title = wj[app_id].get("title", "")
    if not ASCII_PRINTABLE_RE.match(title):
        die(f"{app_id}/webapp.json title '{title}' 必须为纯 ASCII 字符")

    for sub in ("bin", "backend", "service"):
        sd = app_dir / sub
        if sd.is_dir():
            for fp in sd.iterdir():
                if fp.is_file():
                    validate_elf_x86_64(fp)

    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{app_id}-{version}.tpkg.tar.gz"
    with tempfile.TemporaryDirectory() as td:
        stage = Path(td) / app_id
        shutil.copytree(app_dir, stage, symlinks=False)
        for p in stage.rglob("*"):
            if p.name.startswith("._") or p.name == ".DS_Store":
                p.unlink(missing_ok=True)
        with tarfile.open(out_file, "w:gz") as tf:
            tf.add(stage, arcname=app_id)
    print(f"  ✓ 打包完成: {out_file.name} ({out_file.stat().st_size / 1048576:.2f} MB, sha256={sha256_file(out_file)[:16]}...)")
    return out_file


def refresh_manifest(maker_dir: Path) -> None:
    payload_dir = maker_dir / "payload"
    manifest_path = maker_dir / "payload_manifest.json"
    if not payload_dir.is_dir():
        die(f"未找到 payload 目录: {payload_dir}")
    files = {}
    total = 0
    for p in sorted(payload_dir.rglob("*")):
        if not p.is_file() or p.name.startswith("._") or p.name == ".DS_Store":
            continue
        rel = p.relative_to(payload_dir).as_posix()
        size = p.stat().st_size
        files[rel] = {"size": size, "sha256": sha256_file(p)}
        total += size
    manifest = {
        "version": 1,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_bytes": total,
        "files": files,
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"  ✓ 已更新 {manifest_path}: {len(files)} 个文件，共 {total / 1048576:.1f} MB")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build SingBox & Meta Muse PlaidBox .tpkg.tar.gz addons")
    ap.add_argument("--singbox-bin", default="", help="Optional path to pre-downloaded static linux/amd64 sing-box binary")
    ap.add_argument("--install-to", default="", help="Copy built .tpkg.tar.gz into a Tesla-USB-Maker folder and update payload_manifest.json")
    args = ap.parse_args()

    sb_app = APPS_DIR / "singbox.proxy"
    muse_app = APPS_DIR / "meta.muse"

    # Generate OEM-normalized 160x160 dock icon + 256x256 full-bleed store icon
    render_icon(sb_app / "icon.png", 160, 160, (15, 118, 110), (37, 99, 235), "shield", oem_dock_padding=True)
    render_icon(sb_app / "store_icon.png", 256, 256, (15, 118, 110), (37, 99, 235), "shield", oem_dock_padding=False)
    render_icon(muse_app / "icon.png", 160, 160, (99, 102, 241), (236, 72, 153), "muse", oem_dock_padding=True)
    render_icon(muse_app / "store_icon.png", 256, 256, (99, 102, 241), (236, 72, 153), "muse", oem_dock_padding=False)

    build_singbox_ctl(sb_app / "bin" / "singbox-ctl")
    ensure_singbox_bin(sb_app / "bin" / "sing-box", args.singbox_bin or None)

    print("[3/4] 校验并打包 PlaidBox v2 应用包 (.tpkg.tar.gz) ...")
    built = [
        pack_tpkg(sb_app, DIST_DIR),
        pack_tpkg(muse_app, DIST_DIR),
    ]

    if args.install_to:
        maker_dir = Path(args.install_to).resolve()
        pkgs_dir = maker_dir / "payload" / "tesla-autoinstall" / "pkgs"
        pkgs_dir.mkdir(parents=True, exist_ok=True)
        print(f"[4/4] 集成到制作工具目录: {pkgs_dir}")
        for pkg in built:
            shutil.copy2(pkg, pkgs_dir / pkg.name)
            print(f"  + 已复制 {pkg.name}")
        refresh_manifest(maker_dir)
    else:
        print(f"[4/4] 构建完成！输出目录：{DIST_DIR}")
        print("      如需直接集成到解压后的 Tesla-USB-Maker 目录，请运行：")
        print("      python3 addons/build_addons.py --install-to /path/to/Tesla-USB-Maker-Windows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
