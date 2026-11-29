#!/usr/bin/env python3
"""Build ultra-lean Alpine Linux (musl) SBM Core x86_64 disk image.

Replaces the 1.12 GiB Fedora + Wayland + Mesa + LLVM + GTK + systemd stack with
a ~60-90 MiB minimal musl/BusyBox recovery & remote-control OS that boots in
3-5 seconds while preserving the exact `sbm-install` / `sbm-media` contract:
  - GPT with 3 partitions (1 MiB aligned):
      1. FAT32 ESP holding UKI (`/EFI/BOOT/BOOTX64.EFI` and
         `/EFI/sbm/recovery/slot-a/sbm-core-x86_64.efi`) + `manifest.json`
      2. EROFS root (`root-x86-64` GUID, PARTUUID = first half of roothash)
      3. dm-verity hash tree (`root-x86-64-verity` GUID, PARTUUID = second half)
  - UKI carrying `.sbat` + `roothash=<hex>` + `sbm.toram=auto` + `sbm.slot=slot-a`
  - JSON package manifest (`sbm-core-x86-64.manifest`)
"""

import concurrent.futures
import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid
import zlib

ALPINE_VER = os.environ.get("SBM_ALPINE_VER", "v3.21")
ALPINE_MIRROR = os.environ.get("SBM_ALPINE_MIRROR", "https://dl-cdn.alpinelinux.org/alpine")
SOURCE_DATE_EPOCH = int(os.environ.get("SOURCE_DATE_EPOCH", "1795737600"))
SBM_VERSION = os.environ.get("SBM_VERSION", "26.11.28#8")
SBM_SOURCE_VERSION = os.environ.get("SBM_SOURCE_VERSION", "alpine-v2")
SBM_WITH_DESKTOP = os.environ.get("SBM_WITH_DESKTOP", "0").lower() in ("1", "true", "yes")
# Signed components (§3.2 item 6): base ABI, epoch floors and trust mode are immutable
# inside dm-verity. Production images ignore ESP dev keys; dev images accept them.
SBM_BASE_ABI = int(os.environ.get("SBM_BASE_ABI", "1"))
SBM_PRODUCTION_TRUST = os.environ.get(
    "SBM_PRODUCTION_TRUST", "1" if os.environ.get("SBM_BUILD_PROFILE") == "release" else "0"
)
if SBM_PRODUCTION_TRUST not in ("0", "1"):
    raise SystemExit("SBM_PRODUCTION_TRUST must be 0 or 1")
SBM_BASE_IPC_MIN = os.environ.get("SBM_BASE_IPC_MIN", "1.0")
SBM_BASE_IPC_MAX = os.environ.get("SBM_BASE_IPC_MAX", "1.0")
SBM_EPOCH_COMPONENTS = [
    "CORED", "CTL", "RECOVERY_UI", "INSTALLER", "UEFI_BOOT", "UEFI_UI", "UEFI_BUNDLE", "UEFI_LOGO",
]
# Path to the offline-signed release `TrustKeySet` (`scope: "release"`). Without it the
# image embeds an empty release key set: only dev keys (dev images) can verify overrides.
SBM_RELEASE_KEYS = os.environ.get("SBM_RELEASE_KEYS", "")

# Discoverable Partitions Specification type GUIDs (x86_64)
GUID_ESP = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
GUID_ROOT_X86_64 = "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"
GUID_VERITY_X86_64 = "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5"

# Deterministic 32-byte dm-verity salt
VERITY_SALT = "53424d2d414c50494e452d434f52452d56322d53414c542d3230323631313238"

CORE_PACKAGES = [
    # Base musl + BusyBox + certs + kmod
    "alpine-baselayout",
    "alpine-baselayout-data",
    "busybox",
    "musl",
    "ca-certificates-bundle",
    "kmod",
    "apk-tools",
    "alpine-keys",
    # Alpine 6.12 LTS kernel (pruned to recovery/storage/net/wifi modules below)
    "linux-lts",
    # Wi-Fi + networking + headless pubkey SSH
    "wpa_supplicant",
    "iw",
    "iproute2-minimal",
    "ethtool",
    "openssh-server",
    "openssh-keygen",
    "openssh-sftp-server",
    "curl",
    "wireless-regdb",
    # Disk, partition, filesystem, boot & hardware diagnostics/repair
    "efibootmgr",
    "lsblk",
    "blkid",
    "sfdisk",
    "sgdisk",
    "partx",
    "parted",
    "e2fsprogs",
    "dosfstools",
    "ntfs-3g",
    "exfatprogs",
    "cryptsetup",
    "nvme-cli",
    "smartmontools",
    "pciutils",
    "usbutils",
    "kexec-tools",
    "rsync",
    "erofs-utils",
    "squashfs-tools",
]

# Optional Wi-Fi firmware packages (installed if present in Alpine repos; GPU/BT/audio excluded)
WIFI_FIRMWARE_PACKAGES = [
    "linux-firmware-rtl_nic",
    "linux-firmware-ath10k",
    "linux-firmware-ath11k",
    "linux-firmware-ath12k",
    "linux-firmware-rtw88",
    "linux-firmware-rtw89",
    "linux-firmware-rtlwifi",
    "linux-firmware-mediatek",
    "linux-firmware-brcm",
]

# Top-level kernel/drivers subdirectories to DELETE (huge desktop/server bloat)
PRUNE_DRIVER_DIRS = [
    "gpu/drm/amd",
    "gpu/drm/xe",
    "gpu/drm/nouveau",
    "gpu/drm/radeon",
    "gpu/drm/vmwgfx",
    "gpu/drm/qxl",
    "gpu/drm/mgag200",
    "gpu/drm/ast",
    "gpu/drm/cirrus",
    "gpu/drm/gma500",
    "gpu/drm/vkms",
    "gpu/drm/hyperv",
    "gpu/drm/vboxvideo",
    "media",
    "bluetooth",
    "infiniband",
    "isdn",
    "nfc",
    "staging",
    "iio",
    "hwtracing",
    "fpga",
    "gnss",
    "greybus",
    "hsi",
    "leds",
    "memstick",
    "most",
    "mux",
    "opp",
    "peci",
    "rapidio",
    "slimbus",
    "soundwire",
    "spmi",
    "target",
    "uio",
    "vhost",
    "w1",
    "watchdog",
    "accessibility",
    "auxdisplay",
    "atm",
    "cdrom",
    "comedi",
    "counter",
    "firewire",
    "fmc",
    "hte",
    "interconnect",
    "ipack",
    "mailbox",
    "net/arcnet",
    "net/caif",
    "net/can",
    "net/fddi",
    "net/hamradio",
    "net/hippi",
    "net/ieee802154",
    "net/ipa",
    "net/mctp",
    "net/plip",
    "net/ppp",
    "net/slip",
    "net/team",
    "net/wan",
    "net/wwan",
    "net/ethernet/mellanox",
    "net/ethernet/chelsio",
    "net/ethernet/cisco",
    "net/ethernet/emulex",
    "net/ethernet/huawei",
    "net/ethernet/marvell/octeon_ep",
    "net/ethernet/marvell/octeontx2",
    "net/ethernet/netronome",
    "net/ethernet/pensando",
    "net/ethernet/qlogic",
    "net/ethernet/sfc",
    "net/ethernet/sun",
    "net/ethernet/ti",
    "scsi/bfa",
    "scsi/cxgbi",
    "scsi/elx",
    "scsi/fcoe",
    "scsi/lpfc",
    "scsi/megaraid",
    "scsi/mpi3mr",
    "scsi/mpt3sas",
    "scsi/qedi",
    "scsi/qedf",
    "scsi/qla2xxx",
    "scsi/qla4xxx",
    "scsi/aacraid",
    "scsi/aic7xxx",
    "scsi/aic94xx",
    "scsi/be2iscsi",
    "scsi/bnx2fc",
    "scsi/bnx2i",
    "scsi/hpsa",
    "scsi/ips",
    "scsi/myrb",
    "scsi/myrs",
    "scsi/pmcraid",
    "scsi/smartpqi",
    "scsi/snic",
    "scsi/sym53c8xx_2",
    "scsi/ufs",
    "hwmon",
    "mtd",
    "usb/atm",
    "usb/gadget",
    "usb/image",
    "usb/misc",
    "usb/musb",
    "usb/serial",
    "usb/usbip",
]

PRUNE_KERNEL_TOP_DIRS = [
    "sound",
    "net/bluetooth",
    "net/ceph",
    "net/dccp",
    "net/ieee802154",
    "net/l2tp",
    "net/mac802154",
    "net/mctp",
    "net/mpls",
    "net/nfc",
    "net/openvswitch",
    "net/rds",
    "net/rxrpc",
    "net/sctp",
    "net/smc",
    "net/sunrpc",
    "net/tipc",
    "net/vmw_vsock",
    "net/netfilter",
    "net/xdp",
    "fs/9p",
    "fs/afs",
    "fs/ceph",
    "fs/cifs",
    "fs/dlm",
    "fs/gfs2",
    "fs/jfs",
    "fs/nfs",
    "fs/nfsd",
    "fs/nilfs2",
    "fs/ocfs2",
    "fs/reiserfs",
    "fs/smb",
    "fs/ubifs",
]

# Boot-critical modules needed inside the tiny initramfs
INITRD_ROOT_MODULES = [
    "squashfs",
    "zstd_decompress",
    "lz4_decompress",
    "dm-mod",
    "dm-verity",
    "dm-bufio",
    "overlay",
    "loop",
    "nvme",
    "nvme-core",
    "vmd",
    "ahci",
    "libahci",
    "sd_mod",
    "usb-storage",
    "uas",
    "scsi_mod",
    "libata",
    "usbcore",
    "usb-common",
    "xhci-pci",
    "xhci-pci-renesas",
    "xhci-hcd",
    "ehci-pci",
    "ehci-hcd",
    "virtio_blk",
    "virtio_scsi",
    "virtio_pci",
    "vfat",
    "nls_cp437",
    "nls_iso8859-1",
    "nls_utf8",
    "crc32c-intel",
    "crc32c_generic",
    "sha256_generic",
    "sha256-ssse3",
    "mmc_block",
    "sdhci-pci",
    "simpledrm",
]


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    print("+", " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run(cmd, check=True, **kwargs)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def hex_to_uuid(h32: str) -> str:
    h = h32.lower()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def host_alpine_arch() -> str:
    m = os.uname().machine
    return {"aarch64": "aarch64", "arm64": "aarch64", "x86_64": "x86_64"}.get(m, m)


def fetch_apk_static(cache_dir: pathlib.Path) -> pathlib.Path:
    apk_bin = cache_dir / "apk.static"
    if apk_bin.is_file() and os.access(apk_bin, os.X_OK):
        return apk_bin
    cache_dir.mkdir(parents=True, exist_ok=True)
    arch = host_alpine_arch()
    idx_url = f"{ALPINE_MIRROR}/{ALPINE_VER}/main/{arch}/APKINDEX.tar.gz"
    print(f"Fetching {idx_url} to locate apk-tools-static...", flush=True)
    data = urllib.request.urlopen(idx_url, timeout=60).read()
    pkg_ver = None
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        idx_text = tf.extractfile("APKINDEX").read().decode("utf-8", errors="replace")
        cur_p = None
        for line in idx_text.splitlines():
            if not line:
                cur_p = None
            elif line.startswith("P:"):
                cur_p = line[2:]
            elif line.startswith("V:") and cur_p == "apk-tools-static":
                pkg_ver = line[2:]
                break
    if not pkg_ver:
        raise RuntimeError("apk-tools-static not found in Alpine APKINDEX")
    pkg_url = f"{ALPINE_MIRROR}/{ALPINE_VER}/main/{arch}/apk-tools-static-{pkg_ver}.apk"
    print(f"Downloading {pkg_url}...", flush=True)
    pkg_data = urllib.request.urlopen(pkg_url, timeout=60).read()
    with tarfile.open(fileobj=io.BytesIO(pkg_data), mode="r:gz") as tf:
        member = tf.getmember("sbin/apk.static")
        apk_bin.write_bytes(tf.extractfile(member).read())
    apk_bin.chmod(0o755)
    return apk_bin


def build_rust_musl_binaries(
    repo_root: pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
    env = os.environ.copy()
    cargo_bin = pathlib.Path.home() / ".cargo" / "bin"
    env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER"] = "rust-lld"
    env.setdefault("CARGO_BUILD_JOBS", "4")
    run(
        [
            "cargo",
            "build",
            "--release",
            "--locked",
            "--target",
            "x86_64-unknown-linux-musl",
            "-p",
            "sbm-cored",
            "-p",
            "sbm-recovery-ui",
            "-p",
            "sbm-component-boot",
            "--bin",
            "sbm-cored",
            "--bin",
            "sbm-ctl",
            "--bin",
            "sbm-recovery-ui",
            "--bin",
            "sbm-component-boot",
        ],
        cwd=str(repo_root),
        env=env,
    )
    out = repo_root / "target" / "x86_64-unknown-linux-musl" / "release"
    return out / "sbm-cored", out / "sbm-ctl", out / "sbm-recovery-ui", out / "sbm-component-boot"


def build_internal_installer(repo_root: pathlib.Path) -> pathlib.Path:
    install = repo_root.parent / "install"
    run(
        ["cargo", "+1.100.0", "zigbuild", "--release", "--locked", "--target",
         "x86_64-unknown-linux-musl", "-p", "sbm-live"],
        cwd=str(install),
    )
    return install / "target" / "x86_64-unknown-linux-musl" / "release" / "sbm-live"


def extract_stub_from_uki(uki_path: pathlib.Path, out_stub: pathlib.Path) -> bool:
    """Strip UKI payload sections (.osrel/.cmdline/.uname/.linux/.initrd) to recover linuxx64.efi.stub."""
    if not uki_path.is_file():
        return False
    data = bytearray(uki_path.read_bytes())
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return False
    _mach, nsec, _ts, _sp, _sn, opt_sz, _ch = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    sec_off = pe_off + 24 + opt_sz
    sec_align = struct.unpack_from("<I", data, pe_off + 24 + 32)[0]
    keep = 0
    max_raw = 0
    max_va = 0
    for i in range(nsec):
        s = sec_off + i * 40
        name = data[s : s + 8].rstrip(b"\x00").decode("ascii", "replace")
        if name in (".osrel", ".cmdline", ".uname", ".linux", ".initrd"):
            break
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, s + 8)
        keep += 1
        max_raw = max(max_raw, rptr + rsz)
        max_va = max(max_va, va + max(vsz, rsz))
    if keep == 0 or max_raw == 0:
        return False
    # Zero stripped section headers and update NumberOfSections, SizeOfImage, CheckSum
    for i in range(keep, nsec):
        s = sec_off + i * 40
        data[s : s + 40] = b"\x00" * 40
    struct.pack_into("<H", data, pe_off + 6, keep)
    size_of_image = ((max_va + sec_align - 1) // sec_align) * sec_align
    struct.pack_into("<I", data, pe_off + 24 + 56, size_of_image)
    struct.pack_into("<I", data, pe_off + 24 + 64, 0)
    out_stub.parent.mkdir(parents=True, exist_ok=True)
    out_stub.write_bytes(bytes(data[:max_raw]))
    return True


def find_efi_stub(repo_root: pathlib.Path, cache_dir: pathlib.Path) -> pathlib.Path:
    saved = cache_dir / "linuxx64.efi.stub"
    if saved.is_file():
        return saved
    candidates = [
        repo_root
        / "build"
        / "mkosi-cache"
        / "fedora~45~x86-64~main.cache"
        / "usr"
        / "lib"
        / "systemd"
        / "boot"
        / "efi"
        / "linuxx64.efi.stub",
        pathlib.Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub"),
    ]
    for c in candidates:
        if c.is_file():
            cache_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(c, saved)
            return saved
    existing_uki = repo_root / "build" / "images" / "sbm-core-x86-64.efi"
    if extract_stub_from_uki(existing_uki, saved):
        print(f"Cached linuxx64.efi.stub ({saved.stat().st_size} B) from existing UKI", flush=True)
        return saved
    raise FileNotFoundError(
        "linuxx64.efi.stub not found; expected in build/alpine-cache/linuxx64.efi.stub or /usr/lib/systemd/boot/efi/"
    )


def find_tool(names: list[str], extra_dirs: list[str] | None = None) -> str:
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    for d in extra_dirs or ["/opt/homebrew/sbin", "/opt/homebrew/bin", "/usr/local/sbin", "/usr/sbin", "/sbin"]:
        for n in names:
            cand = pathlib.Path(d) / n
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    raise FileNotFoundError(f"Required tool not found: {names}")


def load_alpine_indexes(cache_dir: pathlib.Path, repos: list[str]) -> tuple[dict[str, dict], dict[str, list[str]]]:
    """Load & cache Alpine APKINDEX metadata for pure-Python dependency resolution."""
    idx_dir = cache_dir / "apk-index"
    idx_dir.mkdir(parents=True, exist_ok=True)
    by_name: dict[str, dict] = {}
    providers: dict[str, list[str]] = {}
    for repo in repos:
        tag = repo.rstrip("/").split("/")[-1]
        cached = idx_dir / f"{ALPINE_VER}-{tag}-APKINDEX.tar.gz"
        if not cached.is_file() or (time.time() - cached.stat().st_mtime > 86400):
            url = f"{repo}/x86_64/APKINDEX.tar.gz"
            print(f"Fetching {url}...", flush=True)
            cached.write_bytes(urllib.request.urlopen(url, timeout=60).read())
        with tarfile.open(cached, mode="r:gz") as tf:
            text = tf.extractfile("APKINDEX").read().decode("utf-8", errors="replace")
        for blk in text.split("\n\n"):
            if not blk.strip():
                continue
            rec: dict[str, str] = {}
            for line in blk.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    rec[k] = v
            name = rec.get("P")
            ver = rec.get("V")
            if not name or not ver:
                continue
            entry = {
                "name": name,
                "version": ver,
                "repo": repo,
                "size": int(rec.get("I", "0") or "0"),
                "license": rec.get("L", ""),
                "deps": rec.get("D", "").split(),
                "provides": rec.get("p", "").split(),
            }
            if name not in by_name:
                by_name[name] = entry
            for prov in entry["provides"]:
                token = re.split(r"[=<>~]", prov, maxsplit=1)[0]
                providers.setdefault(token, []).append(name)
    return by_name, providers


def resolve_alpine_deps(
    wanted: list[str],
    by_name: dict[str, dict],
    providers: dict[str, list[str]],
) -> list[dict]:
    """Resolve transitive Alpine musl package dependencies natively in Python."""
    skip_virtual = {
        "initramfs-generator",
        "linux-firmware-any",
        "mkinitfs",
        "busybox-binsh",
    }
    selected: dict[str, dict] = {}
    queue = list(wanted)
    while queue:
        raw = queue.pop(0)
        if not raw or raw.startswith("!"):
            continue
        tok = re.split(r"[=<>~]", raw, maxsplit=1)[0]
        if tok in skip_virtual:
            continue
        pkg = None
        if tok in by_name:
            pkg = by_name[tok]
        elif tok in providers:
            cands = providers[tok]
            # Prefer already-selected, else non-busybox/real package if exact, else shortest name
            chosen = next((c for c in cands if c in selected), None)
            if not chosen:
                cands_sorted = sorted(cands, key=lambda c: (c in skip_virtual, len(c), c))
                chosen = cands_sorted[0]
            pkg = by_name.get(chosen)
        if not pkg or pkg["name"] in selected:
            continue
        selected[pkg["name"]] = pkg
        for dep in pkg["deps"]:
            queue.append(dep)
    return [selected[k] for k in sorted(selected)]


def extract_apk_data_stream(apk_bytes: bytes) -> bytes:
    """Extract the final (data) tar stream from a multi-stream gzip Alpine .apk file."""
    buf = memoryview(apk_bytes)
    streams: list[bytes] = []
    while len(buf) > 2:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out = dec.decompress(buf) + dec.flush()
        except zlib.error:
            break
        streams.append(out)
        if not dec.unused_data:
            break
        buf = memoryview(dec.unused_data)
    if not streams:
        raise RuntimeError("Empty or invalid .apk gzip stream")
    return streams[-1]


def install_alpine_packages_native(
    pkgs: list[dict],
    cache_dir: pathlib.Path,
    rootfs: pathlib.Path,
    by_name_global: dict[str, dict],
) -> dict:
    """Download, cache, and extract Alpine .apk packages natively (zero Linux VM or root needed)."""
    apk_cache = cache_dir / "apk-pkg-cache"
    apk_cache.mkdir(parents=True, exist_ok=True)

    def fetch_one(pkg: dict) -> tuple[dict, pathlib.Path]:
        fname = f"{pkg['name']}-{pkg['version']}.apk"
        dst = apk_cache / fname
        if not dst.is_file() or dst.stat().st_size == 0:
            url = f"{pkg['repo']}/x86_64/{fname}"
            tmp = apk_cache / f".{fname}.tmp"
            tmp.write_bytes(urllib.request.urlopen(url, timeout=60).read())
            tmp.replace(dst)
        return pkg, dst

    print(f"Downloading/verifying {len(pkgs)} Alpine musl packages...", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        fetched = list(ex.map(fetch_one, pkgs))

    deferred_hardlinks: list[tuple[pathlib.Path, pathlib.Path]] = []
    for pkg, apk_path in fetched:
        tar_bytes = extract_apk_data_stream(apk_path.read_bytes())
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                rel = member.name.lstrip("./")
                if not rel or rel.startswith(".PKGINFO") or rel.startswith(".SIGN.") or rel.startswith(".pre-") or rel.startswith(".post-") or rel.startswith(".trigger"):
                    continue
                if ".." in pathlib.PurePosixPath(rel).parts:
                    continue
                target = rootfs / rel
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.issym():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if target.is_symlink() or target.is_file():
                        target.unlink()
                    elif target.is_dir():
                        continue
                    target.symlink_to(member.linkname)
                elif member.islnk():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    link_rel = member.linkname.lstrip("./")
                    deferred_hardlinks.append((rootfs / link_rel, target))
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if target.is_symlink() or target.is_file():
                        target.unlink()
                    src_f = tf.extractfile(member)
                    if src_f is not None:
                        target.write_bytes(src_f.read())
                        mode = member.mode & 0o777
                        if mode == 0:
                            mode = 0o644
                        target.chmod(mode | 0o600 if not (mode & 0o200) else mode)

    for src_p, dst_p in deferred_hardlinks:
        if src_p.is_file():
            if dst_p.exists() or dst_p.is_symlink():
                dst_p.unlink()
            try:
                os.link(src_p, dst_p)
            except OSError:
                shutil.copy2(src_p, dst_p)

    # Selectively extract Intel Wi-Fi (iwlwifi-*.ucode / *.pnvm) from linux-firmware-other
    # (Alpine v3.21 bundles Intel Wi-Fi inside linux-firmware-other rather than a separate iwlwifi pkg)
    if "linux-firmware-other" in by_name_global:
        other_pkg = by_name_global["linux-firmware-other"]
        _, other_apk = fetch_one(other_pkg)
        tar_bytes = extract_apk_data_stream(other_apk.read_bytes())
        iwl_count = 0
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                rel = member.name.lstrip("./")
                if not rel.startswith("lib/firmware/iwlwifi-"):
                    continue
                target = rootfs / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                if member.issym():
                    if target.is_symlink() or target.is_file():
                        target.unlink()
                    target.symlink_to(member.linkname)
                    iwl_count += 1
                elif member.isfile():
                    src_f = tf.extractfile(member)
                    if src_f is not None:
                        target.write_bytes(src_f.read())
                        target.chmod(0o644)
                        iwl_count += 1
        print(f"Extracted {iwl_count} Intel iwlwifi firmware files from linux-firmware-other", flush=True)

    # Ensure kmod applets are linked to /bin/kmod (overriding busybox fallback)
    kmod_bin = rootfs / "bin" / "kmod"
    if kmod_bin.is_file():
        sbin = rootfs / "sbin"
        sbin.mkdir(parents=True, exist_ok=True)
        for applet in ("modprobe", "insmod", "rmmod", "lsmod", "modinfo", "depmod"):
            ap = sbin / applet
            if ap.is_symlink() or ap.is_file():
                ap.unlink()
            ap.symlink_to("/bin/kmod")

    manifest_pkgs = [
        {
            "name": p["name"],
            "version": p["version"],
            "size": p["size"],
            "license": p["license"],
        }
        for p in pkgs
    ]
    return {
        "config": {
            "distribution": "alpine",
            "release": ALPINE_VER,
            "architecture": "x86-64",
            "version": SBM_VERSION,
        },
        "packages": manifest_pkgs,
    }


def elf_dt_needed(path: pathlib.Path) -> list[str]:
    """Pure-Python ELF64 DT_NEEDED parser (replaces readelf -d on macOS & Linux)."""
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return []
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    loads: list[tuple[int, int, int]] = []
    dyn_off = dyn_sz = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from("<IIQQQQ", data, off)
        if p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:  # PT_DYNAMIC
            dyn_off, dyn_sz = p_offset, p_filesz
    if dyn_sz == 0:
        return []
    strtab_va = None
    needed_offs: list[int] = []
    for pos in range(dyn_off, dyn_off + dyn_sz, 16):
        d_tag, d_val = struct.unpack_from("<qQ", data, pos)
        if d_tag == 0:
            break
        if d_tag == 5:  # DT_STRTAB
            strtab_va = d_val
        elif d_tag == 1:  # DT_NEEDED
            needed_offs.append(d_val)
    if strtab_va is None:
        return []
    strtab_off = None
    for vaddr, foff, fsz in loads:
        if vaddr <= strtab_va < vaddr + fsz:
            strtab_off = foff + (strtab_va - vaddr)
            break
    if strtab_off is None:
        return []
    out: list[str] = []
    for noff in needed_offs:
        start = strtab_off + noff
        end = data.find(b"\x00", start)
        if end > start:
            out.append(data[start:end].decode("utf-8", "replace"))
    return out


def write_newc_cpio_zstd(root_dir: pathlib.Path, out_zstd: pathlib.Path) -> None:
    """Write a deterministic SVR4 newc cpio archive compressed with zstd (pure Python + zstd)."""
    zstd_bin = find_tool(["zstd"])
    proc = subprocess.Popen(
        [zstd_bin, "-12", "-T0", "-f", "-o", str(out_zstd)],
        stdin=subprocess.PIPE,
    )
    assert proc.stdin is not None

    def pad4(n: int) -> bytes:
        rem = n & 3
        return b"\x00" * ((4 - rem) & 3)

    def emit(rel: str, mode: int, payload: bytes, ino: int, nlink: int = 1) -> None:
        name_b = rel.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{ino:08x}"
            f"{mode:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{nlink:08x}"
            f"{SOURCE_DATE_EPOCH:08x}"
            f"{len(payload):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}"
            f"{0:08x}"
        ).encode("ascii")
        proc.stdin.write(hdr)
        proc.stdin.write(name_b)
        proc.stdin.write(pad4(len(hdr) + len(name_b)))
        if payload:
            proc.stdin.write(payload)
            proc.stdin.write(pad4(len(payload)))

    entries: list[tuple[str, pathlib.Path]] = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames.sort()
        filenames.sort()
        dp = pathlib.Path(dirpath)
        for d in dirnames:
            p_cur = dp / d
            entries.append((p_cur.relative_to(root_dir).as_posix(), p_cur))
        for f in filenames:
            p_cur = dp / f
            entries.append((p_cur.relative_to(root_dir).as_posix(), p_cur))
    entries.sort(key=lambda x: x[0])

    ino = 1
    for rel, path in entries:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            payload = os.readlink(path).encode("utf-8")
            emit(rel, stat.S_IFLNK | 0o777, payload, ino)
        elif stat.S_ISDIR(st.st_mode):
            emit(rel, stat.S_IFDIR | (st.st_mode & 0o777), b"", ino, nlink=2)
        elif stat.S_ISREG(st.st_mode):
            emit(rel, stat.S_IFREG | (st.st_mode & 0o777), path.read_bytes(), ino)
        ino += 1
    emit("TRAILER!!!", 0, b"", 0)
    proc.stdin.close()
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"zstd exited with {rc}")


def build_dm_verity_native(data_path: pathlib.Path, out_verity: pathlib.Path, salt_hex: str) -> str:
    """Generate Linux dm-verity v1 (SHA-256, 4096 B blocks) hash tree + superblock in pure Python."""
    bs = 4096
    salt = bytes.fromhex(salt_hex)
    data_size = data_path.stat().st_size
    if data_size == 0 or data_size % bs != 0:
        raise ValueError(f"dm-verity data image must be a non-zero multiple of {bs} bytes")
    data_blocks = data_size // bs

    def hash_blocks(blocks_iter) -> list[bytes]:
        out_blocks: list[bytes] = []
        buf = bytearray()
        for blk in blocks_iter:
            h = hashlib.sha256(salt)
            h.update(blk)
            buf.extend(h.digest())
            if len(buf) == bs:
                out_blocks.append(bytes(buf))
                buf.clear()
        if buf:
            buf.extend(b"\x00" * (bs - len(buf)))
            out_blocks.append(bytes(buf))
        return out_blocks

    def iter_data_blocks():
        with data_path.open("rb") as f:
            while True:
                chunk = f.read(bs)
                if not chunk:
                    break
                yield chunk

    levels: list[list[bytes]] = []
    cur = hash_blocks(iter_data_blocks())
    levels.append(cur)
    while len(cur) > 1:
        cur = hash_blocks(cur)
        levels.append(cur)

    h = hashlib.sha256(salt)
    h.update(levels[-1][0])
    roothash = h.hexdigest()

    # Build deterministic 16-byte verity UUID
    v_uuid = hashlib.sha256(bytes.fromhex(roothash) + b"sbm-alpine-verity-uuid").digest()[:16]
    algo = b"sha256".ljust(32, b"\x00")
    salt_field = salt.ljust(256, b"\x00")
    sb = struct.pack(
        "<8sII16s32sIIQH6s256s",
        b"verity\x00\x00",
        1,  # version
        1,  # hash_type = normal
        v_uuid,
        algo,
        bs,
        bs,
        data_blocks,
        len(salt),
        b"\x00" * 6,
        salt_field,
    ).ljust(bs, b"\x00")

    with out_verity.open("wb") as f:
        f.write(sb)
        # Linux dm-verity stores levels top-down (root hash block at block 1, leaves last)
        for lvl in reversed(levels):
            for blk in lvl:
                f.write(blk)
    return roothash


def build_uki_native(
    stub_path: pathlib.Path,
    os_release_bytes: bytes,
    cmdline_str: str,
    uname_str: str,
    linux_bytes: bytes,
    initrd_bytes: bytes,
    out_uki: pathlib.Path,
) -> None:
    """Pure-Python PE32+ UKI builder (appends .osrel/.cmdline/.uname/.linux/.initrd to linuxx64.efi.stub)."""
    data = bytearray(stub_path.read_bytes())
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off : pe_off + 4] == b"PE\x00\x00", "Invalid PE stub"
    _mach, orig_nsec, _ts, _sp, _sn, opt_sz, _ch = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    sec_off = pe_off + 24 + opt_sz
    sec_align, file_align = struct.unpack_from("<II", data, pe_off + 24 + 32)
    size_of_headers = struct.unpack_from("<I", data, pe_off + 24 + 60)[0]

    def align_up(v: int, a: int) -> int:
        return ((v + a - 1) // a) * a

    max_va = 0
    max_raw = len(data)
    for i in range(orig_nsec):
        s = sec_off + i * 40
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, s + 8)
        max_va = max(max_va, va + max(vsz, rsz))
        max_raw = max(max_raw, rptr + rsz)

    new_sections = [
        (b".osrel", os_release_bytes, 0x40000040),
        (b".cmdline", cmdline_str.encode("utf-8"), 0x40000040),
        (b".uname", uname_str.encode("utf-8"), 0x40000040),
        (b".linux", linux_bytes, 0x40000020),
        (b".initrd", initrd_bytes, 0x40000040),
    ]
    total_nsec = orig_nsec + len(new_sections)
    if sec_off + total_nsec * 40 > size_of_headers:
        raise RuntimeError("Not enough space in PE header table for UKI sections")

    cur_va = align_up(max_va, sec_align)
    cur_raw = align_up(max_raw, file_align)
    if len(data) < cur_raw:
        data.extend(b"\x00" * (cur_raw - len(data)))

    for idx, (name_b, payload, chars) in enumerate(new_sections):
        vsz = len(payload)
        rsz = align_up(vsz, file_align)
        hdr_pos = sec_off + (orig_nsec + idx) * 40
        struct.pack_into(
            "<8sIIIIIIHHI",
            data,
            hdr_pos,
            name_b.ljust(8, b"\x00")[:8],
            vsz,
            cur_va,
            rsz,
            cur_raw,
            0,
            0,
            0,
            0,
            chars,
        )
        data.extend(payload)
        if rsz > vsz:
            data.extend(b"\x00" * (rsz - vsz))
        cur_raw += rsz
        cur_va = align_up(cur_va + max(vsz, rsz), sec_align)

    struct.pack_into("<H", data, pe_off + 6, total_nsec)
    struct.pack_into("<I", data, pe_off + 24 + 56, cur_va)  # SizeOfImage
    struct.pack_into("<I", data, pe_off + 24 + 64, 0)  # CheckSum
    out_uki.write_bytes(bytes(data))


def prune_kernel_and_firmware(rootfs: pathlib.Path) -> str:
    mod_base = rootfs / "lib" / "modules"
    kvers = sorted(p.name for p in mod_base.iterdir() if p.is_dir())
    if not kvers:
        raise RuntimeError(f"No kernel modules found under {mod_base}")
    kver = kvers[0]
    mod_dir = mod_base / kver
    dep_map = read_module_deps(mod_dir)
    prefixes = tuple(
        [f"kernel/{rel}/" for rel in PRUNE_KERNEL_TOP_DIRS]
        + [f"kernel/drivers/{rel}/" for rel in PRUNE_DRIVER_DIRS]
    )
    keep = module_closure(dep_map, (rel for rel in dep_map if not rel.startswith(prefixes)))
    missing = sorted(rel for rel in keep if not (mod_dir / rel).is_file())
    if missing:
        raise RuntimeError(f"Missing retained kernel modules: {', '.join(missing)}")
    for rel in dep_map.keys() - keep:
        (mod_dir / rel).unlink(missing_ok=True)

    # Prune non-Wi-Fi blobs from mediatek / brcm firmware to save tens of MiB
    fw = rootfs / "lib" / "firmware"
    mtk = fw / "mediatek"
    if mtk.is_dir():
        for entry in list(mtk.iterdir()):
            name = entry.name.lower()
            # Keep Wi-Fi firmware (mt79*, mt76*, WIFI_*, BT_RAM needed by combo chips)
            if not (
                name.startswith("mt76")
                or name.startswith("mt79")
                or name.startswith("wifi_")
                or name.startswith("bt_ram")
            ):
                if entry.is_dir():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    entry.unlink(missing_ok=True)
    brcm = fw / "brcm"
    if brcm.is_dir():
        for entry in list(brcm.iterdir()):
            if not entry.name.startswith("brcmfmac"):
                if entry.is_dir():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    entry.unlink(missing_ok=True)

    # Keep Intel display power-management firmware for the laptop panel driver.
    i915_fw = fw / "i915"
    if i915_fw.is_dir():
        for entry in i915_fw.iterdir():
            if entry.name.endswith((".bin", ".bin.zst", ".bin.xz")) and "_dmc" not in entry.name:
                entry.unlink()

    # Remove docs, manpages, headers, static libs
    for junk in [
        rootfs / "usr" / "share" / "doc",
        rootfs / "usr" / "share" / "man",
        rootfs / "usr" / "share" / "info",
        rootfs / "usr" / "include",
        rootfs / "boot" / "System.map-lts",
        rootfs / "boot" / "config-lts",
    ]:
        if junk.is_dir():
            shutil.rmtree(junk, ignore_errors=True)
        elif junk.exists():
            junk.unlink(missing_ok=True)

    # Regenerate modules.dep / modules.alias if host has Linux depmod (otherwise keep linux-lts prebuilt indexes)
    if shutil.which("depmod") and sys.platform.startswith("linux"):
        run(["depmod", "-b", str(rootfs), kver])
    return kver


def parse_apk_installed_manifest(rootfs: pathlib.Path) -> dict:
    db = rootfs / "lib" / "apk" / "db" / "installed"
    packages = []
    cur: dict = {}
    if db.is_file():
        for line in db.read_text(errors="replace").splitlines():
            if not line:
                if "name" in cur:
                    packages.append(cur)
                cur = {}
            elif line.startswith("P:"):
                cur["name"] = line[2:]
            elif line.startswith("V:"):
                cur["version"] = line[2:]
            elif line.startswith("I:"):
                try:
                    cur["size"] = int(line[2:])
                except ValueError:
                    cur["size"] = 0
            elif line.startswith("L:"):
                cur["license"] = line[2:]
        if "name" in cur:
            packages.append(cur)
    return {
        "config": {
            "distribution": "alpine",
            "release": ALPINE_VER,
            "architecture": "x86-64",
            "version": SBM_VERSION,
        },
        "packages": packages,
    }


def write_rootfs_config_and_init(
    rootfs: pathlib.Path,
    sbm_cored: pathlib.Path,
    sbm_ctl: pathlib.Path,
    sbm_recovery_ui: pathlib.Path,
    sbm_live: pathlib.Path,
    sbm_component_boot: pathlib.Path,
) -> None:
    # Install static musl sbm-cored, sbm-ctl, and sbm-recovery-ui (direct /dev/fb0 GUI)
    usr_bin = rootfs / "usr" / "bin"
    usr_bin.mkdir(parents=True, exist_ok=True)
    shutil.copy2(sbm_cored, usr_bin / "sbm-cored")
    shutil.copy2(sbm_ctl, usr_bin / "sbm-ctl")
    shutil.copy2(sbm_recovery_ui, usr_bin / "sbm-recovery-ui")
    (usr_bin / "sbm-cored").chmod(0o755)
    (usr_bin / "sbm-ctl").chmod(0o755)
    (usr_bin / "sbm-recovery-ui").chmod(0o755)

    # Create busybox symlinks cleanly (since apk ran with --no-scripts)
    bb_links = [
        ("bin", [
            "sh", "ash", "cat", "chmod", "chown", "cp", "date", "dd", "df",
            "dmesg", "echo", "env", "false", "grep", "egrep", "fgrep", "gunzip",
            "gzip", "hostname", "kill", "ln", "login", "ls", "mkdir", "mknod",
            "mktemp", "more", "mount", "mv", "netstat", "pidof", "ping", "ps",
            "pwd", "rm", "rmdir", "sed", "sleep", "stat", "stty", "su", "sync",
            "tar", "touch", "true", "umount", "uname", "usleep", "vi", "watch", "zcat",
        ]),
        ("sbin", [
            "depmod", "halt", "ifconfig", "init", "insmod", "klogd", "losetup",
            "lsmod", "mdev", "mkswap", "modinfo", "modprobe", "poweroff",
            "reboot", "rmmod", "route", "swapoff", "swapon", "switch_root",
            "sysctl", "syslogd", "udhcpc", "chroot",
        ]),
        ("usr/bin", [
            "[", "[[", "awk", "basename", "clear", "cut", "diff", "dirname",
            "du", "expr", "find", "free", "head", "hexdump", "id", "killall",
            "less", "md5sum", "nc", "nohup", "nproc", "od", "pgrep", "pkill",
            "printf", "readlink", "realpath", "reset", "seq", "sha256sum",
            "sort", "strings", "tail", "tee", "test", "timeout", "top", "tr",
            "tty", "uniq", "uptime", "wc", "wget", "which", "xargs", "yes",
            "unshare", "setsid",
        ]),
    ]
    for sub, names in bb_links:
        d = rootfs / sub
        d.mkdir(parents=True, exist_ok=True)
        for name in names:
            target = d / name
            if not target.exists() and not target.is_symlink():
                target.symlink_to("/bin/busybox")

    # Minimal /etc/passwd, /etc/group, /etc/shadow, /etc/shells, /etc/hosts
    etc = rootfs / "etc"
    etc.mkdir(parents=True, exist_ok=True)
    (etc / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/sh\n"
        "sshd:x:22:22:sshd:/var/empty:/sbin/nologin\n"
        "sbm:x:1000:1000:SBM:/var/lib/sbm:/bin/sh\n"
        "sbm-ui:x:990:990:SBM Recovery UI:/run/sbm/ui:/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/:/sbin/nologin\n"
    )
    (etc / "group").write_text(
        "root:x:0:root\n"
        "tty:x:5:sbm-ui\n"
        "sshd:x:22:\n"
        "input:x:23:sbm-ui\n"
        "video:x:27:sbm-ui\n"
        "sbm-ui:x:990:\n"
        "sbm:x:1000:sbm,sbm-ui\n"
        "nobody:x:65534:\n"
    )
    (etc / "shadow").write_text(
        "root:*:19000:0:99999:7:::\n"
        "sshd:!:19000:0:99999:7:::\n"
        "sbm:*:19000:0:99999:7:::\n"
        "sbm-ui:!:19000:0:99999:7:::\n"
        "nobody:!:19000:0:99999:7:::\n"
    )
    (etc / "shadow").chmod(0o600)
    (etc / "shells").write_text("/bin/sh\n/bin/ash\n")
    (etc / "hosts").write_text("127.0.0.1 localhost sbm-core sbm-recovery\n::1 localhost\n")
    (etc / "hostname").write_text("sbm-core\n")
    (etc / "os-release").write_text(
        'NAME="Recovery Linux"\n'
        'ID=sbm-core\n'
        f'VERSION="{SBM_VERSION} (Alpine Minimal)"\n'
        f'VERSION_ID="{SBM_VERSION}"\n'
        f'PRETTY_NAME="Recovery Linux {SBM_VERSION}"\n'
    )
    sbm_lib = rootfs / "usr" / "lib" / "sbm"
    sbm_lib.mkdir(parents=True, exist_ok=True)
    shutil.copy2(sbm_live, sbm_lib / "sbm-live")
    # Read-only TCB: boot verifier + PID-1 supervisor (never overridable by components).
    shutil.copy2(sbm_component_boot, sbm_lib / "sbm-component-boot")
    (sbm_lib / "sbm-component-boot").chmod(0o755)
    epochs = "".join(
        f"SBM_BASE_EPOCH_{name}={int(os.environ.get(f'SBM_BASE_EPOCH_{name}', '1'))}\n"
        for name in SBM_EPOCH_COMPONENTS
    )
    (sbm_lib / "release").write_text(
        f"SBM_VERSION={SBM_VERSION}\n"
        f"SBM_SOURCE_VERSION={SBM_SOURCE_VERSION}\n"
        f"SBM_DESKTOP_BUNDLED={1 if SBM_WITH_DESKTOP else 0}\n"
        "SBM_CORE_FLAVOR=recovery-linux-minimal\n"
        f"SBM_BASE_ABI={SBM_BASE_ABI}\n"
        f"SBM_BASE_BUILD_UNIX={SOURCE_DATE_EPOCH}\n"
        f"SBM_PRODUCTION_TRUST={SBM_PRODUCTION_TRUST}\n"
        f"SBM_BASE_IPC_MIN={SBM_BASE_IPC_MIN}\n"
        f"SBM_BASE_IPC_MAX={SBM_BASE_IPC_MAX}\n"
        f"{epochs}"
    )
    trust_dir = sbm_lib / "trust"
    trust_dir.mkdir(parents=True, exist_ok=True)
    if SBM_RELEASE_KEYS:
        release_keys = json.loads(pathlib.Path(SBM_RELEASE_KEYS).read_text())
        if release_keys.get("scope") != "release" or release_keys.get("schema_version") != "1.0":
            raise SystemExit(f"{SBM_RELEASE_KEYS}: not a release-scope TrustKeySet v1.0")
        if any("secret" in key or "private" in key for key in release_keys.get("keys", [])):
            raise SystemExit(f"{SBM_RELEASE_KEYS}: refusing to embed private key material")
    else:
        if SBM_PRODUCTION_TRUST == "1":
            print("WARNING: production image without SBM_RELEASE_KEYS: no component override can verify", flush=True)
        release_keys = {"schema_version": "1.0", "scope": "release", "keys": [], "revoked_key_ids": []}
    (trust_dir / "release-keys.json").write_text(json.dumps(release_keys, indent=2, sort_keys=True) + "\n")
    (trust_dir / "release-keys.json").chmod(0o644)
    (etc / "apk").mkdir(parents=True, exist_ok=True)
    (etc / "apk" / "repositories").write_text(
        f"{ALPINE_MIRROR}/{ALPINE_VER}/main\n"
        f"{ALPINE_MIRROR}/{ALPINE_VER}/community\n"
    )

    # OpenSSH config (locked down by default; sbm-cored drops 00-sbm-lan.conf when provisioned)
    ssh_dir = etc / "ssh"
    (ssh_dir / "sshd_config.d").mkdir(parents=True, exist_ok=True)
    (ssh_dir / "sshd_config").write_text(
        "Include /etc/ssh/sshd_config.d/*.conf\n"
        "Port 22\n"
        "Protocol 2\n"
        "HostKey /etc/ssh/ssh_host_ed25519_key\n"
        "PubkeyAuthentication yes\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "PermitRootLogin no\n"
        "UseDNS no\n"
        "PidFile /run/sshd.pid\n"
        "Subsystem sftp /usr/lib/ssh/sftp-server\n"
    )

    # BusyBox udhcpc hook script (configures IP, default route, DNS)
    udhcpc_dir = rootfs / "usr" / "share" / "udhcpc"
    udhcpc_dir.mkdir(parents=True, exist_ok=True)
    udhcpc_script = udhcpc_dir / "default.script"
    udhcpc_script.write_text(
        """#!/bin/sh
[ -z "$1" ] && exit 1
case "$1" in
    deconfig)
        ip -4 addr flush dev "$interface" scope global 2>/dev/null || true
        ;;
    renew|bound)
        address="$ip/${mask:-24}"
        if ! ip -4 -o addr show dev "$interface" scope global | awk -v address="$address" '$4 == address { found = 1 } END { exit !found }'; then
            ip -4 addr flush dev "$interface" scope global 2>/dev/null || true
            ip -4 addr add "$address" dev "$interface" 2>/dev/null || true
        fi
        if [ -n "$router" ]; then
            for r in $router; do
                ip route replace default via "$r" dev "$interface" 2>/dev/null || true
                break
            done
        fi
        if [ -n "$dns" ]; then
            : > /etc/resolv.conf.tmp
            for d in $dns; do
                echo "nameserver $d" >> /etc/resolv.conf.tmp
            done
            mv /etc/resolv.conf.tmp /etc/resolv.conf
        fi
        ;;
esac
exit 0
"""
    )
    udhcpc_script.chmod(0o755)

    # Directories
    for d in [
        "proc", "sys", "dev", "dev/pts", "run", "run/sbm", "tmp",
        "root", "var/empty", "var/lib/sbm", "boot/efi", "mnt",
        # `/` is mounted read-only: every runtime mountpoint must already exist.
        "efi", "opt/desktop",
    ]:
        (rootfs / d).mkdir(parents=True, exist_ok=True)
    (rootfs / "tmp").chmod(0o1777)

    # Hotplug device permissions for the unprivileged `sbm-ui` (uid 990). POSIX ERE `+`
    # keeps `/dev/tty` (no digits) at its default 0666.
    (etc / "mdev.conf").write_text(
        "fb[0-9]+ root:video 0660\n"
        "input/event[0-9]+ root:input 0660\n"
        "tty[0-9]+ root:tty 0660\n"
    )

    # Keep simpledrm as the default. Load i915 explicitly for laptop panels that need it.
    modprobe_dir = rootfs / "etc" / "modprobe.d"
    modprobe_dir.mkdir(parents=True, exist_ok=True)
    (modprobe_dir / "sbm-display.conf").write_text("blacklist i915\n")

    # Fast PID-1 /sbin/sbm-init (zero systemd; starts GUI + sbm-cored immediately while drivers load in parallel!)
    sbm_init = rootfs / "sbin" / "sbm-init"
    sbm_init.write_text(
        """#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root
export TERM=linux

# The initramfs moves /proc, /sys, /dev and /run into the verified root.
# `/` is read-only dm-verity; /run, /tmp, /root, /etc, /var and /opt/desktop are writable.
mkdir -p /dev/pts /run/sbm
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true

# Runtime permissions (§3.2 item 7): /run/sbm 0750 root:sbm, /run/sbm/ui 0750 sbm-ui:sbm,
# logs readable by the unprivileged UI through the sbm group.
chown root:sbm /run/sbm && chmod 0750 /run/sbm
mkdir -p /run/sbm/ui /run/sbm/components
chown sbm-ui:sbm /run/sbm/ui && chmod 0750 /run/sbm/ui
chmod 0755 /run/sbm/components
for f in init.log cored.log recovery-ui.log wifi-debug.log wpa_supplicant.log; do
    : >>"/run/sbm/$f"
    chown root:sbm "/run/sbm/$f"
    chmod 0640 "/run/sbm/$f"
done

exec 3>>/run/sbm/init.log
log() { echo "[$(cut -d' ' -f1 /proc/uptime)] $*" >&3; }
log "Recovery Linux sbm-init starting (demand-paged zero-bloat)"

hostname sbm-recovery 2>/dev/null || true
ip link set lo up 2>/dev/null || true

# Load keyboard, USB mouse, and I2C-HID precision touchpad drivers immediately
modprobe -a -q evdev usbhid hid-generic i8042 atkbd psmouse intel-lpss-pci intel-lpss-acpi i2c-designware-platform i2c-designware-pci i2c-hid-acpi hid-multitouch 2>/dev/null &
# Coldplug with /etc/mdev.conf permissions, then keep a netlink hotplug daemon so late
# DRM/fbdev and USB input devices get the same video/input/tty group ownership.
mdev -s 2>/dev/null || true
mdev -d 2>/dev/null || log "mdev -d hotplug daemon failed to start"

load_panel_driver() {
    for brightness in /sys/class/backlight/*/brightness; do
        [ ! -e "$brightness" ] || return
    done
    case "$(cat /sys/class/dmi/id/chassis_type 2>/dev/null)" in
        8|9|10|14|30|31|32) ;;
        *) return ;;
    esac
    for boot_vga in /sys/bus/pci/devices/*/boot_vga; do
        [ -r "$boot_vga" ] || continue
        [ "$(cat "$boot_vga")" = 1 ] || continue
        [ "$(cat "${boot_vga%/*}/vendor")" = 0x8086 ] || continue
        if ! modprobe i915 >&3 2>&1; then
            log "Intel display driver probe failed"
        fi
        return
    done
}

# Load PCI/USB/HID/Wi-Fi/Ethernet drivers + wired DHCP in background so Recovery Linux GUI paints in ~1.2-1.8s!
(
    for driver in vmd nvme; do
        if ! modprobe "$driver" >&3 2>&1; then
            log "Storage driver probe failed: $driver"
        fi
    done
    for pass in 1 2; do
        MODS=""
        for modalias in /sys/bus/pci/devices/*/modalias /sys/bus/acpi/devices/*/modalias /sys/bus/platform/devices/*/modalias /sys/bus/i2c/devices/*/modalias /sys/bus/serio/devices/*/modalias /sys/bus/virtio/devices/*/modalias /sys/bus/usb/devices/*/modalias /sys/bus/hid/devices/*/modalias /sys/bus/sdio/devices/*/modalias; do
            [ -r "$modalias" ] || continue
            MODS="$MODS $(cat "$modalias")"
        done
        [ -n "$MODS" ] && modprobe -a -b -q $MODS 2>/dev/null || true
    done
    load_panel_driver &
    mdev -s 2>/dev/null || true
    for rf in /sys/class/rfkill/rfkill*/soft; do
        [ -w "$rf" ] && echo 0 > "$rf" 2>/dev/null || true
    done
    for iface_path in /sys/class/net/*; do
        iface="$(basename "$iface_path")"
        [ "$iface" = "lo" ] && continue
        [ -d "$iface_path/wireless" ] && continue
        ip link set "$iface" up 2>/dev/null || true
        udhcpc -i "$iface" -b -R -x hostname:sbm-recovery >/dev/null 2>&1 &
    done
    echo "[$(cut -d' ' -f1 /proc/uptime)] drivers + ethernet ready" >> /run/sbm/init.log
) &

# Optional serial debug probe on ttyS0 for QEMU verification (non-blocking)
if [ -c /dev/ttyS0 ] && grep -q "console=ttyS0" /proc/cmdline; then
    (
        sleep 1
        echo "SBM_CORE_ALPINE_READY uptime=$(cut -d' ' -f1 /proc/uptime) mode=$(cat /run/sbm/mode 2>/dev/null)" > /dev/ttyS0
        sleep 4
        {
            echo "=== SBM_DEBUG_DUMP ==="
            echo "UPTIME: $(cat /proc/uptime)"
            echo "MODE: $(cat /run/sbm/mode 2>/dev/null)"
            echo "MEM: $(awk '/^(MemTotal|MemAvailable|Buffers|Cached):/{printf "%s%s ", $1, $2}' /proc/meminfo)"
            echo "SCREEN_QOI: $(ls -l /run/sbm/ui/screen.qoi 2>&1)"
            echo "PS: $(ps -o pid,comm 2>&1 | tr '\n' ' ')"
            echo "IP: $(ip -4 -o a 2>&1 | tr '\n' ' ')"
            echo "BLKID: $(blkid 2>&1 | tr '\n' ' ')"
            echo "CORED_LOG: $(cat /run/sbm/cored.log 2>&1 | tr '\n' ' ')"
            echo "UI_LOG: $(cat /run/sbm/recovery-ui.log 2>&1 | tr '\n' ' ')"
            echo "COMPONENTS: $(cat /run/sbm/components/state.json 2>&1 | tr '\n' ' ')"
            echo "INIT_LOG: $(grep sbm-component-boot /run/sbm/init.log 2>&1 | tail -n 20 | tr '\n' ' ')"
            echo "KMSG_SBM: $(dmesg 2>&1 | grep SBM | tr '\n' ' ')"
            echo "=== END_SBM_DEBUG ==="
        } > /dev/ttyS0
    ) &
fi

# Verify signed component overrides from the boot ESP into RAM and bind-mount them
# read-only over the base binaries. Any failure means "base binaries only"; never fatal.
/usr/lib/sbm/sbm-component-boot boot </dev/null >/dev/null 2>&1
log "sbm-component-boot boot rc=$?"

# Leave boot status visible until the GUI opens the framebuffer and takes over fbcon.
printf '\033[?25l\033[9;0]' >/dev/tty1 2>/dev/null || true
echo 0 >/sys/class/graphics/fbcon/cursor_blink 2>/dev/null || true

# Hand PID 1 to the Rust supervisor: zombie reaping, cored -> recovery-ui readiness,
# crash-loop rollback, F2 shell (exit 77) and orderly reboot/poweroff.
exec 3>&-
exec /usr/lib/sbm/sbm-component-boot supervise
"""
    )
    sbm_init.chmod(0o755)

    # Live Recovery Status Console (calm ANSI in-place refresh, zero clear-screen flicker!)
    console = sbm_lib / "recovery-console"
    console.write_text(
        """#!/bin/sh
# Calm, zero-flicker live console on tty1.
VER="$(awk -F= '/^SBM_VERSION=/{print $2}' /usr/lib/sbm/release 2>/dev/null)"
[ -z "$VER" ] && VER="alpine"

printf '\\033[2J\\033[H\\033[?25l'
trap 'stty sane 2>/dev/null || true; printf "\\033[?25h"' EXIT

render() {
    HOST="$(hostname 2>/dev/null || echo sbm-core)"
    UP="$(awk '{printf "%.1fs", $1}' /proc/uptime 2>/dev/null)"
    MODE="$(cat /run/sbm/mode 2>/dev/null || echo backing-protected)"
    IPS="$(ip -4 -o addr show scope global 2>/dev/null | awk '{printf "%s=%s  ", $2, $4}')"
    [ -z "$IPS" ] && IPS="(acquiring DHCP...)"
    WIFI_IF="$(iw dev 2>/dev/null | awk '/Interface/{print $2; exit}')"
    if [ -n "$WIFI_IF" ]; then
        WIFI_SSID="$(iw dev "$WIFI_IF" link 2>/dev/null | awk '/SSID:/{$1=""; sub(/^ /, ""); print; exit}')"
        WIFI_SIG="$(iw dev "$WIFI_IF" link 2>/dev/null | awk '/signal:/{print $2, $3; exit}')"
        WIFI_OP="$(cat "/sys/class/net/$WIFI_IF/operstate" 2>/dev/null || echo down)"
        if [ -n "$WIFI_SSID" ]; then
            WIFI="$WIFI_IF connected: $WIFI_SSID ($WIFI_SIG)"
        else
            WIFI="$WIFI_IF ($WIFI_OP)"
        fi
    else
        WIFI="(none / wired)"
    fi
    WIFI_LOG="$(tail -n 1 /run/sbm/wpa_supplicant.log 2>/dev/null)"
    [ -z "$WIFI_LOG" ] && WIFI_LOG="$(tail -n 1 /run/sbm/wifi-debug.log 2>/dev/null)"
    [ -z "$WIFI_LOG" ] && WIFI_LOG="(idle)"
    SSHD_STATE="inactive"
    pidof sshd >/dev/null 2>&1 && SSHD_STATE="ACTIVE (pubkey-only)"
    CORED_STATE="starting"
    pidof sbm-cored >/dev/null 2>&1 && CORED_STATE="ACTIVE (:7483)"
    DISKS="$(lsblk -dn -o NAME,SIZE,TRAN,MODEL 2>/dev/null | head -n 6)"

    printf '\\033[H'
    printf '\\033[1;36m========================================================================\\033[0m\\n'
    printf '\\033[1;37m  SMART BOOT MENU — RECOVERY LINUX %s (Zero-Bloat Demand-Paged)\\033[0m\\033[K\\n' "$VER"
    printf '\\033[1;36m========================================================================\\033[0m\\n\\033[K\\n'
    printf '  Uptime / Mode :  %s   |   RAM mode: %s\\033[K\\n' "$UP" "$MODE"
    printf '  Hostname      :  %s.local\\033[K\\n' "$HOST"
    printf '  IPv4          :  %s\\033[K\\n' "$IPS"
    printf '  Wi-Fi         :  %s\\033[K\\n' "$WIFI"
    printf '  Wi-Fi Status  :  %.64s\\033[K\\n' "$WIFI_LOG"
    printf '  Headless SSH  :  %s   (ssh sbm@%s.local)\\033[K\\n' "$SSHD_STATE" "$HOST"
    printf '  LAN API / OTA :  %s\\033[K\\n\\033[K\\n' "$CORED_STATE"
    printf '\\033[1;33m  Detected Storage:\\033[0m\\033[K\\n'
    echo "$DISKS" | while IFS= read -r line; do
        printf '    %s\\033[K\\n' "$line"
    done
    printf '\\033[K\\n\\033[1;32m  Keys: [s] Root Shell   [l] View Logs   [r] Reboot   [p] Power Off\\033[0m\\033[K\\n'
    printf '\\033[J'
}

while true; do
    render
    # BusyBox ash lacks `read -n 1`; use POSIX stty raw + 2.0s timeout + 1-byte dd.
    stty -icanon -echo min 0 time 20 2>/dev/null || true
    KEY="$(dd bs=1 count=1 2>/dev/null)"
    case "$KEY" in
        s|S)
            stty sane 2>/dev/null || true
            printf '\\033[?25h\\033[2J\\033[H'
            echo "Entering Recovery Linux root shell (type 'exit' to return to status screen)..."
            /bin/sh
            printf '\\033[2J\\033[H\\033[?25l'
            ;;
        l|L)
            stty sane 2>/dev/null || true
            printf '\\033[?25h\\033[2J\\033[H'
            echo "=== /run/sbm/wifi-debug.log ==="
            tail -n 12 /run/sbm/wifi-debug.log 2>/dev/null || true
            echo "=== /run/sbm/wpa_supplicant.log ==="
            tail -n 12 /run/sbm/wpa_supplicant.log 2>/dev/null || true
            echo "=== /run/sbm/udhcpc.log ==="
            tail -n 10 /run/sbm/udhcpc.log 2>/dev/null || true
            echo "=== /run/sbm/cored.log ==="
            tail -n 12 /run/sbm/cored.log 2>/dev/null || true
            echo ""
            printf "Press Enter to return..."
            read -r _
            printf '\\033[2J\\033[H\\033[?25l'
            ;;
        r|R)
            stty sane 2>/dev/null || true
            printf '\\033[?25h\\nRebooting...\\n'
            # BusyBox reboot signals PID 1 (SIGTERM) for an orderly supervisor shutdown.
            reboot || { sync; reboot -f; }
            ;;
        p|P)
            stty sane 2>/dev/null || true
            printf '\\033[?25h\\nPowering off...\\n'
            # BusyBox poweroff signals PID 1 (SIGUSR2) for an orderly supervisor shutdown.
            poweroff || { sync; poweroff -f; }
            ;;
    esac
done
"""
    )
    console.chmod(0o755)

    # Opt-in Desktop + GParted extension (§3.2 item 5): a self-contained Alpine chroot in the
    # /opt/desktop tmpfs. The verified root stays read-only and packages are verified against
    # the pinned Alpine signing keys shipped inside dm-verity (never --allow-untrusted).
    install_desktop = sbm_lib / "install-desktop"
    install_desktop.write_text(
        """#!/bin/sh
set -eu
LOG=/run/sbm/desktop-install.log
ROOT=/opt/desktop
exec >>"$LOG" 2>&1
echo "[$(cut -d' ' -f1 /proc/uptime)] Recovery Linux: starting opt-in Desktop + GParted install..."

if grep -qx 'SBM_PRODUCTION_TRUST=1' /usr/lib/sbm/release 2>/dev/null; then
    echo "ERROR: the optional desktop is disabled on production-trust images"
    exit 1
fi
if [ -x "$ROOT/usr/bin/startx" ] || [ -x /usr/bin/startx ]; then
    echo "SUCCESS: Desktop + GParted already available"
    exit 0
fi
MEM_AVAIL="$(awk '/^MemAvailable:/{print $2}' /proc/meminfo 2>/dev/null || echo 0)"
if [ "${MEM_AVAIL:-0}" -lt 524288 ]; then
    echo "ERROR: need at least 512 MiB free RAM for optional Desktop + GParted (available: ${MEM_AVAIL} KiB)"
    exit 1
fi
if [ ! -x /sbin/apk ] || [ -z "$(ls /etc/apk/keys 2>/dev/null)" ]; then
    echo "ERROR: apk or the pinned Alpine signing keys are missing from the base image"
    exit 1
fi

mkdir -p "$ROOT/etc/apk/keys"
cp /etc/apk/repositories "$ROOT/etc/apk/repositories"
cp /etc/apk/keys/* "$ROOT/etc/apk/keys/"
cp /etc/resolv.conf "$ROOT/etc/resolv.conf" 2>/dev/null || true
echo "Installing Xorg fbdev + Openbox + GParted + xterm into $ROOT (signature-verified)..."
# Package scripts chroot into $ROOT: give them /dev and /proc in a private namespace.
unshare -m /bin/sh -eu -c '
    R=/opt/desktop
    mkdir -p "$R/dev" "$R/proc"
    mount --make-rprivate / 2>/dev/null || true
    mount --rbind /dev "$R/dev"
    mount -t proc proc "$R/proc"
    /sbin/apk --root "$R" --initdb -U --no-cache add \\
        alpine-baselayout busybox xorg-server xf86-video-fbdev xf86-input-libinput xinit \\
        openbox gparted xterm font-dejavu
'

mkdir -p "$ROOT/root"
cat >"$ROOT/root/.xinitrc" <<'EOF'
#!/bin/sh
openbox &
exec gparted
EOF
chmod 0755 "$ROOT/root/.xinitrc"

echo "SUCCESS: Opt-in Desktop + GParted installed! Launch with: /usr/lib/sbm/start-desktop"
"""
    )
    install_desktop.chmod(0o755)

    # Launch Xorg/Openbox/GParted inside /opt/desktop with a private mount namespace.
    start_desktop = sbm_lib / "start-desktop"
    start_desktop.write_text(
        """#!/bin/sh
set -eu
ROOT=/opt/desktop
if [ ! -x "$ROOT/usr/bin/startx" ]; then
    echo "Desktop is not installed (run /usr/lib/sbm/install-desktop first)" >&2
    exit 1
fi
cp /etc/resolv.conf "$ROOT/etc/resolv.conf" 2>/dev/null || true
exec unshare -m /bin/sh -eu -c '
    R=/opt/desktop
    for d in dev proc sys run tmp; do mkdir -p "$R/$d"; done
    mount --make-rprivate / 2>/dev/null || true
    mount --rbind /dev "$R/dev"
    mount -t proc proc "$R/proc"
    mount --rbind /sys "$R/sys"
    mount --bind /run "$R/run"
    mount --bind /tmp "$R/tmp"
    exec chroot "$R" /usr/bin/env -i HOME=/root TERM=linux \\
        PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \\
        /usr/bin/startx "$@"
' start-desktop "$@"
"""
    )
    start_desktop.chmod(0o755)


def read_module_deps(mod_dir: pathlib.Path) -> dict[str, list[str]]:
    dep_map: dict[str, list[str]] = {}
    for line in (mod_dir / "modules.dep").read_text().splitlines():
        module, deps = line.split(":", 1)
        dep_map[module] = deps.split()
    return dep_map


def module_closure(dep_map, roots) -> set[str]:
    seen = set()
    pending = list(roots)
    while pending:
        module = pending.pop()
        if module not in seen:
            seen.add(module)
            pending.extend(dep_map[module])
    return seen


def resolve_module_deps(rootfs: pathlib.Path, kver: str, wanted: list[str]) -> list[str]:
    """Return the indexed paths for wanted modules and their dependencies."""
    dep_map = read_module_deps(rootfs / "lib" / "modules" / kver)
    name_to_rel: dict[str, str] = {}
    for mod in dep_map:
        base = pathlib.Path(mod).name
        # Strip .ko.gz / .ko.zst / .ko
        stem = re.sub(r"\.ko(\.(gz|zst|xz))?$", "", base)
        name_to_rel[stem.replace("-", "_")] = mod
    roots = (name_to_rel[name] for w in wanted if (name := w.replace("-", "_")) in name_to_rel)
    return sorted(module_closure(dep_map, roots))


def build_initramfs(rootfs: pathlib.Path, kver: str, out_initrd: pathlib.Path) -> None:
    """Create a tiny (~4-5 MiB) BusyBox + veritysetup initramfs."""
    with tempfile.TemporaryDirectory(prefix="sbm-initrd-") as td:
        ird = pathlib.Path(td)
        for d in ["bin", "sbin", "lib", "usr/lib", "etc", "proc", "sys", "dev", "run", "tmp", "mnt/ro", "mnt/rw", "newroot"]:
            (ird / d).mkdir(parents=True, exist_ok=True)

        # Copy busybox + symlinks
        shutil.copy2(rootfs / "bin" / "busybox", ird / "bin" / "busybox")
        for tool in [
            "sh", "ash", "cat", "chmod", "cp", "cut", "dd", "echo", "grep", "head",
            "ls", "mkdir", "mknod", "mount", "mv", "rm", "sed", "sleep",
            "stat", "sync", "tail", "tr", "umount", "awk", "od",
        ]:
            (ird / "bin" / tool).symlink_to("/bin/busybox")
        for tool in ["losetup", "mdev", "switch_root", "reboot", "poweroff"]:
            (ird / "sbin" / tool).symlink_to("/bin/busybox")

        # Copy real kmod (modprobe) + blkid + veritysetup + their musl shared libs
        bins = [
            ("sbin/veritysetup", "sbin/veritysetup"),
            ("usr/sbin/veritysetup", "sbin/veritysetup"),
            ("sbin/blkid", "sbin/blkid"),
            ("usr/sbin/blkid", "sbin/blkid"),
            ("bin/kmod", "bin/kmod"),
            ("usr/bin/kmod", "bin/kmod"),
        ]
        for src_rel, dst_rel in bins:
            s = rootfs / src_rel
            if s.exists() and not (ird / dst_rel).exists():
                real = s.resolve() if s.is_symlink() else s
                # Handle absolute symlinks inside rootfs
                if s.is_symlink():
                    link = os.readlink(s)
                    real = (rootfs / link.lstrip("/")) if link.startswith("/") else (s.parent / link)
                if real.is_file():
                    shutil.copy2(real, ird / dst_rel)
                    (ird / dst_rel).chmod(0o755)
        if (ird / "bin" / "kmod").exists():
            (ird / "sbin" / "modprobe").symlink_to("/bin/kmod")
            (ird / "sbin" / "insmod").symlink_to("/bin/kmod")
        else:
            (ird / "sbin" / "modprobe").symlink_to("/bin/busybox")
            (ird / "sbin" / "insmod").symlink_to("/bin/busybox")

        # Automatically walk ELF DT_NEEDED for every initramfs binary so zero .so is ever missing
        lib_search_dirs = [rootfs / "lib", rootfs / "usr" / "lib"]
        needed_queue = [
            ird / "bin" / "busybox",
            ird / "sbin" / "veritysetup",
            ird / "sbin" / "blkid",
            ird / "bin" / "kmod",
        ]
        copied_libs: set[str] = set()
        # Always include musl dynamic loader
        for ld in (rootfs / "lib").glob("ld-musl-*.so*"):
            dst = ird / "lib" / ld.name
            if ld.is_symlink():
                dst.symlink_to(os.readlink(ld))
            else:
                shutil.copy2(ld, dst)
        for lc in (rootfs / "lib").glob("libc.musl-*.so*"):
            dst = ird / "lib" / lc.name
            if not dst.exists() and not dst.is_symlink():
                if lc.is_symlink():
                    dst.symlink_to(os.readlink(lc))
                else:
                    shutil.copy2(lc, dst)
        while needed_queue:
            elf = needed_queue.pop()
            if not elf.is_file():
                continue
            for soname in elf_dt_needed(elf):
                if soname in copied_libs:
                    continue
                copied_libs.add(soname)
                for sdir in lib_search_dirs:
                    cand = sdir / soname
                    if cand.exists() or cand.is_symlink():
                        rel = cand.relative_to(rootfs)
                        dst = ird / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        # Follow symlink chain inside rootfs
                        cur = cand
                        while cur.is_symlink():
                            link = os.readlink(cur)
                            cur_rel = cur.relative_to(rootfs)
                            cur_dst = ird / cur_rel
                            cur_dst.parent.mkdir(parents=True, exist_ok=True)
                            if not cur_dst.exists() and not cur_dst.is_symlink():
                                cur_dst.symlink_to(link)
                            cur = (rootfs / link.lstrip("/")) if link.startswith("/") else (cur.parent / link)
                        if cur.is_file():
                            real_dst = ird / cur.relative_to(rootfs)
                            real_dst.parent.mkdir(parents=True, exist_ok=True)
                            if not real_dst.exists():
                                shutil.copy2(cur, real_dst)
                            needed_queue.append(real_dst)
                        break

        # Copy boot-critical kernel modules + modules.dep/builtin
        mod_src = rootfs / "lib" / "modules" / kver
        mod_dst = ird / "lib" / "modules" / kver
        mod_dst.mkdir(parents=True, exist_ok=True)
        for meta in ["modules.dep", "modules.dep.bin", "modules.alias", "modules.alias.bin", "modules.builtin", "modules.builtin.bin", "modules.order"]:
            if (mod_src / meta).is_file():
                shutil.copy2(mod_src / meta, mod_dst / meta)
        for rel in resolve_module_deps(rootfs, kver, INITRD_ROOT_MODULES):
            src = mod_src / rel
            dst = mod_dst / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

        # Write initramfs /init
        init_script = ird / "init"
        init_script.write_text(
            """#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /run
mkdir -p /run/sbm

# The firmware frame can remain visible until fbcon starts writing on the local VT.
# Keep diagnostics on the serial console and show progress on the local display.
show_boot_stage() {
    [ -c /dev/tty0 ] || return 0
    read -r uptime _ </proc/uptime || uptime=0
    printf '\\rRecovery Linux | %s (%ss)\\033[K' "$1" "${uptime%%.*}" 2>/dev/null >/dev/tty0 || true
}

boot_stage() {
    printf '%s\\n' "$1" >/run/sbm/boot-stage
    printf '<6>SBM_BOOT_STAGE %s\\n' "$1" 2>/dev/null >/dev/kmsg || true
    show_boot_stage "$1"
}

finish_boot_status() {
    kill "$boot_status_pid" 2>/dev/null || true
    wait "$boot_status_pid" 2>/dev/null || true
    boot_stage "$1"
    if [ -c /dev/tty0 ]; then
        printf '\\n' 2>/dev/null >/dev/tty0 || true
    fi
}

boot_stage "Starting storage and display drivers"
# The stage is known, but device probing and storage reads have no meaningful percentage.
(
    timer=
    trap 'kill "$timer" 2>/dev/null || true; wait "$timer" 2>/dev/null || true; exit' TERM
    while :; do
        sleep 1 &
        timer=$!
        wait "$timer"
        if IFS= read -r stage </run/sbm/boot-stage; then
            show_boot_stage "$stage"
        fi
    done
) &
boot_status_pid=$!

# Bind the local display first, then start USB enumeration while the remaining boot drivers load.
modprobe -a -q simpledrm usb-common usbcore xhci-hcd xhci-pci ehci-pci scsi_mod sd_mod usb-storage uas \
    vmd nvme ahci virtio_pci virtio_blk virtio_scsi mmc_block sdhci-pci \
    squashfs dm-mod dm-verity overlay loop vfat nls_cp437 nls_iso8859-1 nls_utf8 \
    crc32c-intel crc32c_generic sha256-ssse3 sha256_generic 2>/dev/null || true

CMDLINE="$(cat /proc/cmdline)"
ROOTHASH=""
TORAM="demand"
for tok in $CMDLINE; do
    case "$tok" in
        roothash=*) ROOTHASH="${tok#roothash=}" ;;
        sbm.toram=*) TORAM="${tok#sbm.toram=}" ;;
    esac
done

if [ -z "$ROOTHASH" ] || [ "${#ROOTHASH}" -ne 64 ]; then
    finish_boot_status "Cannot start: missing or invalid recovery root hash"
    echo "SBM INITRD FATAL: missing/invalid roothash in kernel cmdline"
    exec /bin/sh
fi

fmt_uuid() {
    echo "$1" | sed 's/\\(.\\{8\\}\\)\\(.\\{4\\}\\)\\(.\\{4\\}\\)\\(.\\{4\\}\\)\\(.\\{12\\}\\)/\\1-\\2-\\3-\\4-\\5/'
}
ROOT_UUID="$(fmt_uuid "$(echo "$ROOTHASH" | cut -c1-32)")"
VERITY_UUID="$(fmt_uuid "$(echo "$ROOTHASH" | cut -c33-64)")"

ROOT_DEV=""
VERITY_DEV=""
i=0
boot_stage "Looking for recovery media"
while [ $i -lt 150 ]; do
    [ -z "$ROOT_DEV" ] && ROOT_DEV="$(blkid -t "PARTUUID=$ROOT_UUID" -o device 2>/dev/null | head -n 1)"
    [ -z "$VERITY_DEV" ] && VERITY_DEV="$(blkid -t "PARTUUID=$VERITY_UUID" -o device 2>/dev/null | head -n 1)"
    [ -n "$ROOT_DEV" ] && [ -n "$VERITY_DEV" ] && break
    mdev -s 2>/dev/null || true
    sleep 0.1
    i=$((i + 1))
done

if [ -z "$ROOT_DEV" ] || [ -z "$VERITY_DEV" ]; then
    finish_boot_status "Cannot start: recovery data or integrity partition missing"
    echo "SBM INITRD FATAL: root ($ROOT_UUID) or verity ($VERITY_UUID) partition not found"
    echo "block devs: $(ls /dev/sd* /dev/vd* /dev/nvme* 2>&1)"
    echo "loaded mods: $(cat /proc/modules | cut -d' ' -f1 | tr '\n' ' ')"
    blkid 2>&1 || true
    exec /bin/sh
fi

echo "$ROOT_DEV" > /run/sbm/root-source

# Boot-ESP identity (§5.1): record the GPT disk GUID of the physical disk holding the
# verified root BEFORE `toram` swaps in loop devices. Never trust /dev/sdX names later.
gpt_disk_guid() {
    ss="$(cat "/sys/class/block/$1/queue/logical_block_size" 2>/dev/null || echo 512)"
    [ "$(dd if="/dev/$1" bs=1 skip="$ss" count=8 2>/dev/null)" = "EFI PART" ] || return 0
    h="$(dd if="/dev/$1" bs=1 skip=$((ss + 56)) count=16 2>/dev/null | od -An -v -tx1 | tr -d ' \\n')"
    [ "${#h}" -eq 32 ] || return 0
    b() { echo "$h" | cut -c$(($1 * 2 + 1))-$(($1 * 2 + 2)); }
    printf '%s%s%s%s-%s%s-%s%s-%s-%s\\n' "$(b 3)" "$(b 2)" "$(b 1)" "$(b 0)" "$(b 5)" "$(b 4)" \\
        "$(b 7)" "$(b 6)" "$(echo "$h" | cut -c17-20)" "$(echo "$h" | cut -c21-32)"
}
ROOT_NAME="${ROOT_DEV##*/}"
ROOT_DISK=""
for blk in /sys/class/block/*; do
    [ -e "$blk/partition" ] && continue
    if [ -d "$blk/$ROOT_NAME" ]; then
        ROOT_DISK="${blk##*/}"
        break
    fi
done
DISK_GUID=""
[ -n "$ROOT_DISK" ] && DISK_GUID="$(gpt_disk_guid "$ROOT_DISK")"
if [ -n "$DISK_GUID" ]; then
    printf '{"schema_version":"1.0","gpt_disk_guid":"%s","root_partuuid":"%s","verity_partuuid":"%s"}\\n' \\
        "$DISK_GUID" "$ROOT_UUID" "$VERITY_UUID" > /run/sbm/backing-disk-identity.json
    chmod 0644 /run/sbm/backing-disk-identity.json
else
    echo "SBM initrd: boot disk GPT GUID unreadable; signed components disabled for this boot" > /dev/kmsg 2>/dev/null || true
fi
# Default `sbm.toram=demand`: mount dm-verity SquashFS directly so Linux page cache loads
# ONLY the ~10-15 MiB of actually-used blocks (0 bytes of unused firmware copied into RAM, ~5.5s faster boot!).
# Pass `sbm.toram=always` on kernel cmdline to pre-copy the entire image into RAM.
MEM_KIB="$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
MODE="demand-verity"
if [ "$TORAM" = "always" ] && [ "${MEM_KIB:-0}" -ge 1048576 ]; then
    boot_stage "Copying recovery media into memory"
    mkdir -p /run/toram
    if dd if="$ROOT_DEV" of=/run/toram/root.img bs=4M 2>/dev/null && \
       dd if="$VERITY_DEV" of=/run/toram/verity.img bs=1M 2>/dev/null; then
        ROOT_LOOP="$(losetup -f 2>/dev/null)"
        [ -n "$ROOT_LOOP" ] && losetup -r "$ROOT_LOOP" /run/toram/root.img 2>/dev/null || ROOT_LOOP=""
        VERITY_LOOP="$(losetup -f 2>/dev/null)"
        [ -n "$VERITY_LOOP" ] && losetup -r "$VERITY_LOOP" /run/toram/verity.img 2>/dev/null || VERITY_LOOP=""
        if [ -n "$ROOT_LOOP" ] && [ -n "$VERITY_LOOP" ]; then
            ROOT_DEV="$ROOT_LOOP"
            VERITY_DEV="$VERITY_LOOP"
            MODE="ram-copied"
        fi
    fi
fi
echo "$MODE" > /run/sbm/mode

boot_stage "Opening verified recovery media"
if ! veritysetup open "$ROOT_DEV" sbm-root "$VERITY_DEV" "$ROOTHASH"; then
    finish_boot_status "Cannot start: recovery media verification failed"
    echo "SBM INITRD FATAL: dm-verity verification failed!"
    exec /bin/sh
fi

boot_stage "Mounting the recovery filesystem"
# §3.2: the verified SquashFS IS the root, read-only. No writable upperdir ever covers
# /sbin, /bin, /lib or /usr; only runtime/config mountpoints are writable.
mount -t squashfs -o ro /dev/mapper/sbm-root /newroot || {
    finish_boot_status "Cannot start: failed to mount the recovery filesystem"
    echo "SBM INITRD FATAL: failed to mount verified SquashFS root"
    exec /bin/sh
}
mount -t tmpfs -o mode=0755 tmpfs /mnt/rw
for d in etc var; do
    mkdir -p "/mnt/rw/$d/upper" "/mnt/rw/$d/work"
    mount -t overlay overlay -o "lowerdir=/newroot/$d,upperdir=/mnt/rw/$d/upper,workdir=/mnt/rw/$d/work" "/newroot/$d" || {
        finish_boot_status "Cannot start: failed to mount writable /$d"
        echo "SBM INITRD FATAL: failed to mount /$d overlay"
        exec /bin/sh
    }
done
mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /newroot/tmp
mount -t tmpfs -o mode=0700 tmpfs /newroot/root
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /newroot/opt/desktop
finish_boot_status "Starting the graphical interface"
for d in run proc sys dev; do
    mount --move "/$d" "/newroot/$d" || {
        echo "SBM INITRD FATAL: failed to move /$d into the verified root"
        exec /bin/sh
    }
done
exec switch_root /newroot /sbin/sbm-init
"""
        )
        init_script.chmod(0o755)

        # Pack deterministic cpio + zstd initramfs (OS-independent pure Python + zstd)
        write_newc_cpio_zstd(ird, out_initrd)
        print(f"Built tiny initramfs: {out_initrd.stat().st_size / (1024*1024):.2f} MiB", flush=True)


def assemble_gpt_disk(
    esp_img: pathlib.Path,
    erofs_img: pathlib.Path,
    verity_img: pathlib.Path,
    root_uuid: str,
    verity_uuid: str,
    out_raw: pathlib.Path,
) -> None:
    """Create a 1 MiB-aligned 3-partition GPT image matching sbm-install's exact spec."""
    mib = 1024 * 1024
    sec = 512

    def align_mib(n: int) -> int:
        return ((n + mib - 1) // mib) * mib

    esp_size = align_mib(esp_img.stat().st_size)
    root_size = align_mib(erofs_img.stat().st_size)
    verity_size = align_mib(verity_img.stat().st_size)

    esp_off = 1 * mib
    root_off = esp_off + esp_size
    verity_off = root_off + root_size
    total_size = verity_off + verity_size + 1 * mib  # 1 MiB tail for backup GPT

    with out_raw.open("wb") as f:
        f.truncate(total_size)

    # Write protective MBR + primary/backup GPT in pure Python (zero sfdisk needed)
    def guid_bytes(g: str) -> bytes:
        return uuid.UUID(g).bytes_le

    total_sectors = total_size // sec
    last_lba = total_sectors - 1
    first_usable = 34
    last_usable = last_lba - 33

    disk_guid = uuid.UUID(
        bytes=hashlib.sha256(f"sbm-disk-{root_uuid}-{verity_uuid}".encode()).digest()[:16]
    ).bytes_le
    esp_guid = uuid.UUID(
        bytes=hashlib.sha256(f"sbm-esp-{root_uuid}".encode()).digest()[:16]
    ).bytes_le

    # Protective MBR (LBA 0)
    mbr = bytearray(sec)
    mbr_sectors = min(total_sectors - 1, 0xFFFFFFFF)
    struct.pack_into("<B3sB3sII", mbr, 446, 0x00, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, mbr_sectors)
    struct.pack_into("<H", mbr, 510, 0xAA55)

    # 128 x 128-byte partition entries (16 KiB)
    entries = bytearray(128 * 128)
    parts = [
        (GUID_ESP, esp_guid, esp_off // sec, (esp_off + esp_size) // sec - 1, "esp"),
        (GUID_ROOT_X86_64, guid_bytes(root_uuid), root_off // sec, (root_off + root_size) // sec - 1, "root-x86-64"),
        (GUID_VERITY_X86_64, guid_bytes(verity_uuid), verity_off // sec, (verity_off + verity_size) // sec - 1, "root-x86-64-verity"),
    ]
    for i, (tguid, pguid, first_l, last_l, name) in enumerate(parts):
        name_u16 = name.encode("utf-16le").ljust(72, b"\x00")[:72]
        struct.pack_into(
            "<16s16sQQQ72s",
            entries,
            i * 128,
            guid_bytes(tguid),
            pguid,
            first_l,
            last_l,
            0,
            name_u16,
        )
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    def make_gpt_header(cur_lba: int, bak_lba: int, ent_lba: int) -> bytes:
        hdr = bytearray(92)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            hdr,
            0,
            b"EFI PART",
            0x00010000,
            92,
            0,
            0,
            cur_lba,
            bak_lba,
            first_usable,
            last_usable,
            disk_guid,
            ent_lba,
            128,
            128,
            entries_crc,
        )
        hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 16, hdr_crc)
        return bytes(hdr).ljust(sec, b"\x00")

    pri_hdr = make_gpt_header(1, last_lba, 2)
    bak_hdr = make_gpt_header(last_lba, 1, last_lba - 32)
    with out_raw.open("r+b") as dst:
        dst.seek(0)
        dst.write(mbr)
        dst.seek(1 * sec)
        dst.write(pri_hdr)
        dst.seek(2 * sec)
        dst.write(entries)
        dst.seek((last_lba - 32) * sec)
        dst.write(entries)
        dst.seek(last_lba * sec)
        dst.write(bak_hdr)

    # Copy partition payloads into exact offsets
    with out_raw.open("r+b") as dst:
        for off, src in [(esp_off, esp_img), (root_off, erofs_img), (verity_off, verity_img)]:
            dst.seek(off)
            with src.open("rb") as s:
                shutil.copyfileobj(s, dst, length=4 * 1024 * 1024)


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    out_dir = pathlib.Path(os.environ.get("SBM_IMAGE_OUT_DIR", repo_root / "build" / "images"))
    cache_dir = repo_root / "build" / "alpine-cache"
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    efi_stub = find_efi_stub(repo_root, cache_dir)
    sbm_cored, sbm_ctl, sbm_recovery_ui, sbm_component_boot = build_rust_musl_binaries(repo_root)
    sbm_live = build_internal_installer(repo_root)

    repos = [
        f"{ALPINE_MIRROR}/{ALPINE_VER}/main",
        f"{ALPINE_MIRROR}/{ALPINE_VER}/community",
    ]
    by_name, providers = load_alpine_indexes(cache_dir, repos)
    wanted_pkgs = [p for p in CORE_PACKAGES if p in by_name]
    if "linux-firmware-i915" in by_name:
        wanted_pkgs.append("linux-firmware-i915")
    missing_core = [p for p in CORE_PACKAGES if p not in by_name]
    if missing_core:
        print(f"Note: skipped unavailable Alpine packages: {missing_core}", flush=True)
    for fw in WIFI_FIRMWARE_PACKAGES:
        if fw in by_name:
            wanted_pkgs.append(fw)
        else:
            print(f"Note: optional firmware not found in {ALPINE_VER}: {fw}", flush=True)
    if SBM_WITH_DESKTOP:
        desktop_pkgs = ["apk-tools", "xorg-server", "xf86-video-fbdev", "xf86-input-libinput", "xinit", "openbox", "gparted", "xterm", "font-dejavu"]
        for dp in desktop_pkgs:
            if dp in by_name:
                wanted_pkgs.append(dp)
        print("Opt-in SBM_WITH_DESKTOP=1 enabled: bundling Xorg fbdev + Openbox + GParted", flush=True)
    resolved_pkgs = resolve_alpine_deps(wanted_pkgs, by_name, providers)

    with tempfile.TemporaryDirectory(prefix="sbm-alpine-build-") as td:
        work = pathlib.Path(td)
        rootfs = work / "rootfs"
        rootfs.mkdir()

        manifest_obj = install_alpine_packages_native(resolved_pkgs, cache_dir, rootfs, by_name)

        kver = prune_kernel_and_firmware(rootfs)
        write_rootfs_config_and_init(
            rootfs, sbm_cored, sbm_ctl, sbm_recovery_ui, sbm_live, sbm_component_boot
        )

        # Extract kernel before deleting /boot from rootfs (UKI holds the kernel)
        vmlinuz = work / "vmlinuz-lts"
        shutil.copy2(rootfs / "boot" / "vmlinuz-lts", vmlinuz)
        shutil.rmtree(rootfs / "boot", ignore_errors=True)
        (rootfs / "boot" / "efi").mkdir(parents=True, exist_ok=True)

        # Build tiny initramfs
        initrd = work / "initrd.img"
        build_initramfs(rootfs, kver, initrd)

        # Build compressed SquashFS v4 (zstd) root — supported natively by Alpine linux-lts
        erofs_img = work / "root.squashfs"
        run(
            [
                find_tool(["mksquashfs"]),
                str(rootfs),
                str(erofs_img),
                "-comp",
                "zstd",
                "-Xcompression-level",
                "15",
                "-b",
                "131072",
                "-all-root",
                "-noappend",
                "-processors",
                "2",
                "-mem",
                "256M",
                "-no-progress",
                "-mkfs-time",
                str(SOURCE_DATE_EPOCH),
            ]
        )
        # Pad EROFS to 4096-byte multiple for dm-verity
        erofs_len = erofs_img.stat().st_size
        padded_len = ((erofs_len + 4095) // 4096) * 4096
        if padded_len != erofs_len:
            with erofs_img.open("r+b") as f:
                f.truncate(padded_len)

        # Compute dm-verity v1 Merkle hash tree natively in pure Python
        verity_img = work / "verity.img"
        roothash = build_dm_verity_native(erofs_img, verity_img, VERITY_SALT)
        root_uuid = hex_to_uuid(roothash[:32])
        verity_uuid = hex_to_uuid(roothash[32:])
        print(f"dm-verity roothash={roothash}", flush=True)

        # Build UKI carrying .sbat (from linuxx64.efi.stub) + roothash cmdline natively
        uki_path = out_dir / "sbm-core-x86-64.efi"
        os_release = rootfs / "etc" / "os-release"
        cmdline = (
            f"console=tty0 console=ttyS0,115200 "
            f"roothash={roothash} sbm.toram=demand sbm.slot=slot-a usb-storage.delay_use=0 fbcon=nodefer quiet loglevel=3"
        )
        build_uki_native(
            efi_stub,
            os_release.read_bytes(),
            cmdline,
            kver,
            vmlinuz.read_bytes(),
            initrd.read_bytes(),
            uki_path,
        )

        # FAT32 ESP image: >= 96 MiB so signed components, their `.prev` copies and a trial
        # loader fit next to the UKI (§5.2 headroom).
        esp_img = work / "esp.img"
        esp_mib = max(96, ((uki_path.stat().st_size * 2) // (1024 * 1024)) + 64)
        with esp_img.open("wb") as f:
            f.truncate(esp_mib * 1024 * 1024)
        mkfs_vfat = find_tool(["mkfs.vfat", "mkfs.fat"])
        run([mkfs_vfat, "-F", "32", "-n", "SBM_CORE", str(esp_img)])

        uki_sha = sha256_file(uki_path)
        rec_manifest = {
            "schema_version": "1.0",
            "active_slot": "slot-a",
            "slots": [
                {
                    "slot_name": "slot-a",
                    "uki_efi_path": "\\EFI\\sbm\\recovery\\slot-a\\sbm-core-x86_64.efi",
                    "sha256": uki_sha,
                    "version": SBM_VERSION,
                    "healthy": True,
                }
            ],
        }
        rec_manifest_file = work / "manifest.json"
        rec_manifest_file.write_text(json.dumps(rec_manifest, indent=2) + "\n")

        for mdir in [
            "::/EFI",
            "::/EFI/BOOT",
            "::/EFI/sbm",
            "::/EFI/sbm/recovery",
            "::/EFI/sbm/recovery/slot-a",
            "::/EFI/sbm/state",
        ]:
            run([find_tool(["mmd"]), "-i", str(esp_img), mdir])
        run([find_tool(["mcopy"]), "-i", str(esp_img), str(uki_path), "::/EFI/BOOT/BOOTX64.EFI"])
        run(
            [
                find_tool(["mcopy"]),
                "-i",
                str(esp_img),
                str(uki_path),
                "::/EFI/sbm/recovery/slot-a/sbm-core-x86_64.efi",
            ]
        )
        run(
            [
                find_tool(["mcopy"]),
                "-i",
                str(esp_img),
                str(rec_manifest_file),
                "::/EFI/sbm/recovery/manifest.json",
            ]
        )

        # Assemble final GPT raw image
        out_raw = out_dir / "sbm-core-x86-64.raw"
        assemble_gpt_disk(esp_img, erofs_img, verity_img, root_uuid, verity_uuid, out_raw)

        # Emit JSON manifest and .sha256
        out_manifest = out_dir / "sbm-core-x86-64.manifest"
        out_manifest.write_text(json.dumps(manifest_obj, indent=2) + "\n")
        raw_sha = sha256_file(out_raw)
        (out_dir / "sbm-core-x86-64.raw.sha256").write_text(f"{raw_sha}  {out_raw.name}\n")

        print(
            f"\nSUCCESS: Recovery Linux x86_64 (Zero-Bloat Demand-Paged + Direct Framebuffer GUI) built!\n"
            f"  UKI:    {uki_path.stat().st_size / (1024*1024):.1f} MiB ({uki_sha[:12]})\n"
            f"  SqFS:   {erofs_img.stat().st_size / (1024*1024):.1f} MiB\n"
            f"  Verity: {verity_img.stat().st_size / (1024*1024):.2f} MiB\n"
            f"  RAW:    {out_raw.stat().st_size / (1024*1024):.1f} MiB ({raw_sha[:12]})\n"
            f"  Pkgs:   {len(manifest_obj['packages'])} Alpine musl packages\n",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
