"""Before a file from outside is read, the programs that read it are checked against what their publisher shipped
(docs/DISARM.md).

The decoders (ffmpeg, LibreOffice, Python with Poppler) and the cages (gVisor's runsc, bubblewrap), with every shared
library they load, are compared with the checksums Debian shipped in their packages (/var/lib/dpkg/info/*.md5sums,
installed from packages whose signatures apt checked). The first check hashes every file; after that, each run
looks again at each file's identity (inode, size, change time) and hashes again any file that changed. A program that
no longer matches is not run, and the file is not opened.

What this does not do: root on this PC can change a program and its checksum list together, and MD5 is the
checksum Debian keeps for installed files. It stops a decoder that was replaced or patched outside the package
manager from reading files from outside.
"""
import glob, hashlib, os, subprocess, threading

EXES = ("/usr/bin/ffmpeg", "/usr/bin/python3", "/usr/bin/runsc", "/usr/bin/bwrap")
EXTRA = ("/usr/lib/libreoffice/program/*", "/usr/lib/*-linux-gnu/libpoppler*.so*", "/usr/lib/*-linux-gnu/libcairo.so*")
DPKG = "/var/lib/dpkg/info"


class Changed(Exception):
    pass


_lock = threading.Lock()
_state = {"known": None, "seen": {}}


def _files():
    out = set()
    for exe in EXES:
        if not os.path.exists(exe):
            continue
        out.add(os.path.realpath(exe))
        try:
            ldd = subprocess.run(["ldd", exe], capture_output=True, text=True, timeout=30).stdout
        except Exception:
            ldd = ""
        for line in ldd.splitlines():
            if "=>" in line and "/" in line.split("=>")[1]:
                out.add(os.path.realpath(line.split("=>")[1].split("(")[0].strip()))
    for pat in EXTRA:
        out.update(os.path.realpath(p) for p in glob.glob(pat) if os.path.isfile(p))
    return sorted(out)


def _known(files):
    want, k = set(files), {}
    for f in glob.glob(os.path.join(DPKG, "*.md5sums")):
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    h, _, p = line.rstrip("\n").partition("  ")
                    for cand in ("/" + p, os.path.realpath("/" + p)):
                        if cand in want:
                            k[cand] = h
        except OSError:
            pass
    return k


def _key(p):
    st = os.stat(p)
    return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _md5(p):
    h = hashlib.md5()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def check():
    """raise Changed when a decoder or cage program no longer matches its package; cheap after the first call"""
    with _lock:
        if _state["known"] is None:
            files = _files()
            _state["known"] = _known(files)
            _state["files"] = files
        for p in _state["files"]:
            want = _state["known"].get(p)
            if want is None:
                raise Changed("%s is not from an installed package" % p)
            try:
                k = _key(p)
            except OSError:
                raise Changed("%s is missing" % p)
            if _state["seen"].get(p) == k:
                continue
            if _md5(p) != want:
                raise Changed("%s does not match its package" % p)
            _state["seen"][p] = k


def warm():
    """do the first, slow check in the background (when an app that opens files starts)"""
    threading.Thread(target=lambda: _safe_check(), daemon=True).start()


def _safe_check():
    try:
        check()
    except Changed:
        pass
