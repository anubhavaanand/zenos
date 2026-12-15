"""Disarm images and PDFs from outside before anything on this PC parses them (docs/DISARM.md).

Why: a decoder that was only meant to turn bytes into pixels can be driven as a computer. NSO's FORCEDENTRY
(CVE-2021-30860, Google Project Zero, 15 Dec 2021) sent a PDF named .gif over iMessage with no click; inside it,
70,000+ JBIG2 segment commands built logic gates, a 64-bit adder and comparator: a small computer made of an image
decoder. Image formats, PDF, fonts and protocols all hold such machinery, and finding it is search work that
language models make cheap. Patching each decoder bug does not close the class. So on ZENOS a file from outside
is never parsed by a program that holds the person's data or the network:

  1. the real format comes from the bytes, not from the name or the sender's claim (FORCEDENTRY's .gif was a
     PDF); a file that is not what it says it is, or that is two formats at once, is refused;
  2. the decoder runs in the sandbox (zsandbox: no network, no home, seccomp, memory and CPU-time caps), forced to
     the one format found in step 1, so whatever machine the file builds runs in a cage and is stopped on time;
  3. the only thing that leaves the sandbox is bare pixels (binary PPM, a header of two numbers), checked here
     against hard size limits;
  4. this side writes a new PNG (or an image-only PDF) from those pixels with its own short writer. What the
     viewer, WebKit or pdf.js then parse is a file ZENOS wrote, with nothing in it but pixel values.

The cost: text in a disarmed PDF is not selectable, links and forms are gone, an animated GIF keeps its first
frame, and transparency is dropped. The original stays where it was; only a deliberate open gets it.

  zdisarm.py sniff FILE                        the format the bytes say
  zdisarm.py FILE OUT_DIR [--mime M] [--name N]   write the safe copy into OUT_DIR, print JSON
"""
import json, os, re, struct, sys, tempfile, zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zsandbox                                                           # noqa: E402

MAX_SIDE = 8192                  # pixels, either side of an image
MAX_PIXELS = 40_000_000          # one image or one page
MAX_PAGES = 300
PDF_DPI = 110
MAX_INPUT = 64 << 20
IMAGE_SECONDS, PDF_SECONDS = 20, 180
IMAGE_MEM, PDF_MEM = 1 << 30, 2 << 30

IMAGE_KINDS = ("png", "jpeg", "gif", "webp", "bmp", "tiff")
MIME = {"png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp", "bmp": "image/bmp",
        "tiff": "image/tiff", "pdf": "application/pdf"}
EXT = {"png": (".png",), "jpeg": (".jpg", ".jpeg", ".jpe", ".jfif"), "gif": (".gif",), "webp": (".webp",),
       "bmp": (".bmp",), "tiff": (".tif", ".tiff"), "pdf": (".pdf",)}
# shown by the viewers but not disarmed here (SVG, AVIF, HEIC...): from outside, these are not shown at all
VIEWABLE = (".svg", ".svgz", ".avif", ".heic", ".heif", ".jxl", ".ico", ".tga", ".psd")
DEMUXER = {"png": "png_pipe", "jpeg": "jpeg_pipe", "gif": "gif", "webp": "webp_pipe", "bmp": "bmp_pipe",
           "tiff": "tiff_pipe"}


class Refused(Exception):
    pass


def sniff(head):
    """the format the first bytes say: png, jpeg, gif, webp, bmp, tiff, pdf, or None. A file that carries a second format's
    signature near its start (a PDF inside an image, an image in front of a PDF) is "mixed"."""
    kind = None
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        kind = "png"
    elif head.startswith(b"\xff\xd8\xff"):
        kind = "jpeg"
    elif head[:6] in (b"GIF87a", b"GIF89a"):
        kind = "gif"
    elif head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        kind = "webp"
    elif head[:2] == b"BM" and len(head) >= 26:
        kind = "bmp"
    elif head[:4] in (b"II*\x00", b"MM\x00*"):
        kind = "tiff"
    has_pdf = b"%PDF-" in head[:1024]          # readers accept junk before %PDF-, so look past byte 0
    if kind and has_pdf:
        return "mixed"
    if not kind and has_pdf:
        kind = "pdf"
    return kind


def sniff_file(path):
    with open(path, "rb") as f:
        return sniff(f.read(4096))


def expected(mime=None, name=None):
    """the formats a sender's mime type or a file name claim (empty: no claim)"""
    claims = set()
    m = (mime or "").split(";")[0].strip().lower()
    for k, v in MIME.items():
        if m == v or (k == "jpeg" and m == "image/jpg"):
            claims.add(k)
    n = (name or "").lower()
    for k, exts in EXT.items():
        if n.endswith(exts):
            claims.add(k)
    return claims


def check(path, mime=None, name=None):
    """the real format, or Refused when it cannot be disarmed or is not what it says it is"""
    if os.path.getsize(path) > MAX_INPUT:
        raise Refused("too large to disarm (%d MB at most)" % (MAX_INPUT >> 20))
    kind = sniff_file(path)
    if kind == "mixed":
        raise Refused("the file is two formats at once")
    if kind is None:
        raise Refused("not an image or PDF ZENOS can disarm")
    claims = expected(mime, name)
    if claims and kind not in claims:
        raise Refused("the file says it is %s but its bytes are %s" % ("/".join(sorted(claims)), kind))
    return kind


# ---------- what crosses the sandbox wall: binary PPM ("P6\n<w> <h>\n255\n" + w*h*3 bytes), checked here

PPM_HEAD = re.compile(rb"P6\s+(\d{1,5})\s+(\d{1,5})\s+255\s")


def read_ppm(path):
    """(width, height, rgb bytes) from a PPM the sandbox wrote, or Refused"""
    size = os.path.getsize(path)
    if size > MAX_PIXELS * 3 + 64:
        raise Refused("decoded image too large")
    with open(path, "rb") as f:
        data = f.read()
    m = PPM_HEAD.match(data)
    if not m:
        raise Refused("the decoder's output is not plain pixels")
    w, h = int(m.group(1)), int(m.group(2))
    if not (0 < w <= MAX_SIDE and 0 < h <= MAX_SIDE and w * h <= MAX_PIXELS):
        raise Refused("image size out of bounds (%dx%d)" % (w, h))
    px = data[m.end():]
    if len(px) != w * h * 3:
        raise Refused("the decoder's output is cut short or too long")
    return w, h, px


def _chunk(tag, body):
    return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF)


def png_bytes(w, h, px):
    """a PNG with nothing in it but 8-bit RGB pixels (filter 0 on every row)"""
    row = w * 3
    raw = b"".join(b"\x00" + px[y * row:(y + 1) * row] for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + _chunk(b"IDAT", zlib.compress(raw, 6)) + _chunk(b"IEND", b""))


def pdf_bytes(pages, dpi=PDF_DPI):
    """an image-only PDF: one page per (w, h, rgb) at dpi, each page one Flate RGB image, no fonts, no script"""
    objs = []                                   # object n is objs[n-1]
    kids = []
    objs.append(None)                           # 1: catalog
    objs.append(None)                           # 2: pages
    for w, h, px in pages:
        pw, ph = w * 72.0 / dpi, h * 72.0 / dpi
        img = zlib.compress(px, 6)
        objs.append(b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB "
                    b"/BitsPerComponent 8 /Filter /FlateDecode /Length %d >>\nstream\n" % (w, h, len(img))
                    + img + b"\nendstream")
        im = len(objs)
        draw = b"q %.2f 0 0 %.2f 0 0 cm /Im0 Do Q" % (pw, ph)
        objs.append(b"<< /Length %d >>\nstream\n" % len(draw) + draw + b"\nendstream")
        content = len(objs)
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /XObject << /Im0 %d 0 R "
                    b">> >> /Contents %d 0 R >>" % (pw, ph, im, content))
        kids.append(len(objs))
    objs[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objs[1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(b"%d 0 R" % k for k in kids), len(kids))
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offs = []
    for i, body in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


# ---------- the decoders, in the sandbox

def _image_argv(kind):
    # the demuxer is forced to the format the bytes showed: the file cannot pick another decoder
    scale = "scale=w='min(iw,%d)':h='min(ih,%d)':force_original_aspect_ratio=decrease" % (MAX_SIDE, MAX_SIDE)
    return ["ffmpeg", "-nostdin", "-hide_banner", "-v", "error", "-protocol_whitelist", "file",
            "-f", DEMUXER[kind], "-i", "/work/in/f", "-frames:v", "1", "-vf", scale,
            "-pix_fmt", "rgb24", "-f", "image2", "-c:v", "ppm", "/work/out/p0001.ppm"]


# Runs inside the sandbox with python3 -I: Poppler renders each page to plain RGB, written as PPM.
PDF_RENDER = r"""
import sys, gi
gi.require_version("Poppler", "0.18")
from gi.repository import Poppler
import cairo
dpi, max_pages, max_side, max_px = (int(x) for x in sys.argv[1:5])
doc = Poppler.Document.new_from_file("file:///work/in/f", None)
n = doc.get_n_pages()
if n < 1 or n > max_pages:
    print("pages:%d" % n); sys.exit(3)
for i in range(n):
    page = doc.get_page(i)
    w0, h0 = page.get_size()
    s = dpi / 72.0
    w, h = max(1, int(w0 * s)), max(1, int(h0 * s))
    if w > max_side or h > max_side or w * h > max_px:
        k = min(max_side / w, max_side / h, (max_px / (w * h)) ** 0.5)
        s *= k; w, h = max(1, int(w0 * s)), max(1, int(h0 * s))
    surf = cairo.ImageSurface(cairo.FORMAT_RGB24, w, h)
    cr = cairo.Context(surf)
    cr.set_source_rgb(1, 1, 1); cr.paint(); cr.scale(s, s)
    page.render_for_printing(cr)
    surf.flush()
    data, stride = bytes(surf.get_data()), surf.get_stride()
    rgb = bytearray(w * h * 3)
    for y in range(h):
        row = data[y * stride:y * stride + w * 4]
        o = y * w * 3
        rgb[o:o + w * 3:3] = row[2::4]; rgb[o + 1:o + w * 3:3] = row[1::4]; rgb[o + 2:o + w * 3:3] = row[0::4]
    with open("/work/out/p%04d.ppm" % (i + 1), "wb") as f:
        f.write(b"P6\n%d %d\n255\n" % (w, h)); f.write(rgb)
"""


def _sandboxed(argv, src, work, seconds, mem):
    try:
        p = zsandbox.run(argv, inputs={"f": src}, out_dir=work, timeout=seconds, mem=mem)
    except zsandbox.Unavailable as e:
        raise Refused("cannot disarm here: %s" % e)
    except Exception as e:                       # TimeoutExpired and the like: the decoder did not finish in time
        raise Refused("the decoder did not finish in time" if "Timeout" in type(e).__name__ else str(e)[:120])
    if p.returncode != 0:
        raise Refused("the file could not be decoded safely (%s)" % (p.stderr or p.stdout or "").strip()[:120])


def _pages(work):
    names = sorted(n for n in os.listdir(work) if re.fullmatch(r"p\d{4}\.ppm", n))
    if not names:
        raise Refused("the decoder produced nothing")
    if len(names) > MAX_PAGES:
        raise Refused("too many pages")
    return [read_ppm(os.path.join(work, n)) for n in names]


def disarm(src, out_dir, mime=None, name=None):
    """write a safe copy of src into out_dir. Returns {"kind", "path", "mime", "pages"}; raises Refused."""
    kind = check(src, mime, name)
    with tempfile.TemporaryDirectory(prefix="zdisarm-") as work:
        os.chmod(work, 0o700)
        if kind in IMAGE_KINDS:
            _sandboxed(_image_argv(kind), src, work, IMAGE_SECONDS, IMAGE_MEM)
            w, h, px = _pages(work)[0]
            data, ext, out_mime, pages = png_bytes(w, h, px), ".png", "image/png", 1
        else:
            argv = ["python3", "-I", "-c", PDF_RENDER, str(PDF_DPI), str(MAX_PAGES), str(MAX_SIDE), str(MAX_PIXELS)]
            _sandboxed(argv, src, work, PDF_SECONDS, PDF_MEM)
            pages = _pages(work)
            data, ext, out_mime = pdf_bytes(pages), ".pdf", "application/pdf"
            pages = len(pages)
    base = os.path.splitext(os.path.basename(name or src))[0] or "file"
    dst = os.path.join(out_dir, re.sub(r"[^\w .-]", "_", base)[:80] + ".safe" + ext)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return {"kind": kind, "path": dst, "mime": out_mime, "pages": pages}


# ---------- the desktop apps: files that came from outside are shown through a disarmed copy

OUTSIDE_DIRS = ("Downloads",)                       # under the home folder
OUTSIDE_ROOTS = ("/media", "/mnt", "/run/media")    # removable drives
ORIGIN_XATTRS = ("user.xdg.origin.url", "user.xdg.referrer.url")   # set by browsers on what they download


def from_outside(path, home=None):
    """did this file come from outside this PC: a download, a removable drive, a received message attachment, or a
    file a browser marked with where it came from"""
    home = os.path.realpath(home or os.path.expanduser("~"))
    r = os.path.realpath(path)
    under = lambda root: r == root or r.startswith(root.rstrip(os.sep) + os.sep)
    if any(under(os.path.join(home, d)) for d in OUTSIDE_DIRS) or any(under(x) for x in OUTSIDE_ROOTS):
        return True
    if under(os.path.join(home, ".local/share/zenos/msg")):
        return True
    for x in ORIGIN_XATTRS:
        try:
            if os.getxattr(r, x):
                return True
        except (OSError, AttributeError):
            pass
    return False


def wants_disarm(path, home=None):
    """a file the desktop apps must show only through a disarmed copy"""
    try:
        return from_outside(path, home) and (sniff_file(path) is not None
                                              or os.path.basename(path).lower().endswith(sum(EXT.values(), VIEWABLE)))
    except OSError:
        return False


def cached(path, cache_dir):
    """(bytes, mime) of the disarmed copy of path, kept in cache_dir under a key of the file's identity (real path,
    size, modification time), so a changed file is disarmed again. Raises Refused."""
    import hashlib
    st = os.stat(path)
    key = hashlib.sha256(("%s|%d|%d" % (os.path.realpath(path), st.st_size, st.st_mtime_ns)).encode()).hexdigest()[:32]
    os.makedirs(cache_dir, mode=0o700, exist_ok=True)
    for ext, mime in ((".png", "image/png"), (".pdf", "application/pdf")):
        c = os.path.join(cache_dir, key + ext)
        if os.path.exists(c):
            with open(c, "rb") as f:
                return f.read(), mime
    with tempfile.TemporaryDirectory(dir=cache_dir) as d:
        r = disarm(path, d, name=os.path.basename(path))
        c = os.path.join(cache_dir, key + (".pdf" if r["mime"] == "application/pdf" else ".png"))
        os.replace(r["path"], c)
    with open(c, "rb") as f:
        return f.read(), r["mime"]


def main(argv):
    if len(argv) == 2 and argv[0] == "sniff":
        print(sniff_file(argv[1]) or "unknown")
        return 0
    if len(argv) < 2:
        print("usage: zdisarm.py sniff FILE | zdisarm.py FILE OUT_DIR [--mime M] [--name N]", file=sys.stderr)
        return 2
    src, out_dir, opts = argv[0], argv[1], dict(zip(argv[2::2], argv[3::2]))
    try:
        r = disarm(src, out_dir, mime=opts.get("--mime"), name=opts.get("--name"))
        print(json.dumps({"ok": True, **r}))
        return 0
    except (Refused, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
