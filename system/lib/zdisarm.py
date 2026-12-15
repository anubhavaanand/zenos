"""Disarm images, PDFs, office documents, audio and video from outside before anything on this PC parses them (docs/DISARM.md).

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

A disarmed PDF keeps its text as an invisible layer over the picture, so it can be selected, searched and copied:
the sandbox gives out only each character's number and box, and this side writes the text with no font program
(a font named by number only, with a table from number to character), never the PDF's own fonts.

The cost: links and forms are gone, an animated GIF keeps its first
frame, and transparency is dropped. The original stays where it was; only a deliberate open gets it.

Audio (music, voice) goes the same way: the decoder in the sandbox gives out only 16-bit samples (48 kHz, two
channels), and this side writes a new WAV around them. Apple's CVE-2025-31200 (16 Apr 2025) was code execution from
"processing an audio stream in a maliciously crafted media file", reported as exploited. Tags, cover pictures and
chapters are dropped, and audio longer than 20 minutes is cut there.

Office documents (Word, Excel, PowerPoint, OpenDocument, RTF): in the sandbox LibreOffice, held to the one import
filter the bytes call for, prints the document to PDF, and Poppler renders that to pixels in the same sandbox; this
side writes an image-only PDF as above. The text comes out separately as plain characters (a .safe.txt beside it).
For editing, disarm_for_editing() gives a new .docx made by this side from the plain text, a new .xlsx made from
the plain cell values, or a new .pptx whose slides are each one picture made from the slide's pixels; formatting,
embedded pictures, formulas, macros, links and slide text as text do not come across.

Video: in the sandbox the first frame is decoded to PPM (which also fixes the picture size), then every frame is
scaled to that size at 30 frames a second and streamed out as bare RGB. This side counts whole frames only and feeds
them to its own encoder, with the sound disarmed as above. The copy is H.264 at most 1280 pixels on its long side;
subtitles, extra tracks, chapters and tags are dropped, and video longer than 60 minutes is cut there.

  zdisarm.py sniff FILE                        the format the bytes say
  zdisarm.py FILE OUT_DIR [--mime M] [--name N]   write the safe copy into OUT_DIR, print JSON
"""
import json, os, re, shutil, struct, sys, tempfile, zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zsandbox                                                           # noqa: E402

MAX_SIDE = 8192                  # pixels, either side of an image
MAX_PIXELS = 40_000_000          # one image or one page
MAX_PAGES = 300
PDF_DPI = 110
MAX_INPUT = 64 << 20
IMAGE_SECONDS, PDF_SECONDS = 20, 180
IMAGE_MEM, PDF_MEM = 1 << 30, 2 << 30

AUDIO_RATE, AUDIO_CHANNELS = 48000, 2   # what the sandbox gives out: 16-bit little-endian samples
MAX_AUDIO_SECONDS = 20 * 60
MAX_AUDIO_INPUT = 512 << 20
AUDIO_SECONDS, AUDIO_MEM = 300, 1 << 30

IMAGE_KINDS = ("png", "jpeg", "gif", "webp", "bmp", "tiff", "avif", "svg")
AUDIO_KINDS = ("mp3", "aac", "m4a", "wav", "aiff", "flac", "ogg")
VIDEO_KINDS = ("mp4", "mkv", "avi")
WORD_KINDS, SHEET_KINDS, SLIDE_KINDS = ("docx", "odt", "doc", "rtf"), ("xlsx", "ods", "xls"), ("pptx", "odp", "ppt")
OFFICE_KINDS = WORD_KINDS + SHEET_KINDS + SLIDE_KINDS
OFFICE_FILTER = {"docx": "MS Word 2007 XML", "odt": "writer8", "doc": "MS Word 97", "rtf": "Rich Text Format",
                 "xlsx": "Calc MS Excel 2007 XML", "ods": "calc8", "xls": "MS Excel 97",
                 "pptx": "Impress MS PowerPoint 2007 XML", "odp": "impress8", "ppt": "MS PowerPoint 97"}
OFFICE_SECONDS, OFFICE_MEM = 240, 3 << 30
MAX_TEXT = 8 << 20                                       # characters of plain text that come out of a document
MAX_ROWS, MAX_COLS, MAX_CELL = 100_000, 1_000, 32_767
VIDEO_DEMUXER = {"mp4": "mov", "mkv": "matroska", "avi": "avi"}
VIDEO_SIDE, VIDEO_FPS = 1280, 30
MAX_VIDEO_SECONDS = 60 * 60
MAX_VIDEO_INPUT = 4 << 30
VIDEO_SECONDS, VIDEO_MEM = 3 * 3600, 2 << 30          # wall clock for the whole copy; memory of the decoder
MIME = {"png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp", "bmp": "image/bmp",
        "avif": "image/avif", "svg": "image/svg+xml",
        "tiff": "image/tiff", "pdf": "application/pdf",
        "mp3": "audio/mpeg", "aac": "audio/aac", "m4a": "audio/mp4", "wav": "audio/wav", "aiff": "audio/aiff",
        "flac": "audio/flac", "ogg": "audio/ogg",
        "mp4": "video/mp4", "mkv": "video/x-matroska", "avi": "video/x-msvideo",
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt": "application/vnd.oasis.opendocument.text", "ods": "application/vnd.oasis.opendocument.spreadsheet",
        "odp": "application/vnd.oasis.opendocument.presentation", "doc": "application/msword",
        "xls": "application/vnd.ms-excel", "ppt": "application/vnd.ms-powerpoint", "rtf": "application/rtf"}
MIME_ALIASES = {"image/jpg": "jpeg", "audio/mp3": "mp3", "audio/x-mp3": "mp3", "audio/x-aac": "aac",
                "audio/x-m4a": "m4a", "audio/m4a": "m4a", "audio/x-wav": "wav", "audio/wave": "wav",
                "audio/vnd.wave": "wav", "audio/x-aiff": "aiff", "audio/x-flac": "flac", "audio/opus": "ogg",
                "audio/vorbis": "ogg", "application/ogg": "ogg", "video/quicktime": "mp4", "video/x-m4v": "mp4",
                "video/3gpp": "mp4", "video/3gpp2": "mp4", "video/webm": "mkv", "video/avi": "avi"}
EXT = {"png": (".png",), "jpeg": (".jpg", ".jpeg", ".jpe", ".jfif"), "gif": (".gif",), "webp": (".webp",),
       "avif": (".avif",), "svg": (".svg",),
       "bmp": (".bmp",), "tiff": (".tif", ".tiff"), "pdf": (".pdf",),
       "mp3": (".mp3",), "aac": (".aac",), "m4a": (".m4a", ".m4b"), "wav": (".wav",), "aiff": (".aif", ".aiff", ".aifc"),
       "flac": (".flac",), "ogg": (".ogg", ".oga", ".opus"),
       "mp4": (".mp4", ".m4v", ".mov", ".3gp", ".3g2"), "mkv": (".mkv", ".webm"), "avi": (".avi",),
       "docx": (".docx",), "xlsx": (".xlsx",), "pptx": (".pptx",), "odt": (".odt",), "ods": (".ods",),
       "odp": (".odp",), "doc": (".doc",), "xls": (".xls",), "ppt": (".ppt",), "rtf": (".rtf",)}
AUDIO_DEMUXER = {"mp3": "mp3", "aac": "aac", "m4a": "mov", "wav": "wav", "aiff": "aiff", "flac": "flac", "ogg": "ogg"}
OUT_EXT = {"image/png": ".png", "application/pdf": ".pdf", "audio/wav": ".wav", "video/mp4": ".mp4"}
# shown by the viewers but not disarmed here (SVG, AVIF, HEIC...): from outside, these are not shown at all
VIEWABLE = (".svg", ".svgz", ".avif", ".heic", ".heif", ".jxl", ".ico", ".tga", ".psd")
DEMUXER = {"png": "png_pipe", "jpeg": "jpeg_pipe", "gif": "gif", "webp": "webp_pipe", "bmp": "bmp_pipe",
           "avif": "mov", "svg": "svg_pipe",
           "tiff": "tiff_pipe"}


class Refused(Exception):
    pass


def sniff(head):
    """the format the first bytes say: an image kind, pdf, an audio kind, or None. A file that carries a second format's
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
    elif head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        kind = "wav"
    elif head[:4] == b"FORM" and head[8:12] in (b"AIFF", b"AIFC"):
        kind = "aiff"
    elif head[:4] == b"fLaC":
        kind = "flac"
    elif head[:4] == b"OggS":
        kind = "ogg"
    elif head[4:8] == b"ftyp" and head[8:12] in (b"M4A ", b"M4B "):
        kind = "m4a"
    elif head[4:8] == b"ftyp" and head[8:12] in (b"avif", b"avis"):
        kind = "avif"
    elif head[4:8] == b"ftyp" and head[8:12] in (b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1"):
        return None                             # HEIC/HEIF pictures: not rebuilt yet, so not opened from outside
    elif head[4:8] == b"ftyp":
        kind = "mp4"                            # MP4, QuickTime, 3GP (one with sound only is handled as audio)
    elif head[:4] == b"\x1a\x45\xdf\xa3":
        kind = "mkv"                            # Matroska, WebM
    elif head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        kind = "avi"
    elif head[:4] == b"PK\x03\x04":
        kind = "zip"                            # refined by office_kind(): docx, xlsx, pptx, odt, ods, odp
    elif head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        kind = "ole"                            # refined by office_kind(): doc, xls, ppt
    elif head[:5] == b"{\\rtf":
        kind = "rtf"
    elif head.lstrip()[:4] == b"<svg" or (head.lstrip()[:5] == b"<?xml" and b"<svg" in head[:4096]):
        kind = "svg"                            # drawn by librsvg in the sandbox, never by the viewer
    elif head[:3] == b"ID3":
        kind = "mp3"
    elif len(head) > 1 and head[0] == 0xFF and (head[1] & 0xF6) == 0xF0:      # ADTS: sync, layer 00
        kind = "aac"
    elif len(head) > 1 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0 and (head[1] & 0x06):   # MPEG audio frame
        kind = "mp3"
    has_pdf = b"%PDF-" in head[:1024]          # readers accept junk before %PDF-, so look past byte 0
    if kind and has_pdf and kind != "zip":       # a zip may hold a PDF; each file in it is checked on its own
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
        if m == v:
            claims.add(k)
    if m in MIME_ALIASES:
        claims.add(MIME_ALIASES[m])
    n = (name or "").lower()
    for k, exts in EXT.items():
        if n.endswith(exts):
            claims.add(k)
    return claims


def check(path, mime=None, name=None):
    """the real format, or Refused when it cannot be disarmed or is not what it says it is"""
    kind = sniff_file(path)
    limit = MAX_AUDIO_INPUT if kind in AUDIO_KINDS else MAX_VIDEO_INPUT if kind in VIDEO_KINDS else MAX_INPUT
    if os.path.getsize(path) > limit:
        raise Refused("too large to disarm (%d MB at most)" % (limit >> 20))
    if kind == "mixed":
        raise Refused("the file is two formats at once")
    if kind is None:
        raise Refused("not an image, PDF, audio or video file ZENOS can disarm")
    claims = expected(mime, name)
    if kind in ("zip", "ole", "rtf"):
        kind = office_kind(path, kind, claims)
    if claims and kind not in claims:
        raise Refused("the file says it is %s but its bytes are %s" % ("/".join(sorted(claims)), kind))
    return kind


ODF = {"application/vnd.oasis.opendocument.text": "odt", "application/vnd.oasis.opendocument.spreadsheet": "ods",
       "application/vnd.oasis.opendocument.presentation": "odp"}


def office_kind(path, kind, claims):
    """docx, xlsx, pptx, odt, ods, odp from the parts list of a zip (read here by Python's own zip reader, names and
    one tiny part only); doc, xls, ppt from the name for the old binary format, whose header is the same for all
    three. A zip that is not a document is an archive, which is not opened from outside."""
    if kind == "rtf":
        return "rtf"
    if kind == "ole":
        c = claims & {"doc", "xls", "ppt"}
        if len(c) != 1:
            raise Refused("an old Office file must be named .doc, .xls or .ppt")
        return c.pop()
    import zipfile
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if len(names) > 10000:
                raise Refused("too many parts")
            if "mimetype" in names and z.getinfo("mimetype").file_size < 200:
                m = z.read("mimetype").decode("ascii", "replace").strip()
                if m in ODF:
                    return ODF[m]
            top = {n.split("/")[0] for n in names}
            if "[Content_Types].xml" in names:
                for d, k in (("word", "docx"), ("xl", "xlsx"), ("ppt", "pptx")):
                    if d in top:
                        return k
    except Refused:
        raise
    except Exception:
        raise Refused("not a document ZENOS can disarm")
    raise Refused("an archive (zip) from outside is not opened")


# ---------- plain text out of the sandbox: characters only, without controls or direction overrides

_CTRL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ufeff\ufffe\uffff]")


def clean_text(b):
    return _CTRL.sub("", b.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n"))


_BOX = re.compile(rb"(-?\d{1,6}\.\d\d) (-?\d{1,6}\.\d\d) (-?\d{1,6}\.\d\d) (-?\d{1,6}\.\d\d) ([0-9a-f]{1,6})")
_SIZE = re.compile(rb"(\d{1,6}\.\d\d) (\d{1,6}\.\d\d)")
MAX_CHARS = 200_000                                      # characters in the text layer of one page


def _layout(path, page_w_pt):
    """lines of the invisible text layer for one page, from the sandbox's list of character boxes:
    [(x, y_top, x2, y_bottom, text)] in the new page's points (top-left origin). Bad lines are skipped."""
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_CHARS * 48)
    except OSError:
        return []
    rows = data.split(b"\n")
    m = _SIZE.fullmatch(rows[0]) if rows else None
    if not m or float(m.group(1)) <= 0:
        return []
    k = page_w_pt / float(m.group(1))
    lines, cur = [], None
    for row in rows[1:MAX_CHARS + 1]:
        b = _BOX.fullmatch(row)
        if not b:
            continue
        x1, y1, x2, y2 = (float(v) * k for v in b.groups()[:4])
        cp = int(b.group(5), 16)
        if cp == 0x0A:
            cur = None
            continue
        if cp > 0xFFFF or 0xD800 <= cp <= 0xDFFF or _CTRL.match(chr(cp)) or x2 <= x1 or y2 <= y1:
            continue
        h = y2 - y1
        if cur is None or abs(y1 - cur[1]) > h * 0.5 or x1 < cur[2] - h:
            cur = [x1, y1, x2, y2, []]
            lines.append(cur)
        cur[0], cur[1] = min(cur[0], x1), min(cur[1], y1)
        cur[2], cur[3] = max(cur[2], x2), max(cur[3], y2)
        cur[4].append(cp)
    return [(a, b_, c, d, t) for a, b_, c, d, t in lines if t]


OCR_LANGS, OCR_SECONDS, OCR_MAX_LINES = "jpn+eng", 120, 5000
_OCR_ROW = re.compile(r"5\t\d+\t(\d+)\t(\d+)\t(\d+)\t\d+\t(\d+)\t(\d+)\t(\d+)\t(\d+)\t(-?[\d.]+)\t([^\t\n]+)")


def _ocr(work, n, page_w_pt, page_h_pt):
    """OCR of page n from its 300 dpi pixels (o%04d.ppm), by Tesseract in the sandbox: [(x1, y1, x2, y2, cps)] in the
    new page's points, and the page's text. Only word boxes and characters come back, checked here."""
    import shutil
    o = os.path.join(work, "o%04d.ppm" % n)
    if not os.path.exists(o) or not shutil.which("tesseract"):
        return [], ""
    W, H, px = read_ppm(o)
    with tempfile.TemporaryDirectory(prefix="zocr-") as t:
        src = os.path.join(t, "page.png")
        with open(src, "wb") as f:
            f.write(png_bytes(W, H, px))
        try:
            p = _sandboxed(["tesseract", "/work/in/f", "stdout", "-l", OCR_LANGS, "tsv"], src, t, OCR_SECONDS, 2 << 30)
        except Refused:
            return [], ""
    lines = {}
    for m in _OCR_ROW.finditer(p.stdout or ""):
        blk, par, ln, x, y, w, h, conf, word = m.groups()
        if float(conf) < 30:
            continue
        word = clean_text(word.encode("utf-8", "replace")).strip()
        if not word:
            continue
        key = (int(blk), int(par), int(ln))
        L = lines.setdefault(key, [10 ** 9, 10 ** 9, 0, 0, []])
        x, y, w, h = int(x), int(y), int(w), int(h)
        L[0], L[1], L[2], L[3] = min(L[0], x), min(L[1], y), max(L[2], x + w), max(L[3], y + h)
        L[4].append(word)
        if len(lines) > OCR_MAX_LINES:
            break
    kx, ky = page_w_pt / W, page_h_pt / H
    out, text = [], []
    for key in sorted(lines):
        x1, y1, x2, y2, words = lines[key]
        s = ""
        for w_ in words:                        # no space between two CJK words, a space between Latin ones
            s += ("" if not s or (ord(s[-1]) > 0x2E80 and ord(w_[0]) > 0x2E80) else " ") + w_
        cps = [ord(c) for c in s if ord(c) <= 0xFFFF and not 0xD800 <= ord(c) <= 0xDFFF]
        if cps and x2 > x1 and y2 > y1:
            out.append((x1 * kx, y1 * ky, x2 * kx, y2 * ky, cps))
            text.append(s)
    return out, "\n".join(text)


def _layouts(work, pages):
    out = []
    for i, (w, h, px) in enumerate(pages):
        out.append(_layout(os.path.join(work, "c%04d.tsv" % (i + 1)), w * 72.0 / PDF_DPI))
    return out


def _text(work):
    out, total = [], 0
    for n in sorted(n for n in os.listdir(work) if re.fullmatch(r"t\d{4}\.txt", n)):
        with open(os.path.join(work, n), "rb") as f:
            b = f.read(MAX_TEXT + 1 - total)
        total += len(b)
        out.append(clean_text(b))
        if total > MAX_TEXT:
            break
    return "\n\n".join(out) if any(x.strip() for x in out) else None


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


PCM_FRAME = 2 * AUDIO_CHANNELS
MAX_PCM = AUDIO_RATE * PCM_FRAME * MAX_AUDIO_SECONDS


def check_pcm(path):
    """the number of sample bytes in the raw PCM the sandbox wrote, or Refused. Any byte values are valid samples, so
    only the length is checked: whole frames, at least one, at most MAX_AUDIO_SECONDS."""
    size = os.path.getsize(path)
    if size == 0:
        raise Refused("the decoder produced no sound")
    if size > MAX_PCM:
        raise Refused("decoded audio too long")
    if size % PCM_FRAME:
        raise Refused("the decoder's output is not whole samples")
    return size


def wav_header(n):
    """a 44-byte WAV header for n bytes of 16-bit PCM at AUDIO_RATE, AUDIO_CHANNELS"""
    return (b"RIFF" + struct.pack("<I", 36 + n) + b"WAVE" + b"fmt " + struct.pack("<IHHIIHH", 16, 1, AUDIO_CHANNELS,
            AUDIO_RATE, AUDIO_RATE * PCM_FRAME, PCM_FRAME, 16) + b"data" + struct.pack("<I", n))


def _chunk(tag, body):
    return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF)


def png_bytes(w, h, px):
    """a PNG with nothing in it but 8-bit RGB pixels (filter 0 on every row)"""
    row = w * 3
    raw = b"".join(b"\x00" + px[y * row:(y + 1) * row] for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + _chunk(b"IDAT", zlib.compress(raw, 6)) + _chunk(b"IEND", b""))


def _to_unicode():
    """a CMap from character number to the same Unicode number, for the whole basic plane except surrogates"""
    ranges = ["<%02x00> <%02xff> <%02x00>" % (b, b, b) for b in range(256) if not 0xD8 <= b <= 0xDF]
    blocks = []
    for i in range(0, len(ranges), 100):
        part = ranges[i:i + 100]
        blocks.append("%d beginbfrange\n%s\nendbfrange" % (len(part), "\n".join(part)))
    return ("/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CIDSystemInfo << /Registry (Adobe) "
            "/Ordering (UCS) /Supplement 0 >> def /CMapName /Adobe-Identity-UCS def /CMapType 2 def\n"
            "1 begincodespacerange <0000> <ffff> endcodespacerange\n%s\nendcmap CMapName currentdict /CMap "
            "defineresource pop end end" % "\n".join(blocks)).encode()


def _text_ops(lines, ph):
    """invisible text (render mode 3) laid over the picture: each line stretched to the width it has on the page"""
    ops = []
    for x1, y1, x2, y2, cps in lines:
        size = max(1.0, y2 - y1)
        tz = max(1.0, min(1000.0, 100.0 * (x2 - x1) / (len(cps) * size)))
        ops.append(b"BT 3 Tr /F1 %.2f Tf %.2f Tz 1 0 0 1 %.2f %.2f Tm <%s> Tj ET"
                   % (size, tz, x1, ph - y2 + size * 0.12, "".join("%04x" % c for c in cps).encode()))
    return b"\n".join(ops)


def pdf_bytes(pages, dpi=PDF_DPI, layouts=None):
    """a PDF of pictures: one page per (w, h, rgb) at dpi, each page one Flate RGB image, no script. With layouts, an
    invisible text layer per page, in a font that has no program in it (numbers only, read through a ToUnicode table)."""
    objs = []                                   # object n is objs[n-1]
    kids = []
    objs.append(None)                           # 1: catalog
    objs.append(None)                           # 2: pages
    font = None
    if layouts and any(layouts):
        cmap = _to_unicode()
        objs.append(b"<< /Length %d >>\nstream\n" % len(cmap) + cmap + b"\nendstream")
        objs.append(b"<< /Type /FontDescriptor /FontName /ZenosText /Flags 4 /FontBBox [0 -200 1000 900] "
                    b"/ItalicAngle 0 /Ascent 880 /Descent -120 /CapHeight 700 /StemV 80 >>")
        objs.append(b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /ZenosText /CIDSystemInfo << /Registry (Adobe) "
                    b"/Ordering (Identity) /Supplement 0 >> /FontDescriptor %d 0 R /DW 1000 /CIDToGIDMap /Identity >>"
                    % (len(objs)))
        objs.append(b"<< /Type /Font /Subtype /Type0 /BaseFont /ZenosText /Encoding /Identity-H /DescendantFonts "
                    b"[%d 0 R] /ToUnicode %d 0 R >>" % (len(objs), len(objs) - 2))
        font = len(objs)
    for n, (w, h, px) in enumerate(pages):
        pw, ph = w * 72.0 / dpi, h * 72.0 / dpi
        img = zlib.compress(px, 6)
        objs.append(b"<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB "
                    b"/BitsPerComponent 8 /Filter /FlateDecode /Length %d >>\nstream\n" % (w, h, len(img))
                    + img + b"\nendstream")
        im = len(objs)
        draw = b"q %.2f 0 0 %.2f 0 0 cm /Im0 Do Q" % (pw, ph)
        if font and n < len(layouts) and layouts[n]:
            draw += b"\n" + _text_ops(layouts[n], ph)
        objs.append(b"<< /Length %d >>\nstream\n" % len(draw) + draw + b"\nendstream")
        content = len(objs)
        fonts = b" /Font << /F1 %d 0 R >>" % font if font else b""
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /XObject << /Im0 %d 0 R "
                    b">>%s >> /Contents %d 0 R >>" % (pw, ph, im, fonts, content))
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
    scale = ("scale=w='min(iw,%d)':h='min(ih,%d)':force_original_aspect_ratio=decrease:flags=accurate_rnd+full_chroma_int"
             % (MAX_SIDE, MAX_SIDE))
    return ["ffmpeg", "-nostdin", "-hide_banner", "-v", "error", "-protocol_whitelist", "file",
            "-f", DEMUXER[kind], "-i", "/work/in/f", "-frames:v", "1", "-vf", scale,
            "-pix_fmt", "rgb24", "-f", "image2", "-c:v", "ppm", "/work/out/p0001.ppm"]


def _audio_argv(kind, demuxer=None):
    # forced to the format the bytes showed; the first audio stream only; out comes nothing but samples
    return ["ffmpeg", "-nostdin", "-hide_banner", "-v", "error", "-protocol_whitelist", "file",
            "-f", demuxer or AUDIO_DEMUXER[kind], "-i", "/work/in/f", "-map", "0:a:0", "-vn", "-sn", "-dn",
            "-t", str(MAX_AUDIO_SECONDS), "-ac", str(AUDIO_CHANNELS), "-ar", str(AUDIO_RATE),
            "-c:a", "pcm_s16le", "-f", "s16le", "/work/out/a.pcm"]


# The second decoder for pictures: Pillow (libjpeg, libpng, libwebp, libtiff), a different code base from ffmpeg's
# own decoders, run in its own sandbox and held to the same format. Its pixels must agree with ffmpeg's; a picture the
# two read differently (a file built to look one way to one decoder and another way to the other) is not shown.
PIL_FORMAT = {"png": "PNG", "jpeg": "JPEG", "gif": "GIF", "webp": "WEBP", "bmp": "BMP", "tiff": "TIFF"}
PIL_DECODE = r"""
import sys
from PIL import Image, ImageOps
fmt, side, px = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
Image.MAX_IMAGE_PIXELS = px
im = Image.open("/work/in/f", formats=[fmt])
im.seek(0)
im = ImageOps.exif_transpose(im)        # the camera's orientation tag, as ffmpeg applies it
im = im.convert("RGB")
if im.width > side or im.height > side:
    im.thumbnail((side, side))
with open("/work/out/p0001.ppm", "wb") as f:
    f.write(b"P6\n%d %d\n255\n" % im.size); f.write(im.tobytes())
"""


def agree(a, b, grid=24, sub=6):
    """do two decodings of one picture show the same thing: the same shape, and the same average colour in each cell of
    a grid. Lossy formats (JPEG, WebP) let decoders differ a little at sharp colour edges; averaging over a cell keeps
    that from counting, while a file that two decoders read as different pictures still differs by far more."""
    (w1, h1, p1), (w2, h2, p2) = a, b
    if abs(w1 / h1 - w2 / h2) > 0.02 * (w1 / h1):
        return False

    def cell(w, h, px, i, j):
        acc = [0, 0, 0]
        for v in range(sub):
            y = min(h - 1, int((j + (v + .5) / sub) * h / grid))
            for u in range(sub):
                o = (y * w + min(w - 1, int((i + (u + .5) / sub) * w / grid))) * 3
                acc[0] += px[o]; acc[1] += px[o + 1]; acc[2] += px[o + 2]
        return [c / (sub * sub) for c in acc]
    total, far, n = 0.0, 0, 0
    for j in range(grid):
        for i in range(grid):
            c1, c2 = cell(w1, h1, p1, i, j), cell(w2, h2, p2, i, j)
            d = max(abs(x - y) for x, y in zip(c1, c2))
            total += d
            far += d > 40
            n += 1
    return total / n <= 6 and far <= n * 0.02


# Runs inside the sandbox with python3 -I: Poppler renders each page to plain RGB, written as PPM.
PDF_RENDER = r"""
import sys, gi
gi.require_version("Poppler", "0.18")
from gi.repository import Poppler
import cairo
dpi, max_pages, max_side, max_px = (int(x) for x in sys.argv[1:5])
src = sys.argv[5] if len(sys.argv) > 5 else "/work/in/f"
doc = Poppler.Document.new_from_file("file://" + src, None)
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
    txt = page.get_text() or ""
    with open("/work/out/t%04d.txt" % (i + 1), "w", encoding="utf-8", errors="replace") as f:
        f.write(txt)
    if not txt.strip() and i < 50:              # no text in the page: a 300 dpi picture of it for OCR
        s2 = min(300 / 72.0, (max_px / (w0 * h0)) ** 0.5)
        W, H = max(1, int(w0 * s2)), max(1, int(h0 * s2))
        surf = cairo.ImageSurface(cairo.FORMAT_RGB24, W, H)
        cr = cairo.Context(surf); cr.set_source_rgb(1, 1, 1); cr.paint(); cr.scale(s2, s2)
        page.render_for_printing(cr); surf.flush()
        data, stride = bytes(surf.get_data()), surf.get_stride()
        rgb = bytearray(W * H * 3)
        for y in range(H):
            row = data[y * stride:y * stride + W * 4]
            o = y * W * 3
            rgb[o:o + W * 3:3] = row[2::4]; rgb[o + 1:o + W * 3:3] = row[1::4]; rgb[o + 2:o + W * 3:3] = row[0::4]
        with open("/work/out/o%04d.ppm" % (i + 1), "wb") as f:
            f.write(b"P6\n%d %d\n255\n" % (W, H)); f.write(rgb)
    ok, rects = page.get_text_layout()
    with open("/work/out/c%04d.tsv" % (i + 1), "w") as f:
        f.write("%.2f %.2f\n" % (w0, h0))
        if ok:
            for ch, r in zip(txt, rects):
                f.write("%.2f %.2f %.2f %.2f %x\n" % (r.x1, r.y1, r.x2, r.y2, ord(ch)))
"""


def _verified():
    """the decoders and cages must still be what their packages installed (zverify.py)"""
    if os.environ.get("ZENOS_VERIFY") == "0" or not os.path.isdir("/var/lib/dpkg/info"):
        return
    import zverify
    try:
        zverify.check()
    except zverify.Changed as e:
        raise Refused("the programs that read files have been changed since they were installed (%s)" % e)


def _sandboxed(argv, src, work, seconds, mem):
    _verified()
    try:
        p = zsandbox.run(argv, inputs={"f": src}, out_dir=work, timeout=seconds, mem=mem, vm=True)
    except zsandbox.Unavailable as e:
        raise Refused("cannot disarm here: %s" % e)
    except Exception as e:                       # TimeoutExpired and the like: the decoder did not finish in time
        raise Refused("the decoder did not finish in time" if "Timeout" in type(e).__name__ else str(e)[:120])
    if p.returncode != 0:
        raise Refused("the file could not be decoded safely (%s)" % (p.stderr or p.stdout or "").strip()[:120])
    return p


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
    if kind in AUDIO_KINDS:
        return _disarm_audio(src, out_dir, kind, name)
    if kind in VIDEO_KINDS:
        return _disarm_video(src, out_dir, kind, name)
    with tempfile.TemporaryDirectory(prefix="zdisarm-") as work:
        os.chmod(work, 0o700)
        text = None
        if kind in IMAGE_KINDS:
            _sandboxed(_image_argv(kind), src, work, IMAGE_SECONDS, IMAGE_MEM)
            w, h, px = _pages(work)[0]
            second = os.path.join(work, "second")
            os.mkdir(second, 0o700)
            if kind in PIL_FORMAT:              # SVG and AVIF have no second decoder here yet
                _sandboxed(["python3", "-I", "-c", PIL_DECODE, PIL_FORMAT[kind], str(MAX_SIDE), str(MAX_PIXELS)], src, second,
                           IMAGE_SECONDS, IMAGE_MEM)
            if kind in PIL_FORMAT and not agree((w, h, px), _pages(second)[0]):
                raise Refused("two different decoders read this picture differently, so it is not shown")
            data, ext, out_mime, pages = png_bytes(w, h, px), ".png", "image/png", 1
        else:
            argv = ["python3", "-I", "-c", PDF_RENDER, str(PDF_DPI), str(MAX_PAGES), str(MAX_SIDE), str(MAX_PIXELS)]
            if kind in OFFICE_KINDS:
                _sandboxed(_office_pdf_argv(kind, argv), src, work, OFFICE_SECONDS, OFFICE_MEM)
            else:
                _sandboxed(argv, src, work, PDF_SECONDS, PDF_MEM)
            pages = _pages(work)
            text = _text(work)
            layouts, ocr_text = _layouts(work, pages), []
            for i, (w, h, px) in enumerate(pages):
                if not layouts[i]:
                    lines, t = _ocr(work, i + 1, w * 72.0 / PDF_DPI, h * 72.0 / PDF_DPI)
                    layouts[i] = lines
                    if t:
                        ocr_text.append(t)
            if ocr_text:
                text = ((text or "") + "\n\n" + "\n\n".join(ocr_text)).strip()
            data, ext, out_mime = pdf_bytes(pages, layouts=layouts), ".pdf", "application/pdf"
            pages = len(pages)
    dst = _dst(out_dir, src, name, ext)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    res = {"kind": kind, "path": dst, "mime": out_mime, "pages": pages}
    if text:
        res["text"] = _write_text(_dst(out_dir, src, name, ".txt"), text)
    return res


def _write_text(dst, text):
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return dst


def _office_pdf_argv(kind, render):
    """LibreOffice, held to the one import filter the bytes call for, prints to PDF inside the sandbox; Poppler then
    renders that PDF to pixels in the same sandbox. Nothing of the document leaves but pixels and plain text."""
    script = ('soffice --headless --norestore --nolockcheck --nodefault -env:UserInstallation=file:///tmp/lo '
              '--infilter="$5" --convert-to pdf --outdir /tmp/o /work/in/f >/dev/null 2>&1 '
              '&& exec python3 -I -c "$0" "$1" "$2" "$3" "$4" /tmp/o/f.pdf')
    return ["sh", "-c", script, render[3]] + render[4:8] + [OFFICE_FILTER[kind]]


def _dst(out_dir, src, name, ext):
    base = os.path.splitext(os.path.basename(name or src))[0] or "file"
    return os.path.join(out_dir, re.sub(r"[^\w .-]", "_", base)[:80] + ".safe" + ext)


def _decode_pcm(src, work, argv):
    """run the audio decoder in the sandbox into work/a.pcm; (path, sample bytes) or Refused"""
    _sandboxed(argv, src, work, AUDIO_SECONDS, AUDIO_MEM)
    if os.listdir(work) != ["a.pcm"]:
        raise Refused("the decoder wrote something other than samples")
    pcm = os.path.join(work, "a.pcm")
    return pcm, check_pcm(pcm)


def _video_scale(w=None, h=None):
    first = ("scale=w='min(iw,%d)':h='min(ih,%d)':force_original_aspect_ratio=decrease,"
             "scale=w='trunc(iw/2)*2':h='trunc(ih/2)*2'" % (VIDEO_SIDE, VIDEO_SIDE))
    return first if w is None else first + ",scale=%d:%d,setsar=1,fps=%d" % (w, h, VIDEO_FPS)


def _video_first_argv(kind):
    return ["ffmpeg", "-nostdin", "-hide_banner", "-v", "error", "-protocol_whitelist", "file",
            "-threads", "2", "-f", VIDEO_DEMUXER[kind], "-i", "/work/in/f", "-map", "0:v:0", "-frames:v", "1",
            "-vf", _video_scale(), "-threads", "1",
            "-pix_fmt", "rgb24", "-f", "image2", "-c:v", "ppm", "/work/out/p0001.ppm"]


def _video_frames_argv(kind, w, h):
    # every frame forced to w x h at VIDEO_FPS, so this side knows the exact size of each one
    return ["ffmpeg", "-nostdin", "-hide_banner", "-v", "error", "-protocol_whitelist", "file",
            "-threads", "2", "-f", VIDEO_DEMUXER[kind], "-i", "/work/in/f", "-map", "0:v:0", "-an", "-sn", "-dn",
            "-t", str(MAX_VIDEO_SECONDS), "-vf", _video_scale(w, h), "-filter_threads", "1", "-threads", "1",
            "-pix_fmt", "rgb24", "-f", "rawvideo", "pipe:1"]


def _encoder_argv(w, h, pcm, dst):
    """ZENOS's own encoder: it reads only bare RGB frames (and bare samples), never the file from outside"""
    a = ["ffmpeg", "-nostdin", "-hide_banner", "-v", "error", "-y",
         "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", "%dx%d" % (w, h), "-r", str(VIDEO_FPS), "-i", "pipe:0"]
    if pcm:
        a += ["-f", "s16le", "-ar", str(AUDIO_RATE), "-ac", str(AUDIO_CHANNELS), "-i", pcm]
    a += ["-map", "0:v"] + (["-map", "1:a"] if pcm else [])
    a += ["-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p"]
    a += (["-c:a", "aac", "-b:a", "160k"] if pcm else [])
    return a + ["-map_metadata", "-1", "-map_chapters", "-1", "-movflags", "+faststart", "-f", "mp4", dst]


def _disarm_video(src, out_dir, kind, name):
    import subprocess, time
    with tempfile.TemporaryDirectory(prefix="zdisarm-") as work:
        os.chmod(work, 0o700)
        first = os.path.join(work, "first"); os.mkdir(first, 0o700)
        try:
            _sandboxed(_video_first_argv(kind), src, first, IMAGE_SECONDS * 3, VIDEO_MEM)
            w, h, _ = _pages(first)[0]
        except Refused:
            if kind == "mp4":                   # an MP4 with sound only
                return _disarm_audio(src, out_dir, "m4a", name)
            raise
        if w % 2 or h % 2 or w > VIDEO_SIDE or h > VIDEO_SIDE:
            raise Refused("picture size out of bounds (%dx%d)" % (w, h))
        snd = os.path.join(work, "snd"); os.mkdir(snd, 0o700)
        try:
            pcm, _ = _decode_pcm(src, snd, _audio_argv(kind, VIDEO_DEMUXER[kind]))
        except Refused:
            pcm = None                          # no sound, or sound that could not be made safe: left out
        dst = _dst(out_dir, src, name, ".mp4")
        frame = w * h * 3
        max_frames = MAX_VIDEO_SECONDS * VIDEO_FPS
        deadline = time.monotonic() + VIDEO_SECONDS
        _verified()
        try:
            dec = zsandbox.popen(_video_frames_argv(kind, w, h), inputs={"f": src}, timeout=VIDEO_SECONDS,
                                 mem=VIDEO_MEM, vm=True)
        except zsandbox.Unavailable as e:
            raise Refused("cannot disarm here: %s" % e)
        enc = subprocess.Popen(_encoder_argv(w, h, pcm, dst), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        frames, buf = 0, bytearray(frame)
        try:
            while frames < max_frames:
                if time.monotonic() > deadline:
                    raise Refused("the decoder did not finish in time")
                got = dec.stdout.readinto(buf)
                if not got:
                    break
                while got < frame:              # a frame comes whole or not at all
                    more = dec.stdout.readinto(memoryview(buf)[got:])
                    if not more:
                        break
                    got += more
                if got < frame:
                    break
                enc.stdin.write(buf)
                frames += 1
        finally:
            dec.kill(); dec.wait(); dec.stdout.close()
            enc.stdin.close()
        if enc.wait(timeout=600) != 0 or frames == 0:
            try:
                os.unlink(dst)
            except OSError:
                pass
            raise Refused("the video could not be decoded safely")
    return {"kind": kind, "path": dst, "mime": "video/mp4", "seconds": round(frames / VIDEO_FPS, 2)}


def _disarm_audio(src, out_dir, kind, name):
    """samples out of the sandbox, a new WAV written here around them"""
    with tempfile.TemporaryDirectory(prefix="zdisarm-") as work:
        os.chmod(work, 0o700)
        pcm, n = _decode_pcm(src, work, _audio_argv(kind))
        dst = _dst(out_dir, src, name, ".wav")
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f, open(pcm, "rb") as r:
            f.write(wav_header(n))
            shutil.copyfileobj(r, f, 1 << 20)
    return {"kind": kind, "path": dst, "mime": "audio/wav", "seconds": round(n / (AUDIO_RATE * PCM_FRAME), 2)}


# ---------- archives (zip) from outside: opened in the sandbox, every file in them rebuilt on its own

ZIP_MAX_FILES, ZIP_MAX_TOTAL, ZIP_MAX_ONE = 1000, 1 << 30, 256 << 20
UNZIP = r"""
import sys, zipfile
nmax, tmax, omax = (int(x) for x in sys.argv[1:4])
z = zipfile.ZipFile("/work/in/f")
infos = z.infolist()
if len(infos) > nmax:
    print("too many files"); sys.exit(3)
total = 0
for i, inf in enumerate(infos):
    if inf.is_dir() or (inf.external_attr >> 16) & 0o170000 == 0o120000 or inf.file_size > omax:
        continue
    total += inf.file_size
    if total > tmax:
        print("too large"); sys.exit(4)
    name = inf.filename.replace("\\", "/").rsplit("/", 1)[-1][:120] or "file"
    try:
        with z.open(inf) as r, open("/work/out/%04d" % i, "wb") as w:
            got = 0
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                got += len(b)
                if got > omax:
                    break
                w.write(b)
        print("%04d\t%s" % (i, name))
    except Exception:
        pass
"""
_ENTRY = re.compile(r"(\d{4})\t([^\n]{1,200})")


def disarm_archive(src, out_dir, name=None):
    """a zip from outside: opened by Python's zip reader in the sandbox, each file in it rebuilt on its own (an archive
    inside it is not opened). Returns {"kind": "zip", "path": folder, "entries": [{"name", "ok", "path" | "why"}]}."""
    if sniff_file(src) != "zip":
        raise Refused("not a zip archive")
    base = re.sub(r"[^\w .-]", "_", os.path.splitext(os.path.basename(name or src))[0])[:80] or "archive"
    folder = os.path.join(out_dir, base + " (safe copies)")
    i = 1
    while os.path.exists(folder):
        folder, i = os.path.join(out_dir, "%s (safe copies %d)" % (base, i)), i + 1
    entries = []
    with tempfile.TemporaryDirectory(prefix="zdisarm-") as work:
        os.chmod(work, 0o700)
        p = _sandboxed(["python3", "-I", "-c", UNZIP, str(ZIP_MAX_FILES), str(ZIP_MAX_TOTAL), str(ZIP_MAX_ONE)], src, work,
                       PDF_SECONDS, OFFICE_MEM)
        os.makedirs(folder, mode=0o700)
        for m in _ENTRY.finditer(p.stdout or ""):
            f = os.path.join(work, m.group(1))
            ename = re.sub(r"[/\\]", "_", clean_text(m.group(2).encode("utf-8", "replace"))).strip(" .") or "file"
            if not os.path.isfile(f):
                continue
            try:
                if ename.lower().endswith(TEXT_EXT) and sniff_file(f) is None:
                    r = disarm_text(f, folder, name=ename)
                elif sniff_file(f) == "zip" and check_is_archive(f, ename):
                    raise Refused("an archive inside an archive is not opened")
                else:
                    r = disarm(f, folder, name=ename)
                entries.append({"name": ename, "ok": True, "path": r["path"]})
            except Refused as e:
                entries.append({"name": ename, "ok": False, "why": str(e)})
    return {"kind": "zip", "path": folder, "entries": entries}


def check_is_archive(path, name):
    try:
        check(path, name=name)
        return False
    except Refused as e:
        return "archive" in str(e)


# ---------- documents for the editors, written here from plain text or plain cell values

TEXT_EXT = (".txt", ".csv", ".tsv", ".md")


def _xml(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _zip(parts):
    import io, zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in parts:
            z.writestr(zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)),
                       body if isinstance(body, bytes) else body.encode("utf-8"), zipfile.ZIP_DEFLATED)
    return b.getvalue()


_RELS = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/'
         'package/2006/relationships">%s</Relationships>')
_REL = '<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/%s" Target="%s"/>'
_CT = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/'
       'content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
       '<Default Extension="xml" ContentType="application/xml"/>%s</Types>')
_OV = '<Override PartName="%s" ContentType="application/vnd.openxmlformats-officedocument.%s+xml"/>'


def docx_bytes(paragraphs):
    """a .docx with nothing in it but the given lines of plain text, one paragraph each"""
    body = "".join('<w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>' % _xml(p) for p in paragraphs)
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
           'wordprocessingml/2006/main"><w:body>%s</w:body></w:document>' % body)
    return _zip([("[Content_Types].xml", _CT % (_OV % ("/word/document.xml", "wordprocessingml.document.main"))),
                 ("_rels/.rels", _RELS % (_REL % ("rId1", "officeDocument", "word/document.xml"))),
                 ("word/document.xml", doc)])


_PNS = ('xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/'
        'officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"')
SLIDE_W, SLIDE_H = 12192000, 6858000                     # 16:9, in EMU


def pptx_bytes(pages):
    """a .pptx whose slides each hold one picture: a PNG this side wrote from the slide's pixels, fitted to 16:9"""
    ov, rels, ids, parts = [], [], [], []
    for n, (w, h, px) in enumerate(pages, 1):
        k = min(SLIDE_W / w, SLIDE_H / h)
        cx, cy = int(w * k), int(h * k)
        x, y = (SLIDE_W - cx) // 2, (SLIDE_H - cy) // 2
        parts.append(("ppt/media/image%d.png" % n, png_bytes(w, h, px)))
        parts.append(("ppt/slides/slide%d.xml" % n, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sld %s>'
                      '<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
                      '<p:grpSpPr/><p:pic><p:nvPicPr><p:cNvPr id="2" name="Slide %d"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr>'
                      '<p:blipFill><a:blip r:embed="rId1"/><a:stretch><a:fillRect/></a:stretch></p:blipFill><p:spPr>'
                      '<a:xfrm><a:off x="%d" y="%d"/><a:ext cx="%d" cy="%d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/>'
                      '</a:prstGeom></p:spPr></p:pic></p:spTree></p:cSld></p:sld>' % (_PNS, n, x, y, cx, cy)))
        parts.append(("ppt/slides/_rels/slide%d.xml.rels" % n,
                      _RELS % (_REL % ("rId1", "image", "../media/image%d.png" % n))))
        ov.append(_OV % ("/ppt/slides/slide%d.xml" % n, "presentationml.slide"))
        rels.append(_REL % ("rId%d" % n, "slide", "slides/slide%d.xml" % n))
        ids.append('<p:sldId id="%d" r:id="rId%d"/>' % (255 + n, n))
    pres = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentation %s><p:sldIdLst>%s</p:sldIdLst>'
            '<p:sldSz cx="%d" cy="%d"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>'
            % (_PNS, "".join(ids), SLIDE_W, SLIDE_H))
    ct = (_CT % ("".join(ov) + _OV % ("/ppt/presentation.xml", "presentationml.presentation.main"))).replace(
        "<Default Extension=\"xml\"", "<Default Extension=\"png\" ContentType=\"image/png\"/><Default Extension=\"xml\"")
    return _zip([("[Content_Types].xml", ct),
                 ("_rels/.rels", _RELS % (_REL % ("rId1", "officeDocument", "ppt/presentation.xml"))),
                 ("ppt/presentation.xml", pres), ("ppt/_rels/presentation.xml.rels", _RELS % "".join(rels))] + parts)


def _col(i):
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


_NUM = re.compile(r"-?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")


def xlsx_bytes(sheets):
    """an .xlsx with nothing in it but cell values: [(sheet name, [[cell text, ...], ...]), ...]. A cell that reads
    as a number is stored as a number, everything else as text; nothing is a formula."""
    ov, rels, entries, parts = [_OV % ("/xl/workbook.xml", "spreadsheetml.sheet.main")], [], [], []
    for n, (title, rows) in enumerate(sheets, 1):
        cells = []
        for r, row in enumerate(rows, 1):
            cs = []
            for c, v in enumerate(row):
                ref = "%s%d" % (_col(c), r)
                if v == "":
                    continue
                if _NUM.fullmatch(v) and len(v) < 20:
                    cs.append('<c r="%s"><v>%s</v></c>' % (ref, v))
                else:
                    cs.append('<c r="%s" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (ref, _xml(v)))
            cells.append('<row r="%d">%s</row>' % (r, "".join(cs)))
        parts.append(("xl/worksheets/sheet%d.xml" % n, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet '
                      'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>%s</sheetData>'
                      '</worksheet>' % "".join(cells)))
        ov.append(_OV % ("/xl/worksheets/sheet%d.xml" % n, "spreadsheetml.worksheet"))
        rels.append(_REL % ("rId%d" % n, "worksheet", "worksheets/sheet%d.xml" % n))
        entries.append('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (_xml(title), n, n))
    wb = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/'
          'spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
          '<sheets>%s</sheets></workbook>' % "".join(entries))
    return _zip([("[Content_Types].xml", _CT % "".join(ov)),
                 ("_rels/.rels", _RELS % (_REL % ("rId1", "officeDocument", "xl/workbook.xml"))),
                 ("xl/workbook.xml", wb), ("xl/_rels/workbook.xml.rels", _RELS % "".join(rels))] + parts)


def _read_sheets(work):
    import csv, io
    files = sorted(os.listdir(work))
    if not files or len(files) > 256 or any(not (n == "f.csv" or (n.startswith("f-") and n.endswith(".csv")))
                                             for n in files):
        raise Refused("the converter wrote something other than cell values")
    csv.field_size_limit(MAX_CELL)
    sheets, seen, total = [], set(), 0
    for n in files:
        with open(os.path.join(work, n), "rb") as f:
            b = f.read(MAX_TEXT + 1)
        total += len(b)
        if total > MAX_TEXT * 4:
            raise Refused("too much data")
        title = "Sheet1" if n == "f.csv" else clean_text(n[2:-4].encode("utf-8", "replace"))
        title = re.sub(r"[\[\]*?/\\:]", "_", title)[:31] or "Sheet"
        while title in seen:
            title = (title[:28] + "_%d" % len(seen))[:31]
        seen.add(title)
        rows = []
        try:
            for i, row in enumerate(csv.reader(io.StringIO(clean_text(b), newline=""))):
                if i >= MAX_ROWS or len(row) > MAX_COLS:
                    raise Refused("a sheet is too large")
                rows.append(row)
        except csv.Error:
            raise Refused("a sheet could not be read as plain values")
        sheets.append((title, rows))
    return sheets


def disarm_for_editing(src, out_dir, mime=None, name=None):
    """a document from outside, for the editors: a new .docx written here from its plain text, a new .xlsx from its
    plain cell values, or a new .pptx of one picture per slide. LibreOffice reads the original in the sandbox, held to one import filter."""
    kind = check(src, mime, name)
    if kind not in OFFICE_KINDS:
        raise Refused("not a document, spreadsheet or presentation")
    if kind in SLIDE_KINDS:
        with tempfile.TemporaryDirectory(prefix="zdisarm-") as work:
            os.chmod(work, 0o700)
            render = ["python3", "-I", "-c", PDF_RENDER, str(PDF_DPI * 2), str(MAX_PAGES), str(MAX_SIDE), str(MAX_PIXELS)]
            _sandboxed(_office_pdf_argv(kind, render), src, work, OFFICE_SECONDS, OFFICE_MEM)
            data = pptx_bytes(_pages(work))
        dst = _dst(out_dir, src, name, ".pptx")
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return {"kind": kind, "path": dst, "mime": MIME["pptx"]}
    word = kind in WORD_KINDS
    if word:                                    # first with its structure; plain text when that cannot be done
        try:
            with tempfile.TemporaryDirectory(prefix="zdisarm-") as w2:
                os.chmod(w2, 0o700)
                data = _word_rich(src, kind, w2)
        except Refused:
            data = None
        if data:
            dst = _dst(out_dir, src, name, ".docx")
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            return {"kind": kind, "path": dst, "mime": MIME["docx"], "structure": True}
    conv = "txt:Text (encoded):UTF8" if word else "csv:Text - txt - csv (StarCalc):44,34,76,1,,0,false,true,false,false,false,-1"
    argv = ["soffice", "--headless", "--norestore", "--nolockcheck", "--nodefault", "-env:UserInstallation=file:///tmp/lo",
            "--infilter=" + OFFICE_FILTER[kind], "--convert-to", conv, "--outdir", "/work/out", "/work/in/f"]
    with tempfile.TemporaryDirectory(prefix="zdisarm-") as work:
        os.chmod(work, 0o700)
        _sandboxed(argv, src, work, OFFICE_SECONDS, OFFICE_MEM)
        if word:
            if os.listdir(work) != ["f.txt"]:
                raise Refused("the converter wrote something other than text")
            with open(os.path.join(work, "f.txt"), "rb") as f:
                b = f.read(MAX_TEXT + 1)
            if len(b) > MAX_TEXT:
                raise Refused("too much text")
            data, ext, out_mime = docx_bytes(clean_text(b).split("\n")), ".docx", MIME["docx"]
        else:
            data, ext, out_mime = xlsx_bytes(_read_sheets(work)), ".xlsx", MIME["xlsx"]
    dst = _dst(out_dir, src, name, ext)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return {"kind": kind, "path": dst, "mime": out_mime}


def disarm_text(src, out_dir, name=None):
    """a plain-text file from outside (.txt, .csv, .tsv, .md): its characters, without controls or direction overrides,
    in a new file. Text is read here directly: decoding UTF-8 in Python is not a parser that can be driven."""
    n = (name or src).lower()
    if not n.endswith(TEXT_EXT) or sniff_file(src) is not None:
        raise Refused("not a plain-text file")
    with open(src, "rb") as f:
        b = f.read(MAX_TEXT + 1)
    if len(b) > MAX_TEXT:
        raise Refused("too much text")
    ext = os.path.splitext(n)[1]
    return {"kind": "text", "path": _write_text(_dst(out_dir, src, name, ext), clean_text(b)), "mime": "text/plain"}


# ---------- Word for the editors, with its structure: headings, bold/italic/underline, lists, tables, pictures
#
# In the sandbox LibreOffice writes the document as plain HTML with its pictures as separate files. This side reads
# that HTML with Python's own parser and keeps only a short list of things: headings, paragraphs, bold, italic,
# underline, line breaks, list items, table cells and pictures. Every picture is rebuilt on its own (two decoders, as
# for any picture from outside). Then this side writes a new .docx from those values. Fonts, colours, links, fields,
# macros, comments, tracked changes and anything else in the original do not come across.

WORD_HTML = "html:HTML (StarWriter):UTF8"
_IMG_NAME = re.compile(r"f_html_[0-9a-f]{1,64}\.(png|jpg|jpeg|gif|bmp)", re.I)
MAX_BLOCKS, MAX_PICTURES = 20000, 200


def _word_blocks(html_text, pictures):
    """the document's structure as plain values: [("p", style, runs) | ("img", path) | ("table", rows)];
    runs are [(text, bold, italic, underline)], rows are [[cell text, ...], ...]"""
    from html.parser import HTMLParser

    class P(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.blocks, self.cur, self.skip, self.fmt = [], None, 0, {"b": 0, "i": 0, "u": 0}
            self.lists, self.table, self.row, self.cell = [], None, None, None

        def _flush(self):
            if self.cur and any(t.strip() for t, *_ in self.cur[2]):
                runs = self.cur[2]
                while runs and not runs[0][0].strip():
                    runs.pop(0)
                runs[0] = (runs[0][0].lstrip(),) + tuple(runs[0][1:])
                self.blocks.append(tuple(self.cur))
            self.cur = None

        def _start(self, style):
            self._flush()
            self.cur = ["p", style, []]

        def handle_starttag(self, tag, attrs):
            a = dict(attrs)
            if tag in ("script", "style", "head", "title"):
                self.skip += 1
            elif tag in ("b", "strong"):
                self.fmt["b"] += 1
            elif tag in ("i", "em"):
                self.fmt["i"] += 1
            elif tag == "u":
                self.fmt["u"] += 1
            elif re.fullmatch(r"h[1-6]", tag) and self.table is None:
                self._start("Heading" + tag[1])
            elif tag in ("ul", "ol"):
                self.lists.append([tag, 0])
            elif tag == "li" and self.table is None:
                self._start("ListParagraph")
                if self.lists:
                    self.lists[-1][1] += 1
                    kind, n = self.lists[-1]
                    self.cur[2].append(("    " * (len(self.lists) - 1) + ("• " if kind == "ul" else "%d. " % n), 0, 0, 0))
            elif tag == "p" and self.table is None and not (self.cur and self.cur[1] == "ListParagraph"):
                self._start("Normal")
            elif tag == "br":
                self.handle_data("\n")
            elif tag == "table" and self.table is None:
                self._flush()
                self.table = []
            elif tag == "tr" and self.table is not None:
                self.row = []
                self.table.append(self.row)
            elif tag in ("td", "th") and self.row is not None:
                self.cell = []
                self.row.append(self.cell)
            elif tag == "img":
                name = os.path.basename((a.get("src") or "").split("?")[0])
                if name in pictures and self.table is None:
                    self._flush()
                    self.blocks.append(("img", pictures[name]))

        def handle_endtag(self, tag):
            if tag in ("script", "style", "head", "title"):
                self.skip = max(0, self.skip - 1)
            elif tag in ("b", "strong"):
                self.fmt["b"] = max(0, self.fmt["b"] - 1)
            elif tag in ("i", "em"):
                self.fmt["i"] = max(0, self.fmt["i"] - 1)
            elif tag == "u":
                self.fmt["u"] = max(0, self.fmt["u"] - 1)
            elif tag in ("ul", "ol") and self.lists:
                self.lists.pop()
                self._flush()
            elif tag in ("p", "li") or re.fullmatch(r"h[1-6]", tag):
                if self.table is None:
                    self._flush()
            elif tag in ("td", "th"):
                self.cell = None
            elif tag == "table" and self.table is not None:
                rows = [["".join(c).strip() for c in r] for r in self.table if r]
                if rows:
                    self.blocks.append(("table", rows))
                self.table, self.row, self.cell = None, None, None

        def handle_data(self, data):
            if self.skip:
                return
            data = re.sub(r"[ \t\r\n]+", " ", data) if data != "\n" else data
            if self.cell is not None:
                self.cell.append(data)
                return
            if self.table is not None:
                return
            if not data.strip() and data != "\n":
                if self.cur:
                    self.cur[2].append((data, self.fmt["b"] > 0, self.fmt["i"] > 0, self.fmt["u"] > 0))
                return
            if self.cur is None:
                self._start("Normal")
            self.cur[2].append((data, self.fmt["b"] > 0, self.fmt["i"] > 0, self.fmt["u"] > 0))
            if len(self.blocks) > MAX_BLOCKS:
                raise Refused("too many paragraphs")

    p = P()
    p.feed(html_text)
    p.close()
    p._flush()
    return p.blocks


_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
_STYLES = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles %s><w:style w:type="paragraph" w:default="1" '
           'w:styleId="Normal"><w:name w:val="Normal"/></w:style>%s<w:style w:type="paragraph" w:styleId="ListParagraph">'
           '<w:name w:val="List Paragraph"/><w:basedOn w:val="Normal"/></w:style><w:style w:type="table" '
           'w:styleId="TableGrid"><w:name w:val="Table Grid"/><w:tblPr><w:tblBorders>%s</w:tblBorders></w:tblPr></w:style>'
           '</w:styles>') % (_W, "".join(
               '<w:style w:type="paragraph" w:styleId="Heading%d"><w:name w:val="heading %d"/><w:basedOn w:val="Normal"/>'
               '<w:pPr><w:outlineLvl w:val="%d"/></w:pPr><w:rPr><w:b/><w:sz w:val="%d"/></w:rPr></w:style>'
               % (n, n, n - 1, max(22, 40 - 4 * n)) for n in range(1, 7)),
               "".join('<w:%s w:val="single" w:sz="4" w:space="0" w:color="808080"/>' % s
                       for s in ("top", "left", "bottom", "right", "insideH", "insideV")))


def _run(text, b, i, u):
    text = clean_text(text.encode("utf-8", "replace")) if text != "\n" else text
    rpr = "".join(x for x, on in (("<w:b/>", b), ("<w:i/>", i), ('<w:u w:val="single"/>', u)) if on)
    parts = text.split("\n")
    out = []
    for k, part in enumerate(parts):
        if k:
            out.append("<w:r><w:br/></w:r>")
        if part:
            out.append('<w:r>%s<w:t xml:space="preserve">%s</w:t></w:r>' % ("<w:rPr>%s</w:rPr>" % rpr if rpr else "", _xml(part)))
    return "".join(out)


def docx_rich_bytes(blocks, pictures):
    """a .docx written here from plain values: blocks from _word_blocks, pictures {path: (w, h, png bytes)}"""
    body, rels, media, n = [], [_REL % ("rId1", "styles", "styles.xml")], [], 1
    for blk in blocks:
        if blk[0] == "p":
            _, style, runs = blk
            body.append('<w:p><w:pPr><w:pStyle w:val="%s"/></w:pPr>%s</w:p>' % (style, "".join(_run(*r) for r in runs)))
        elif blk[0] == "table":
            rows = blk[1]
            cols = max(len(r) for r in rows)
            trs = "".join("<w:tr>%s</w:tr>" % "".join(
                '<w:tc><w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p></w:tc>'
                % _xml(clean_text((r[c] if c < len(r) else "").encode("utf-8", "replace"))) for c in range(cols)) for r in rows)
            body.append('<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/><w:tblW w:w="0" w:type="auto"/></w:tblPr>'
                        '<w:tblGrid>%s</w:tblGrid>%s</w:tbl><w:p/>' % ("<w:gridCol/>" * cols, trs))
        elif blk[0] == "img" and blk[1] in pictures and len(media) < MAX_PICTURES:
            w, h, data = pictures[blk[1]]
            n += 1
            rid = "rId%d" % n
            media.append(("word/media/image%d.png" % n, data))
            rels.append(_REL % (rid, "image", "media/image%d.png" % n))
            k = min(1.0, 5486400 / (w * 9525))
            cx, cy = int(w * 9525 * k), int(h * 9525 * k)
            body.append(
                '<w:p><w:r><w:drawing><wp:inline><wp:extent cx="%d" cy="%d"/><wp:docPr id="%d" name="Picture %d"/>'
                '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData '
                'uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic '
                'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="%d" '
                'name="image%d.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="%s"/><a:stretch><a:fillRect/>'
                '</a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm>'
                '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic>'
                '</wp:inline></w:drawing></w:r></w:p>' % (cx, cy, n, n, n, n, rid, cx, cy))
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document %s xmlns:r="http://schemas.openxmlformats.org/'
           'officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/'
           'wordprocessingDrawing"><w:body>%s</w:body></w:document>' % (_W, "".join(body)))
    ct = (_CT % (_OV % ("/word/document.xml", "wordprocessingml.document.main") + _OV % ("/word/styles.xml",
          "wordprocessingml.styles"))).replace('<Default Extension="xml"',
                                               '<Default Extension="png" ContentType="image/png"/><Default Extension="xml"')
    return _zip([("[Content_Types].xml", ct), ("_rels/.rels", _RELS % (_REL % ("rId1", "officeDocument", "word/document.xml"))),
                 ("word/document.xml", doc), ("word/styles.xml", _STYLES),
                 ("word/_rels/document.xml.rels", _RELS % "".join(rels))] + media)


def _word_rich(src, kind, work):
    """(docx bytes) of a Word-like document from outside, with its structure, or None to fall back to plain text"""
    argv = ["soffice", "--headless", "--norestore", "--nolockcheck", "--nodefault", "-env:UserInstallation=file:///tmp/lo",
            "--infilter=" + OFFICE_FILTER[kind], "--convert-to", WORD_HTML, "--outdir", "/work/out", "/work/in/f"]
    _sandboxed(argv, src, work, OFFICE_SECONDS, OFFICE_MEM)
    names = os.listdir(work)
    if "f.html" not in names or os.path.getsize(os.path.join(work, "f.html")) > MAX_TEXT * 2:
        return None
    with open(os.path.join(work, "f.html"), "rb") as f:
        html_text = f.read().decode("utf-8", "replace")
    pics, files = {}, [n for n in names if _IMG_NAME.fullmatch(n)][:MAX_PICTURES]
    for name in files:
        d = os.path.join(work, "pic-" + name)
        os.mkdir(d, 0o700)
        try:
            r = disarm(os.path.join(work, name), d, name=name)
            with open(r["path"], "rb") as f:
                data = f.read()
            w, h = struct.unpack(">II", data[16:24])
            pics[name] = (os.path.join(work, name), (w, h, data))
        except Refused:
            pass                                 # a picture that cannot be rebuilt is left out
    blocks = _word_blocks(html_text, {k: v[0] for k, v in pics.items()})
    return docx_rich_bytes(blocks, {v[0]: v[1] for v in pics.values()})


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


def origin(path, home=None):
    """where a file from outside came from, in words for the viewer's banner (empty for a file of this PC)"""
    home = os.path.realpath(home or os.path.expanduser("~"))
    r = os.path.realpath(path)
    for x in ORIGIN_XATTRS:
        try:
            v = os.getxattr(r, x).decode("utf-8", "replace")
            if v:
                from urllib.parse import urlsplit
                host = urlsplit(v).hostname or ""
                return "downloaded from " + clean_text(host.encode())[:120] if host else "marked as downloaded"
        except (OSError, AttributeError):
            pass
    if r.startswith(os.path.join(home, ".local/share/zenos/msg") + os.sep):
        return "received in a message"
    if any(r.startswith(x + os.sep) for x in OUTSIDE_ROOTS):
        return "on a removable drive"
    if any(r.startswith(os.path.join(home, d) + os.sep) for d in OUTSIDE_DIRS):
        return "in Downloads"
    return ""


def decide(path, home=None):
    """the one decision for every file the ZENOS Viewer is asked to open: (how, why).
    how: image, pdf, audio, video, text (shown in the viewer), edit (a file of this PC that belongs to the office
    editors), or refuse. A file from outside is shown only as a copy rebuilt in the sandbox (disarm, disarm_text),
    and only when check() accepts it; a file of this PC is shown as it is."""
    outside = from_outside(path, home)
    n = os.path.basename(path).lower()
    try:
        kind = sniff_file(path)
    except OSError:
        return "refuse", "the file cannot be read"
    if kind == "mixed":
        return "refuse", "the file is two formats at once"
    if kind is None:
        if n.endswith(TEXT_EXT):
            return "text", "plain text" + (" (characters only, without controls)" if outside else "")
        return "refuse", ("not a kind of file ZENOS can rebuild, so it is not opened" if outside
                          else "not a picture, document, sound, video or text file")
    if outside:
        try:
            kind = check(path, name=n)
        except Refused as e:
            if kind == "zip" and "archive" in str(e):
                return "archive", "an archive from outside: each file in it is rebuilt on its own"
            return "refuse", str(e)
        how = ("image" if kind in IMAGE_KINDS else "audio" if kind in AUDIO_KINDS else
               "video" if kind in VIDEO_KINDS else "pdf")
        return how, "a copy ZENOS rebuilt from the file's pixels, samples and text; the original was not opened"
    if kind in ("zip", "ole", "rtf"):
        return "edit", "a document of this PC"
    how = ("image" if kind in IMAGE_KINDS else "audio" if kind in AUDIO_KINDS else
           "video" if kind in VIDEO_KINDS else "pdf")
    return how, "a file of this PC, opened as it is"


def reason(why):
    """the kind of a refusal, for the viewer to say in each language: {"code", "a", "b"}"""
    m = re.search(r"says it is (\S+) but its bytes are (\S+)", why or "")
    if m:
        return {"code": "disguise", "a": m.group(1).upper(), "b": m.group(2).upper()}
    for pat, code in (("two formats", "mixed"), ("decoders read this picture differently", "disagree"), ("archive", "archive"), ("too large|too long|too many", "toolarge"),
                      ("named .doc", "oldoffice"), ("not a kind of file ZENOS can rebuild|not an image, PDF", "unknown"),
                      ("not a picture, document", "local")):
        if re.search(pat, why or ""):
            return {"code": code}
    return {"code": "failed"}


def wants_disarm(path, home=None):
    """a file the desktop apps must show only through a disarmed copy"""
    try:
        return from_outside(path, home) and (sniff_file(path) is not None
                                              or os.path.basename(path).lower().endswith(sum(EXT.values(), VIEWABLE)))
    except OSError:
        return False


def cached(path, cache_dir):
    """(bytes, mime) of the disarmed copy of path (see cached_path). Raises Refused."""
    c, mime = cached_path(path, cache_dir)
    with open(c, "rb") as f:
        return f.read(), mime


def cached_path(path, cache_dir):
    """(path, mime) of the disarmed copy of path, kept in cache_dir under a key of the file's identity (real path,
    size, modification time), so a changed file is disarmed again. Raises Refused."""
    import hashlib
    st = os.stat(path)
    key = hashlib.sha256(("%s|%d|%d" % (os.path.realpath(path), st.st_size, st.st_mtime_ns)).encode()).hexdigest()[:32]
    os.makedirs(cache_dir, mode=0o700, exist_ok=True)
    for mime, ext in OUT_EXT.items():
        c = os.path.join(cache_dir, key + ext)
        if os.path.exists(c):
            return c, mime
    if os.path.basename(path).lower().endswith(TEXT_EXT) and sniff_file(path) is None:
        c = os.path.join(cache_dir, key + ".txt")
        if not os.path.exists(c):
            with tempfile.TemporaryDirectory(dir=cache_dir) as d:
                os.replace(disarm_text(path, d, name=os.path.basename(path))["path"], c)
        return c, "text/plain; charset=utf-8"
    with tempfile.TemporaryDirectory(dir=cache_dir) as d:
        r = disarm(path, d, name=os.path.basename(path))
        c = os.path.join(cache_dir, key + OUT_EXT[r["mime"]])
        os.replace(r["path"], c)
        if r.get("text"):
            os.replace(r["text"], os.path.join(cache_dir, key + ".text"))
    return c, r["mime"]


def cached_text(path, cache_dir):
    """the plain text that came out with a disarmed PDF or document (after cached_path), or "" """
    import hashlib
    st = os.stat(path)
    key = hashlib.sha256(("%s|%d|%d" % (os.path.realpath(path), st.st_size, st.st_mtime_ns)).encode()).hexdigest()[:32]
    try:
        with open(os.path.join(cache_dir, key + ".text"), encoding="utf-8") as f:
            return f.read(MAX_TEXT)
    except OSError:
        return ""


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
