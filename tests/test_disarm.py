"""Disarm (docs/DISARM.md): the real format comes from the bytes; a disguised or two-format file is refused before any
decoder sees it; only bare pixels cross the sandbox wall and are checked against hard limits; the copy shown is one
ZENOS wrote; files from outside (downloads, removable drives, received attachments, browser-marked files, cloud
storage) reach the desktop apps only that way. The decode itself needs bubblewrap and ffmpeg (skipped without)."""
import io, os, shutil, struct, subprocess, sys, tempfile, unittest, urllib.request, zlib
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../system/lib"))
sys.path.insert(0, os.path.join(HERE, "../core/bin"))
import zdisarm                                                            # noqa: E402
import zsandbox                                                           # noqa: E402


def png(tail=b""):
    return zdisarm.png_bytes(3, 2, bytes([40, 80, 120]) * 6) + tail


def direct_run(argv, inputs=None, out_dir=None, timeout=None, mem=None, **kw):
    """the sandbox's job without the sandbox: map /work and run (only for tests of what happens around it)"""
    a = [x.replace("/work/in/f", inputs["f"]).replace("/work/out", out_dir) for x in argv]
    return subprocess.run(a, capture_output=True, text=True, timeout=timeout)


def sandbox_works():
    if not (shutil.which("bwrap") and shutil.which("ffmpeg")):
        return False
    try:
        return zsandbox.run(["true"], timeout=20).returncode == 0
    except Exception:
        return False


class Formats(unittest.TestCase):
    def test_the_bytes_decide(self):
        self.assertEqual(zdisarm.sniff(png()), "png")
        self.assertEqual(zdisarm.sniff(b"\xff\xd8\xff\xe0" + bytes(20)), "jpeg")
        self.assertEqual(zdisarm.sniff(b"GIF89a" + bytes(20)), "gif")
        self.assertEqual(zdisarm.sniff(b"RIFF\0\0\0\0WEBPVP8 "), "webp")
        self.assertEqual(zdisarm.sniff(b"II*\x00" + bytes(20)), "tiff")
        self.assertEqual(zdisarm.sniff(b"%PDF-1.7\n"), "pdf")
        self.assertEqual(zdisarm.sniff(b"junk before\n%PDF-1.4\n"), "pdf")       # readers accept this, so do we
        self.assertIsNone(zdisarm.sniff(b"<svg xmlns='http://www.w3.org/2000/svg'/>"))

    def test_two_formats_at_once_is_refused(self):
        self.assertEqual(zdisarm.sniff(png()[:16] + b"%PDF-1.7\n"), "mixed")
        with tempfile.NamedTemporaryFile(suffix=".png") as f:
            f.write(png()[:16] + b"%PDF-1.7\n" + bytes(40)); f.flush()
            with self.assertRaisesRegex(zdisarm.Refused, "two formats"):
                zdisarm.check(f.name)

    def test_forcedentry_disguise_is_refused(self):
        """FORCEDENTRY: a PDF named .gif, decoded by what its bytes were. Here the claim and the bytes must agree."""
        with tempfile.NamedTemporaryFile(suffix=".gif") as f:
            f.write(zdisarm.pdf_bytes([(2, 2, bytes(12))])); f.flush()
            with self.assertRaisesRegex(zdisarm.Refused, "says it is gif but its bytes are pdf"):
                zdisarm.check(f.name, mime="image/gif", name="cat.gif")
            with self.assertRaisesRegex(zdisarm.Refused, "says it is gif"):
                zdisarm.check(f.name, name="cat.gif")
            self.assertEqual(zdisarm.check(f.name, name="cat.pdf"), "pdf")

    def test_unknown_formats_are_not_passed_through(self):
        with tempfile.NamedTemporaryFile(suffix=".svg") as f:
            f.write(b"<svg/>"); f.flush()
            with self.assertRaisesRegex(zdisarm.Refused, "not an image or PDF"):
                zdisarm.check(f.name, mime="image/svg+xml", name="x.svg")


class TheWall(unittest.TestCase):
    """what comes out of the sandbox is held to hard limits before this side touches it"""
    def ppm(self, data):
        f = tempfile.NamedTemporaryFile(suffix=".ppm", delete=False)
        f.write(data); f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_plain_pixels_pass(self):
        w, h, px = zdisarm.read_ppm(self.ppm(b"P6\n4 2\n255\n" + bytes(24)))
        self.assertEqual((w, h, len(px)), (4, 2, 24))

    def test_lies_about_size_are_refused(self):
        for bad in (b"P6\n99999 2\n255\n" + bytes(10), b"P6\n4 2\n255\n" + bytes(23), b"P6\n4 2\n255\n" + bytes(25),
                    b"P6\n0 2\n255\n", b"P3\n1 1\n255\n0 0 0", b"P6\n4 2\n65535\n" + bytes(48),
                    b"P6\n8192 8192\n255\n"):
            with self.assertRaises(zdisarm.Refused, msg=bad[:20]):
                zdisarm.read_ppm(self.ppm(bad))


class WhatZenosWrites(unittest.TestCase):
    def test_png_is_only_pixels(self):
        px = bytes(range(18))
        b = zdisarm.png_bytes(3, 2, px)
        self.assertTrue(b.startswith(b"\x89PNG\r\n\x1a\n"))
        chunks, i = [], 8
        while i < len(b):
            n = struct.unpack(">I", b[i:i + 4])[0]
            tag, body, crc = b[i + 4:i + 8], b[i + 8:i + 8 + n], struct.unpack(">I", b[i + 8 + n:i + 12 + n])[0]
            self.assertEqual(zlib.crc32(tag + body) & 0xFFFFFFFF, crc)
            chunks.append(tag); i += 12 + n
            if tag == b"IDAT":
                raw = zlib.decompress(body)
        self.assertEqual(chunks, [b"IHDR", b"IDAT", b"IEND"])
        self.assertEqual(raw, b"\x00" + px[:9] + b"\x00" + px[9:])

    def test_pdf_is_only_pictures(self):
        b = zdisarm.pdf_bytes([(4, 3, bytes(36)), (3, 4, bytes(36))])
        self.assertTrue(b.startswith(b"%PDF-1.4"))
        for word in (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Font", b"/JBIG2Decode", b"/URI", b"/EmbeddedFile"):
            self.assertNotIn(word, b)
        self.assertIn(b"/Count 2", b)
        # every offset in the cross-reference table points at its object
        xref = int(b.rsplit(b"startxref\n", 1)[1].split(b"\n")[0])
        lines = b[xref:].split(b"\n")
        n = int(lines[1].split()[1])
        for k in range(1, n):
            off = int(lines[2 + k].split()[0])
            self.assertTrue(b[off:].startswith(b"%d 0 obj" % k), k)


class FromOutside(unittest.TestCase):
    def test_places(self):
        with tempfile.TemporaryDirectory() as home:
            dl = os.path.join(home, "Downloads"); os.makedirs(dl)
            docs = os.path.join(home, "Documents"); os.makedirs(docs)
            msg = os.path.join(home, ".local/share/zenos/msg/store/x/att"); os.makedirs(msg)
            for d in (dl, docs, msg):
                with open(os.path.join(d, "a.png"), "wb") as f:
                    f.write(png())
            self.assertTrue(zdisarm.from_outside(os.path.join(dl, "a.png"), home))
            self.assertTrue(zdisarm.from_outside(os.path.join(msg, "a.png"), home))
            self.assertTrue(zdisarm.from_outside("/media/usb/a.png", home))
            self.assertFalse(zdisarm.from_outside(os.path.join(docs, "a.png"), home))
            try:                                    # a browser's mark of where a file came from
                os.setxattr(os.path.join(docs, "a.png"), "user.xdg.origin.url", b"https://example.org/a.png")
                self.assertTrue(zdisarm.from_outside(os.path.join(docs, "a.png"), home))
            except OSError:
                pass                                # the file system here keeps no user xattrs

    def test_outside_viewables_that_cannot_be_disarmed_are_not_shown(self):
        with tempfile.TemporaryDirectory() as home:
            dl = os.path.join(home, "Downloads"); os.makedirs(dl)
            p = os.path.join(dl, "logo.svg")
            with open(p, "w") as f:
                f.write("<svg/>")
            self.assertTrue(zdisarm.wants_disarm(p, home))      # so it goes through the gate, which refuses it
            with self.assertRaises(zdisarm.Refused):
                zdisarm.cached(p, os.path.join(home, "cache"))


@unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg is not installed")
class AroundTheSandbox(unittest.TestCase):
    """the steps before and after the decoder, with the decoder run directly"""
    def setUp(self):
        p = mock.patch.object(zsandbox, "run", direct_run)
        p.start(); self.addCleanup(p.stop)
        self.tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.tmp)

    def make(self, ext):
        p = os.path.join(self.tmp, "t." + ext)
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=64x40", "-frames:v", "1", p],
                       check=True)
        return p

    def test_every_image_kind_becomes_a_png_zenos_wrote(self):
        for ext in ("png", "jpg", "gif", "webp", "bmp", "tiff"):
            r = zdisarm.disarm(self.make(ext), self.tmp, name="t." + ext)
            with open(r["path"], "rb") as f:
                b = f.read()
            self.assertEqual(r["mime"], "image/png", ext)
            self.assertEqual(struct.unpack(">II", b[16:24]), (64, 40), ext)

    def test_the_decoder_is_held_to_the_format_found(self):
        argv = zdisarm._image_argv("gif")
        self.assertEqual(argv[argv.index("-f") + 1], "gif")
        self.assertIn("file", argv[argv.index("-protocol_whitelist") + 1])

    def test_cache_follows_the_file(self):
        home = os.path.join(self.tmp, "h"); os.makedirs(os.path.join(home, "Downloads"))
        p = os.path.join(home, "Downloads", "a.png")
        shutil.copy(self.make("png"), p)
        b1, m1 = zdisarm.cached(p, os.path.join(self.tmp, "c"))
        self.assertEqual(m1, "image/png")
        shutil.copy(self.make("jpg"), p); os.utime(p, ns=(1, 1))
        with self.assertRaisesRegex(zdisarm.Refused, "says it is png"):     # the file changed into a JPEG named .png
            zdisarm.cached(p, os.path.join(self.tmp, "c"))


class CloudStorage(unittest.TestCase):
    """a picture from cloud storage reaches the page only disarmed, and is fetched whole (no partial original)"""
    def test_cloud_pictures_are_disarmed(self):
        import zenos_cloud as C
        seen = {}

        class Resp(io.BytesIO):
            status = 200
            headers = {"Content-Type": "image/png"}

        def fake_req(a, path, method, rng):
            seen["range"] = rng
            return None
        with mock.patch.object(C, "get", lambda i: {"id": i}), \
                mock.patch.object(C, "remote_request", fake_req), \
                mock.patch.object(C, "_open", lambda req, timeout: Resp(png(tail=b"ORIGINAL-TAIL"))), \
                mock.patch.object(zsandbox, "run", direct_run if shutil.which("ffmpeg") else zsandbox.run):
            url = C.media_url("acc", "pics/a.png")
            req = urllib.request.Request(url, headers={"Range": "bytes=0-10"})
            try:
                r = urllib.request.urlopen(req, timeout=60); body, code = r.read(), r.status
            except urllib.error.HTTPError as e:
                body, code = e.read(), e.code
        self.assertIsNone(seen["range"])
        self.assertNotIn(b"ORIGINAL-TAIL", body)
        if code == 200:
            self.assertTrue(body.startswith(b"\x89PNG"))
        else:
            self.assertEqual(code, 415)


@unittest.skipUnless(sandbox_works(), "bubblewrap (with user namespaces) and ffmpeg are needed")
class InTheSandbox(unittest.TestCase):
    def test_real_decode(self):
        tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, tmp)
        p = os.path.join(tmp, "t.jpg")
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=64x40", "-frames:v", "1", p],
                       check=True)
        r = zdisarm.disarm(p, tmp, name="t.jpg")
        self.assertEqual(r["mime"], "image/png")


if __name__ == "__main__":
    unittest.main()
