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
        self.assertEqual(zdisarm.sniff(b"<svg xmlns='http://www.w3.org/2000/svg'/>"), "svg")
        self.assertEqual(zdisarm.sniff(b"\0\0\0\x1cftypavif\0\0\0\0"), "avif")
        self.assertIsNone(zdisarm.sniff(b"8BPS\0\x01" + bytes(20)))                  # Photoshop: not rebuilt
        self.assertEqual(zdisarm.sniff(b"RIFF\0\0\0\0WAVEfmt "), "wav")
        self.assertEqual(zdisarm.sniff(b"FORM\0\0\0\0AIFFCOMM"), "aiff")
        self.assertEqual(zdisarm.sniff(b"fLaC\0\0\0\x22"), "flac")
        self.assertEqual(zdisarm.sniff(b"OggS\0\x02" + bytes(20)), "ogg")
        self.assertEqual(zdisarm.sniff(b"\0\0\0\x20ftypM4A \0\0\0\0"), "m4a")
        self.assertEqual(zdisarm.sniff(b"ID3\x04\0\0" + bytes(20)), "mp3")
        self.assertEqual(zdisarm.sniff(b"\xff\xfb\x90\x64" + bytes(20)), "mp3")
        self.assertEqual(zdisarm.sniff(b"\xff\xf1\x50\x80" + bytes(20)), "aac")
        self.assertEqual(zdisarm.sniff(b"\0\0\0\x20ftypisom\0\0\0\0"), "mp4")
        self.assertEqual(zdisarm.sniff(b"\0\0\0\x14ftypqt  \0\0\0\0"), "mp4")
        self.assertEqual(zdisarm.sniff(b"\x1a\x45\xdf\xa3" + bytes(20)), "mkv")
        self.assertEqual(zdisarm.sniff(b"RIFF\0\0\0\0AVI LIST"), "avi")

    def test_an_audio_file_must_be_what_it_says(self):
        with tempfile.NamedTemporaryFile(suffix=".mp3") as f:
            f.write(zdisarm.pdf_bytes([(2, 2, bytes(12))])); f.flush()
            with self.assertRaisesRegex(zdisarm.Refused, "says it is mp3 but its bytes are pdf"):
                zdisarm.check(f.name, mime="audio/mpeg", name="song.mp3")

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
        with tempfile.NamedTemporaryFile(suffix=".psd") as f:
            f.write(b"8BPS\0\x01" + bytes(40)); f.flush()
            with self.assertRaisesRegex(zdisarm.Refused, "not an image, PDF, audio or video"):
                zdisarm.check(f.name, name="x.psd")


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
            p = os.path.join(dl, "photo.heic")
            with open(p, "wb") as f:
                f.write(b"\0\0\0\x18ftypheic\0\0\0\0mif1heic" + bytes(40))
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

    def test_svg_and_avif_become_pngs_zenos_wrote(self):
        svg = os.path.join(self.tmp, "a.svg")
        with open(svg, "w") as f:
            f.write('<svg xmlns="http://www.w3.org/2000/svg" width="120" height="80"><rect width="120" height="80" fill="#36c"/>'
                    '<script>alert(1)</script></svg>')
        r = zdisarm.disarm(svg, self.tmp, name="a.svg")
        with open(r["path"], "rb") as f:
            b = f.read()
        self.assertEqual((r["mime"], struct.unpack(">II", b[16:24])), ("image/png", (120, 80)))
        self.assertNotIn(b"script", b)
        av = os.path.join(self.tmp, "a.avif")
        if subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=160x120", "-frames:v", "1",
                           "-c:v", "libaom-av1", "-still-picture", "1", av]).returncode == 0:
            self.assertEqual(zdisarm.disarm(av, self.tmp, name="a.avif")["mime"], "image/png")

    def test_two_decoders_must_agree(self):
        px = bytes(range(256)) * 3 * 64
        a = (64, 64, px[:64 * 64 * 3])
        self.assertTrue(zdisarm.agree(a, a))
        near = (64, 64, bytes(min(255, x + 2) for x in a[2]))
        self.assertTrue(zdisarm.agree(a, near))                       # a few levels apart, as JPEG decoders may be
        other = (64, 64, bytes(255 - x for x in a[2]))
        self.assertFalse(zdisarm.agree(a, other))                     # two different pictures
        self.assertFalse(zdisarm.agree(a, (64, 32, a[2][:64 * 32 * 3])))   # another shape

    def test_pictures_with_see_through_parts_still_agree(self):
        for ext in ("png", "gif", "webp"):
            p = os.path.join(self.tmp, "a." + ext)
            subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=80x60", "-vf", "format=rgba,"
                            "geq=r='r(X,Y)':g='g(X,Y)':b='b(X,Y)':a='if(lt(X,40),0,255)'", "-frames:v", "1", p], check=True)
            self.assertEqual(zdisarm.disarm(p, self.tmp, name="a." + ext)["mime"], "image/png", ext)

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


@unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg is not installed")
class Audio(unittest.TestCase):
    """music and voice: only samples cross the wall, and the WAV that comes back is one ZENOS wrote"""
    def setUp(self):
        p = mock.patch.object(zsandbox, "run", direct_run)
        p.start(); self.addCleanup(p.stop)
        self.tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.tmp)

    def make(self, ext, extra=()):
        p = os.path.join(self.tmp, "s." + ext)
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "sine=frequency=440:duration=1:sample_rate=44100",
                        *extra, p], check=True)
        return p

    def test_every_audio_kind_becomes_a_wav_zenos_wrote(self):
        for ext in ("mp3", "m4a", "wav", "flac", "ogg", "aiff", "aac", "opus"):
            p = self.make(ext, ("-metadata", "title=TAG-THAT-MUST-GO"))
            r = zdisarm.disarm(p, self.tmp, name="s." + ext)
            with open(r["path"], "rb") as f:
                b = f.read()
            self.assertEqual(r["mime"], "audio/wav", ext)
            self.assertEqual(b[:4] + b[8:16], b"RIFFWAVEfmt ", ext)
            self.assertEqual(struct.unpack("<HI", b[22:28]), (2, 48000), ext)
            n = struct.unpack("<I", b[40:44])[0]
            self.assertEqual(len(b), 44 + n, ext)                         # nothing after the samples
            self.assertGreater(n, 48000 * 4 * 0.9, ext)                   # about one second
            self.assertNotIn(b"TAG-THAT-MUST-GO", b, ext)

    def test_the_wall_for_samples(self):
        pcm = os.path.join(self.tmp, "a.pcm")
        for size, ok in ((0, False), (3, False), (4, True), (zdisarm.MAX_PCM + 4, False)):
            with open(pcm, "wb") as f:
                f.truncate(size)
            if ok:
                self.assertEqual(zdisarm.check_pcm(pcm), size)
            else:
                with self.assertRaises(zdisarm.Refused):
                    zdisarm.check_pcm(pcm)

    def test_the_decoder_is_held_to_the_format_found(self):
        argv = zdisarm._audio_argv("m4a")
        self.assertEqual(argv[argv.index("-f") + 1], "mov")
        self.assertEqual(argv[-3:], ["-f", "s16le", "/work/out/a.pcm"])

    def test_an_outside_song_is_wanted_and_cached_as_wav(self):
        home = os.path.join(self.tmp, "h"); os.makedirs(os.path.join(home, "Downloads"))
        p = os.path.join(home, "Downloads", "song.mp3")
        shutil.copy(self.make("mp3"), p)
        self.assertTrue(zdisarm.wants_disarm(p, home))
        b, m = zdisarm.cached(p, os.path.join(self.tmp, "c"))
        self.assertEqual((m, b[:4]), ("audio/wav", b"RIFF"))


def direct_popen(argv, inputs=None, out_dir=None, timeout=None, mem=None, stderr=None, vm=False):
    a = [x.replace("/work/in/f", inputs["f"]) for x in argv]
    return subprocess.Popen(a, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


@unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg is not installed")
class Video(unittest.TestCase):
    """video: frames cross the wall as bare RGB of a size fixed beforehand, and ZENOS's own encoder writes the copy"""
    def setUp(self):
        for name, fn in (("run", direct_run), ("popen", direct_popen)):
            p = mock.patch.object(zsandbox, name, fn)
            p.start(); self.addCleanup(p.stop)
        self.tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.tmp)

    def make(self, ext, size="320x180", sound=True):
        p = os.path.join(self.tmp, "v." + ext)
        a = ["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=%s:rate=25:duration=2" % size]
        if sound:
            a += ["-f", "lavfi", "-i", "sine=frequency=440:duration=2", "-shortest"]
        subprocess.run(a + ["-metadata", "title=TAG-THAT-MUST-GO", p], check=True)
        return p

    def probe(self, p):
        out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "stream=codec_type,width,height",
                              "-of", "csv=p=0", p], capture_output=True, text=True).stdout
        return out.split()

    def test_every_video_kind_becomes_an_mp4_zenos_wrote(self):
        for ext in ("mp4", "mov", "webm", "mkv", "avi"):
            r = zdisarm.disarm(self.make(ext), self.tmp, name="v." + ext)
            self.assertEqual(r["mime"], "video/mp4", ext)
            self.assertAlmostEqual(r["seconds"], 2, delta=0.2)
            s = self.probe(r["path"])
            self.assertIn("video,320,180", s, ext)
            self.assertIn("audio", s, ext)
            with open(r["path"], "rb") as f:
                self.assertNotIn(b"TAG-THAT-MUST-GO", f.read(), ext)

    def test_big_pictures_are_brought_down_and_kept_in_shape(self):
        r = zdisarm.disarm(self.make("mp4", "1920x1080", sound=False), self.tmp, name="v.mp4")
        self.assertEqual(self.probe(r["path"]), ["video,1280,720"])

    def test_an_mp4_with_sound_only_is_audio(self):
        p = os.path.join(self.tmp, "a.mp4")
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "sine=duration=1", "-f", "mp4", p], check=True)
        self.assertEqual(zdisarm.disarm(p, self.tmp, name="a.mp4")["mime"], "audio/wav")

    def test_the_decoder_is_held_to_the_format_found_and_the_size(self):
        argv = zdisarm._video_frames_argv("mkv", 320, 180)
        self.assertEqual(argv[argv.index("-f") + 1], "matroska")
        self.assertIn("scale=320:180", argv[argv.index("-vf") + 1])
        self.assertEqual(argv[-3:], ["-f", "rawvideo", "pipe:1"])
        enc = zdisarm._encoder_argv(320, 180, None, "/x.mp4")
        self.assertEqual(enc[enc.index("-i") + 1], "pipe:0")             # the encoder never sees the file itself


class TextLayer(unittest.TestCase):
    """the character boxes from the sandbox are checked here and become an invisible text layer"""
    def test_layout_is_checked_and_grouped(self):
        with tempfile.NamedTemporaryFile("wb", suffix=".tsv", delete=False) as f:
            f.write(b"100.00 50.00\n10.00 10.00 15.00 20.00 41\n15.00 10.00 20.00 20.00 42\n0.00 0.00 0.00 0.00 a\n"
                    b"10.00 30.00 15.00 40.00 202e\n10.00 30.00 15.00 40.00 43\nrm -rf /\n1.0 2 3 4 zz\n")
        self.addCleanup(os.unlink, f.name)
        lines = zdisarm._layout(f.name, 200.0)                # the new page is twice as wide
        self.assertEqual([l[4] for l in lines], [[0x41, 0x42], [0x43]])
        self.assertEqual(lines[0][:4], (20.0, 20.0, 40.0, 40.0))

    def test_pdf_with_text_has_no_font_program(self):
        b = zdisarm.pdf_bytes([(20, 10, bytes(600))], layouts=[[(1.0, 1.0, 9.0, 5.0, [0x3042, 0x41])]])
        self.assertIn(b"<30420041> Tj", b)
        self.assertIn(b"3 Tr", b)
        self.assertNotIn(b"/FontFile", b)
        self.assertIn(b"/ToUnicode", b)


class OfficeWithoutTheSandbox(unittest.TestCase):
    """the steps around LibreOffice: telling the document kinds apart, and what ZENOS writes"""
    def zipped(self, parts):
        import zipfile
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            for n, body in parts:
                z.writestr(n, body)
        f = tempfile.NamedTemporaryFile(delete=False); f.write(b.getvalue()); f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_kinds(self):
        ct = ("[Content_Types].xml", "<Types/>")
        self.assertEqual(zdisarm.check(self.zipped([ct, ("word/document.xml", "x")]), name="a.docx"), "docx")
        self.assertEqual(zdisarm.check(self.zipped([ct, ("xl/workbook.xml", "x")]), name="a.xlsx"), "xlsx")
        self.assertEqual(zdisarm.check(self.zipped([ct, ("ppt/presentation.xml", "x")])), "pptx")
        self.assertEqual(zdisarm.check(self.zipped([("mimetype", "application/vnd.oasis.opendocument.text")])), "odt")
        with self.assertRaisesRegex(zdisarm.Refused, "archive"):
            zdisarm.check(self.zipped([("readme.txt", "hi")]), name="a.zip")
        with self.assertRaisesRegex(zdisarm.Refused, "says it is docx but its bytes are xlsx"):
            zdisarm.check(self.zipped([ct, ("xl/workbook.xml", "x")]), name="a.docx")
        ole = self.zipped([])
        with open(ole, "wb") as f:
            f.write(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600))
        self.assertEqual(zdisarm.check(ole, name="old.xls"), "xls")
        with self.assertRaisesRegex(zdisarm.Refused, "named .doc, .xls or .ppt"):
            zdisarm.check(ole, name="old.bin")

    def test_text_has_no_controls_or_direction_overrides(self):
        self.assertEqual(zdisarm.clean_text("a\u202eb\x00c\r\nd".encode()), "abc\nd")

    def test_what_zenos_writes_for_the_editors(self):
        import zipfile
        z = zipfile.ZipFile(io.BytesIO(zdisarm.docx_bytes(["one", "<two> & three"])))
        self.assertEqual(sorted(z.namelist()), ["[Content_Types].xml", "_rels/.rels", "word/document.xml"])
        self.assertIn("&lt;two&gt; &amp; three", z.read("word/document.xml").decode())
        z = zipfile.ZipFile(io.BytesIO(zdisarm.xlsx_bytes([("S", [["1", "=CMD()"], ["x", ""]])])))
        s = z.read("xl/worksheets/sheet1.xml").decode()
        self.assertIn('<c r="A1"><v>1</v></c>', s)
        self.assertIn("=CMD()</t>", s)                  # a formula from outside stays text
        self.assertNotIn("<f>", s)
        self.assertFalse(any(n.endswith((".bin", ".vba")) or "media" in n for n in z.namelist()))


@unittest.skipUnless(sandbox_works() and shutil.which("soffice"), "bubblewrap and LibreOffice are needed")
class OfficeInTheSandbox(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        with open(os.path.join(cls.tmp, "t.txt"), "w") as f:
            f.write("ZENOS line one\nsecond line\n")
        with open(os.path.join(cls.tmp, "t.csv"), "w") as f:
            f.write("a,b\n1,2.5\n")
        for src, fmt in (("t.txt", "docx"), ("t.txt", "odt"), ("t.txt", "rtf"), ("t.csv", "xlsx"), ("t.csv", "ods"),
                         ("t.txt", "pptx"), ("t.txt", "odp")):
            subprocess.run(["soffice", "--headless", "-env:UserInstallation=file://" + cls.tmp + "/lo", "--convert-to", fmt,
                            "--outdir", cls.tmp, os.path.join(cls.tmp, src)], capture_output=True, timeout=120)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_documents_become_image_only_pdf_with_plain_text(self):
        for n in ("t.docx", "t.odt", "t.rtf", "t.xlsx"):
            r = zdisarm.disarm(os.path.join(self.tmp, n), self.tmp, name=n)
            self.assertEqual(r["mime"], "application/pdf", n)
            with open(r["path"], "rb") as f:
                b = f.read()
            self.assertNotIn(b"/FontFile", b, n)             # no font program from the document, or any other
            self.assertNotIn(b"/JavaScript", b, n)
            if shutil.which("pdftotext") and n != "t.xlsx":   # the invisible layer can be selected and copied
                out = subprocess.run(["pdftotext", r["path"], "-"], capture_output=True, text=True).stdout
                self.assertIn("ZENOS line one", out, n)
            with open(r["text"], encoding="utf-8") as f:
                self.assertIn("ZENOS line one" if n != "t.xlsx" else "2.5", f.read(), n)

    def test_word_keeps_its_structure_and_nothing_else(self):
        import zipfile
        html = os.path.join(self.tmp, "rich.html")
        with open(html, "w") as f:
            f.write('<html><body><h1>Title here</h1><p>plain <b>bold</b> <i>italic</i> <a href="https://evil.example/">link</a>'
                    '</p><ul><li>one</li><li>two</li></ul><table border="1"><tr><td>A1</td><td>B1</td></tr></table>'
                    '<script>alert(1)</script></body></html>')
        subprocess.run(["soffice", "--headless", "-env:UserInstallation=file://" + self.tmp + "/lo3", "--convert-to",
                        "docx:MS Word 2007 XML", "--outdir", self.tmp, html], capture_output=True, timeout=120)
        r = zdisarm.disarm_for_editing(os.path.join(self.tmp, "rich.docx"), self.tmp, name="rich.docx")
        self.assertTrue(r.get("structure"))
        doc = zipfile.ZipFile(r["path"]).read("word/document.xml").decode()
        for want in ('w:val="Heading1"', '"preserve">Title here', "<w:b/>", "<w:i/>", "\u2022 </w:t>", ">one<", "<w:tbl>", "A1"):
            self.assertIn(want, doc)
        self.assertNotIn("evil.example", doc)
        self.assertNotIn("alert", doc)
        self.assertNotIn("hyperlink", doc)

    def test_a_scanned_page_gets_its_text_by_ocr(self):
        if not shutil.which("tesseract"):
            self.skipTest("Tesseract is not installed")
        pic = os.path.join(self.tmp, "scan.png")
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "color=c=white:size=1240x400", "-vf",
                        "drawtext=text='ZENOS SCANNED PAGE':fontsize=72:fontcolor=black:x=60:y=150", "-frames:v", "1", pic],
                       check=True)
        scan = os.path.join(self.tmp, "scan.pdf")
        from PIL import Image
        Image.open(pic).convert("RGB").save(scan, resolution=150)          # a PDF of a picture only: no text in it
        r = zdisarm.disarm(scan, self.tmp, name="scan.pdf")
        with open(r["text"], encoding="utf-8") as f:
            self.assertIn("SCANNED", f.read().upper())
        if shutil.which("pdftotext"):
            self.assertIn("SCANNED", subprocess.run(["pdftotext", r["path"], "-"], capture_output=True, text=True).stdout.upper())

    def test_for_editing(self):
        import zipfile
        r = zdisarm.disarm_for_editing(os.path.join(self.tmp, "t.docx"), self.tmp, name="t.docx")
        self.assertIn("second line", zipfile.ZipFile(r["path"]).read("word/document.xml").decode())
        r = zdisarm.disarm_for_editing(os.path.join(self.tmp, "t.ods"), self.tmp, name="t.ods")
        self.assertIn("<v>2.5</v>", zipfile.ZipFile(r["path"]).read("xl/worksheets/sheet1.xml").decode())
        for n in ("t.pptx", "t.odp"):
            if not os.path.exists(os.path.join(self.tmp, n)):
                continue                         # this LibreOffice did not make one from text
            r = zdisarm.disarm_for_editing(os.path.join(self.tmp, n), self.tmp, name=n)
            z = zipfile.ZipFile(r["path"])
            self.assertTrue(z.read("ppt/media/image1.png").startswith(b"\x89PNG"), n)
            self.assertIn('r:embed="rId1"', z.read("ppt/slides/slide1.xml").decode(), n)
            self.assertFalse([x for x in z.namelist() if x.endswith((".bin", ".vba", ".emf", ".wmf"))], n)


@unittest.skipUnless(shutil.which("runsc") and shutil.which("ffmpeg"), "gVisor (runsc) and ffmpeg are needed")
class UnderGvisor(unittest.TestCase):
    """files from outside are read under gVisor's own kernel when runsc is installed"""
    def test_the_decoder_runs_under_gvisor_and_sees_nothing_of_the_person(self):
        r = zsandbox.run(["/bin/sh", "-c", "uname -v; ls /; ls /home 2>&1; cat /etc/zenos/* 2>&1 | head -1"],
                         timeout=60, vm=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        top = r.stdout.split()
        self.assertNotIn("home", top)
        self.assertNotIn("root", top)
        self.assertNotIn(os.uname().version, r.stdout)          # not this PC's kernel answering

    def test_no_network_under_gvisor(self):
        r = zsandbox.run(["python3", "-I", "-c", "import socket\ntry:\n socket.create_connection(('1.1.1.1', 80), 3); print('OPEN')\n"
                          "except OSError as e: print('CLOSED')"], timeout=60, vm=True)
        self.assertIn("CLOSED", r.stdout)

    def test_real_decode_under_gvisor(self):
        tmp = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, tmp)
        p = os.path.join(tmp, "t.mp3")
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "sine=duration=1", p], check=True)
        self.assertEqual(zdisarm.disarm(p, tmp, name="t.mp3")["mime"], "audio/wav")
        v = os.path.join(tmp, "v.mp4")
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=160x90:duration=1", v], check=True)
        self.assertEqual(zdisarm.disarm(v, tmp, name="v.mp4")["mime"], "video/mp4")


class DecodersAreWhatWasInstalled(unittest.TestCase):
    def test_a_changed_decoder_is_not_run(self):
        import zverify
        with mock.patch.dict(zverify._state, {"known": {"/x/ffmpeg": "0" * 32}, "files": ["/x/ffmpeg"], "seen": {}}), \
                mock.patch.object(zverify, "_key", lambda p: (1, 2, 3, 4)), \
                mock.patch.object(zverify, "_md5", lambda p: "f" * 32), \
                mock.patch.dict(os.environ, {"ZENOS_VERIFY": "1"}):
            if os.path.isdir("/var/lib/dpkg/info"):
                with self.assertRaisesRegex(zdisarm.Refused, "changed since they were installed"):
                    zdisarm._verified()

    def test_the_real_decoders_match_their_packages(self):
        import zverify
        if not os.path.isdir("/var/lib/dpkg/info"):
            self.skipTest("not a Debian system")
        zverify.check()                       # raises if anything differs


@unittest.skipUnless(shutil.which("ffmpeg") and __import__("importlib.util").util.find_spec("PIL"),
                     "ffmpeg and Pillow decode the picture")
class CameraOrientation(unittest.TestCase):
    """a phone photo carries an orientation tag (EXIF 0x0112). Both decoders turn it upright, so they agree and the copy
    is the right way up (a real iPhone photo was refused before both did)"""
    def test_a_rotated_photo_is_shown_upright(self):
        from PIL import Image
        im = Image.new("RGB", (64, 32), (200, 30, 30))
        for x in range(32):
            for y in range(32):
                im.putpixel((x, y), (30, 30, 200))
        exif = Image.Exif(); exif[0x0112] = 6
        buf = io.BytesIO(); im.save(buf, "JPEG", quality=95, exif=exif.tobytes())
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d)
        src = os.path.join(d, "photo.jpg")
        with open(src, "wb") as f:
            f.write(buf.getvalue())
        with mock.patch.object(zsandbox, "run", direct_run):
            r = zdisarm.disarm(src, d, name="photo.jpg")
        w, h = struct.unpack(">II", open(r["path"], "rb").read()[16:24])
        self.assertEqual((w, h), (32, 64))


class ViewerDecides(unittest.TestCase):
    """ZENOS Viewer: one decision for every file; a file from outside is shown only rebuilt, or refused"""
    def setUp(self):
        self.home = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.home)
        for d in ("Downloads", "Documents"):
            os.makedirs(os.path.join(self.home, d))

    def put(self, where, name, data):
        p = os.path.join(self.home, where, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_outside(self):
        d = lambda n, b: zdisarm.decide(self.put("Downloads", n, b), self.home)[0]
        self.assertEqual(d("a.png", png()), "image")
        self.assertEqual(d("a.pdf", zdisarm.pdf_bytes([(2, 2, bytes(12))])), "pdf")
        self.assertEqual(d("cat.gif", zdisarm.pdf_bytes([(2, 2, bytes(12))])), "refuse")     # FORCEDENTRY's disguise
        self.assertEqual(d("x.psd", b"8BPS\0\x01" + bytes(40)), "refuse")
        self.assertEqual(d("run.exe", b"MZ\x90\x00"), "refuse")
        self.assertEqual(d("note.txt", "hello\u202e".encode()), "text")
        self.assertEqual(zdisarm.origin(os.path.join(self.home, "Downloads", "a.png"), self.home), "in Downloads")

    @unittest.skipUnless(shutil.which("ffmpeg") and __import__("importlib.util").util.find_spec("PIL"),
                         "ffmpeg and Pillow decode the pictures in it")
    def test_an_outside_zip_is_opened_file_by_file(self):
        import zipfile
        p = os.path.join(self.home, "Downloads", "pack.zip")
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z2:
            z2.writestr("x.txt", "x")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("dir/a.png", png())
            z.writestr("note.txt", "hello\u202e")
            z.writestr("cat.gif", zdisarm.pdf_bytes([(2, 2, bytes(12))]))          # disguised
            z.writestr("../../evil.png", png())                                     # a path out of the folder
            z.writestr("inner.zip", inner.getvalue())
        self.assertEqual(zdisarm.decide(p, self.home)[0], "archive")
        with mock.patch.object(zsandbox, "run", direct_run):
            r = zdisarm.disarm_archive(p, os.path.join(self.home, "Documents"), name="pack.zip")
        got = {e["name"]: e["ok"] for e in r["entries"]}
        self.assertEqual(got, {"a.png": True, "note.txt": True, "cat.gif": False, "evil.png": True, "inner.zip": False})
        for e in r["entries"]:
            if e["ok"]:
                self.assertTrue(os.path.realpath(e["path"]).startswith(os.path.realpath(r["path"]) + os.sep))

    def test_reasons_for_every_language(self):
        self.assertEqual(zdisarm.reason("the file says it is gif but its bytes are pdf"),
                         {"code": "disguise", "a": "GIF", "b": "PDF"})
        self.assertEqual(zdisarm.reason("the file is two formats at once")["code"], "mixed")
        self.assertEqual(zdisarm.reason("an archive (zip) from outside is not opened")["code"], "archive")
        self.assertEqual(zdisarm.reason("the decoder did not finish in time")["code"], "failed")

    def test_this_pc(self):
        d = lambda n, b: zdisarm.decide(self.put("Documents", n, b), self.home)
        self.assertEqual(d("a.png", png())[0], "image")
        self.assertIn("as it is", d("a.png", png())[1])
        self.assertEqual(d("x.bin", b"\x00\x01"), ("refuse", "not a picture, document, sound, video or text file"))

    def test_outside_text_is_cleaned(self):
        p = self.put("Downloads", "n.txt", "ab\u202ecd\x00".encode())
        c, mime = zdisarm.cached_path(p, os.path.join(self.home, "c"))
        with open(c, encoding="utf-8") as f:
            self.assertEqual(f.read(), "abcd")
        self.assertTrue(mime.startswith("text/plain"))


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
