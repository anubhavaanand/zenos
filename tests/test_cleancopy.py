"""ZENOS Clean Copy for servers (system/sbin/zenos_cleancopy.py): the token is required, a disguised or unknown file is
refused with nothing passed on, a text file comes back cleaned, a picture comes back as a PNG ZENOS wrote, a ZIP comes
back as a new ZIP of rebuilt files with a list of what was left out, and nothing of the upload is left behind."""
import http.client, io, json, os, shutil, sys, tempfile, threading, time, unittest, zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../system/lib"))
sys.path.insert(0, os.path.join(HERE, "../system/sbin"))
sys.path.insert(0, HERE)
import zdisarm                                                            # noqa: E402
import zsandbox                                                           # noqa: E402
import zenos_cleancopy                                                    # noqa: E402
from test_disarm import direct_run, png                                   # noqa: E402

TOKEN = "t" * 40
HAVE_DECODERS = bool(shutil.which("ffmpeg")) and __import__("importlib.util").util.find_spec("PIL") is not None


class CleanCopyService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = zenos_cleancopy.make_server(TOKEN, "127.0.0.1", 0, jobs=2, log=None)
        cls.port = cls.srv.server_address[1]
        cls.t = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.t.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def post(self, body, name, token=TOKEN, edit=False):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        h = {"Content-Length": str(len(body))}
        if token:
            h["Authorization"] = "Bearer " + token
        c.request("POST", "/v1/clean?name=%s%s" % (name, "&edit=1" if edit else ""), body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, dict(r.getheaders()), data

    def test_health(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("GET", "/v1/health")
        r = c.getresponse()
        self.assertEqual((r.status, json.loads(r.read())), (200, {"ok": True}))
        c.close()

    def test_the_token_is_required(self):
        self.assertEqual(self.post(b"hello", "a.txt", token=None)[0], 401)
        self.assertEqual(self.post(b"hello", "a.txt", token="x" * 40)[0], 401)

    def test_a_disguised_file_is_refused_and_nothing_passes(self):
        st, h, data = self.post(zdisarm.pdf_bytes([(2, 2, bytes(12))]), "cat.gif")
        self.assertEqual(st, 422)
        j = json.loads(data)
        self.assertEqual((j["ok"], j["code"]), (False, "disguise"))

    def test_an_unknown_kind_is_refused(self):
        st, h, data = self.post(b"MZ\x90\x00" + bytes(64), "run.exe")
        self.assertEqual(st, 422)

    def test_text_comes_back_without_controls(self):
        st, h, data = self.post("hello‮world\x07".encode(), "note.txt")
        self.assertEqual(st, 200)
        self.assertTrue(h["Content-Type"].startswith("text/plain"))
        self.assertEqual(data.decode(), "helloworld")

    def test_the_name_in_the_answer_is_safe(self):
        self.assertEqual(zenos_cleancopy.safe_name("../../etc/pass‮wd.txt"), "passwd.txt")
        self.assertEqual(zenos_cleancopy.safe_name(""), "file")

    def test_nothing_is_left_behind(self):
        before = set(os.listdir(tempfile.gettempdir()))
        self.post(b"hello", "a.txt")
        self.post(zdisarm.pdf_bytes([(2, 2, bytes(12))]), "cat.gif")
        for _ in range(40):                       # the folder is removed just after the answer is sent
            after = {d for d in os.listdir(tempfile.gettempdir()) if d.startswith("zcleancopy-")}
            if not after - before:
                break
            time.sleep(0.05)
        self.assertFalse(after - before)

    @unittest.skipUnless(HAVE_DECODERS, "ffmpeg and Pillow decode the picture")
    def test_a_picture_comes_back_as_a_png_zenos_wrote(self):
        with mock.patch.object(zsandbox, "run", direct_run):
            st, h, data = self.post(png(b"TRAILING-DATA"), "a.png")
        self.assertEqual(st, 200)
        self.assertEqual(h["Content-Type"], "image/png")
        self.assertEqual(h["X-Clean-Copy-Kind"], "png")
        self.assertTrue(data.startswith(b"\x89PNG"))
        self.assertNotIn(b"TRAILING-DATA", data)

    @unittest.skipUnless(HAVE_DECODERS, "ffmpeg and Pillow decode the pictures in it")
    def test_a_zip_comes_back_rebuilt_with_a_list_of_what_was_left_out(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("a.png", png())
            z.writestr("cat.gif", zdisarm.pdf_bytes([(2, 2, bytes(12))]))
        with mock.patch.object(zsandbox, "run", direct_run):
            st, h, data = self.post(buf.getvalue(), "pack.zip")
        self.assertEqual(st, 200)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            left = json.loads(z.read("clean-copy.json"))["left_out"]
        self.assertTrue(any(n.endswith(".png") for n in names))
        self.assertEqual([e["name"] for e in left], ["cat.gif"])

    def test_a_word_file_is_rebuilt_as_a_document_not_unpacked_as_a_zip(self):
        doc = os.path.join(tempfile.mkdtemp(prefix="zcc-test-"), "a.docx")
        pack = os.path.join(os.path.dirname(doc), "a.zip")
        with open(doc, "wb") as f:
            f.write(zdisarm.docx_bytes(["hello"]))
        with zipfile.ZipFile(pack, "w") as z:
            z.writestr("a.png", b"x")
        try:
            self.assertTrue(zenos_cleancopy._is_document(doc))
            self.assertFalse(zenos_cleancopy._is_document(pack))
            seen = []
            fake = lambda src, out_dir, name=None: seen.append(src) or {"path": os.path.join(out_dir, "a.pdf")}
            with mock.patch.object(zdisarm, "disarm", fake), \
                    mock.patch.object(zenos_cleancopy, "_clean_zip", side_effect=AssertionError("unpacked")):
                r = zenos_cleancopy.clean(doc, os.path.dirname(doc), "a.docx")
            self.assertEqual((seen, r["name"]), ([doc], "a.pdf"))
        finally:
            shutil.rmtree(os.path.dirname(doc))


if __name__ == "__main__":
    unittest.main()
