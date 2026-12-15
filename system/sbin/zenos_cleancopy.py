#!/usr/bin/env python3
"""ZENOS Clean Copy for servers: every file that arrives from outside is read only inside a sandbox, and what goes on
is a copy ZENOS rebuilt from plain values (pixels, sound samples, characters, cell values), or nothing.

The same rebuilding the ZENOS desktop uses (system/lib/zdisarm.py, docs/DISARM.md), as a small HTTPS service, so that
a server, a mail or messaging gateway, or an upload form can pass files through it before anything else reads them:
the web application, the search index, the thumbnailer, or the phones the files are delivered to.

  zenos_cleancopy.py serve --token-file F [--host 127.0.0.1 --port 8743 --cert C --key K --jobs 2]
  zenos_cleancopy.py FILE OUT_DIR [--name N] [--edit]          one file, on this machine

API (one file per request, the body is the file's bytes):
  POST /v1/clean?name=report.pdf[&edit=1]      Authorization: Bearer <token>
    200  the rebuilt copy. Content-Type is the copy's type; X-Clean-Copy-Kind is what the bytes were (png, pdf ...);
         a ZIP comes back as a new ZIP of rebuilt files with clean-copy.json listing what was left out.
    422  {"ok": false, "code": "disguise" | "mixed" | "disagree" | "unknown" | "toolarge" | "failed", "why": "..."}
         nothing is passed on: the file was refused.
    401 no or wrong token; 413 body too large; 503 busy (Retry-After).
  GET /v1/health                               {"ok": true}

The token is a long random string in a file only the service can read (create it with --new-token F). Without --cert
the service listens on 127.0.0.1 only (testing); with --cert it speaks TLS 1.3 with X25519MLKEM768 (system/lib/ztls.py).
The original bytes are written to a private temporary folder, handed to the sandbox, and removed when the answer is
sent. Nothing of a file's content is logged: one JSON line per request with its SHA-256, size, kind, result and time.
"""
import argparse, hashlib, hmac, io, json, os, re, secrets, shutil, sys, tempfile, threading, time, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib", "zenos"))
sys.path.append(os.path.join(HERE, "..", "lib"))
sys.path.append(HERE)                                             # zenos-grid keeps the libraries beside it
import zdisarm                                                    # noqa: E402

MAX_BODY = 256 * 1024 * 1024
NAME_OK = re.compile(r"[^\w .()+-]")


def safe_name(name):
    """a file name for the answer: no folders, no controls, no direction overrides, short"""
    base = os.path.basename((name or "").replace("\\", "/"))
    base = "".join(c for c in base if c.isprintable() and c not in "‪‫‬‭‮⁦⁧⁨⁩")
    base = NAME_OK.sub("_", base).strip(" .")[:120]
    return base or "file"


def clean(src, out_dir, name, edit=False):
    """rebuild one file. Returns {"path", "mime", "kind", "name"}; raises zdisarm.Refused"""
    n = safe_name(name)
    if edit:
        r = zdisarm.disarm_for_editing(src, out_dir, name=n)
    elif zdisarm.sniff_file(src) == "zip" and not _is_document(src):
        r = _clean_zip(src, out_dir, n)
    elif zdisarm.sniff_file(src) is None and n.lower().endswith(zdisarm.TEXT_EXT):
        r = zdisarm.disarm_text(src, out_dir, name=n)
        r.setdefault("mime", "text/plain; charset=utf-8")
        r.setdefault("kind", "text")
    else:
        r = zdisarm.disarm(src, out_dir, name=n)
    stem = os.path.splitext(n)[0]
    r["name"] = stem + os.path.splitext(r["path"])[1]
    return r


def _is_document(src):
    """True for a Word, Excel, PowerPoint or OpenDocument file, which is a zip inside but is rebuilt as a document"""
    try:
        return zdisarm.office_kind(src, "zip", set()) in zdisarm.WORD_KINDS + zdisarm.SHEET_KINDS + zdisarm.SLIDE_KINDS
    except zdisarm.Refused:
        return False


def _clean_zip(src, out_dir, name):
    """a ZIP: each file in it rebuilt on its own (zdisarm.disarm_archive), packed into a new ZIP written here"""
    r = zdisarm.disarm_archive(src, out_dir, name=name)
    out = os.path.join(out_dir, "clean.zip")
    left_out = []
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for e in r["entries"]:
            if e.get("ok") and e.get("path") and os.path.isfile(e["path"]):
                z.write(e["path"], arcname=os.path.relpath(e["path"], r["path"]))
            else:
                left_out.append({"name": e.get("name"), "why": e.get("why", "")})
        z.writestr("clean-copy.json", json.dumps({"left_out": left_out}, ensure_ascii=False, indent=1))
    return {"path": out, "mime": "application/zip", "kind": "zip"}


def load_token(path):
    with open(path, encoding="utf-8") as f:
        t = f.read().strip()
    if len(t) < 32:
        raise SystemExit("the token in %s is shorter than 32 characters" % path)
    return t


def make_server(token, host="127.0.0.1", port=8743, cert=None, key=None, jobs=2, log=sys.stdout):
    slots = threading.BoundedSemaphore(max(1, jobs))
    want = ("Bearer " + token).encode()

    class H(BaseHTTPRequestHandler):
        server_version = "ZENOS-CleanCopy"
        sys_version = ""

        def _json(self, code, obj, extra=None):
            body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self):
            got = (self.headers.get("Authorization") or "").encode()
            return hmac.compare_digest(got, want)

        def do_GET(self):
            if urlparse(self.path).path == "/v1/health":
                return self._json(200, {"ok": True})
            self._json(404, {"ok": False})

        def do_POST(self):
            t0 = time.monotonic()
            u = urlparse(self.path)
            if u.path != "/v1/clean":
                return self._json(404, {"ok": False})
            if not self._authorized():
                return self._json(401, {"ok": False, "why": "no or wrong token"})
            try:
                n = int(self.headers.get("Content-Length") or -1)
            except ValueError:
                n = -1
            if n <= 0:
                return self._json(411, {"ok": False, "why": "the body's length is needed"})
            if n > MAX_BODY:
                return self._json(413, {"ok": False, "code": "toolarge", "why": "the file is too large"})
            q = parse_qs(u.query)
            name = (q.get("name") or ["file"])[0]
            edit = (q.get("edit") or ["0"])[0] == "1"
            if not slots.acquire(blocking=False):
                return self._json(503, {"ok": False, "why": "busy"}, {"Retry-After": "5"})
            work = tempfile.mkdtemp(prefix="zcleancopy-")
            entry = {"t": int(time.time()), "size": n, "edit": edit}
            try:
                os.chmod(work, 0o700)
                src = os.path.join(work, "in")
                h = hashlib.sha256()
                left = n
                with open(src, "wb") as f:
                    while left:
                        b = self.rfile.read(min(left, 1 << 20))
                        if not b:
                            break
                        f.write(b)
                        h.update(b)
                        left -= len(b)
                entry["sha256"] = h.hexdigest()
                if left:
                    entry["result"] = "short"
                    return self._json(400, {"ok": False, "why": "the body ended early"})
                out = os.path.join(work, "out")
                os.mkdir(out, 0o700)
                try:
                    r = clean(src, out, name, edit)
                except (zdisarm.Refused, OSError, ValueError) as e:
                    why = str(e)
                    code = zdisarm.reason(why)["code"]
                    entry.update(result="refused", code=code)
                    return self._json(422, {"ok": False, "code": code, "why": why})
                size = os.path.getsize(r["path"])
                entry.update(result="clean", kind=r.get("kind"), out=size)
                self.send_response(200)
                self.send_header("Content-Type", r["mime"])
                self.send_header("Content-Length", str(size))
                self.send_header("Content-Disposition", "attachment; filename=\"%s\"" % r["name"])
                self.send_header("X-Clean-Copy-Kind", str(r.get("kind") or ""))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                with open(r["path"], "rb") as f:
                    shutil.copyfileobj(f, self.wfile, 1 << 20)
            finally:
                shutil.rmtree(work, ignore_errors=True)
                slots.release()
                entry["ms"] = int((time.monotonic() - t0) * 1000)
                if log:
                    print(json.dumps(entry), file=log, flush=True)

        def log_message(self, *a):
            pass

    if host not in ("127.0.0.1", "::1", "localhost") and not cert:
        raise SystemExit("without --cert the service listens on 127.0.0.1 only")
    srv = ThreadingHTTPServer((host, port), H)
    if cert:
        import ztls
        ctx = ztls.server_context(cert, key)                       # TLS 1.3 のみ、X25519MLKEM768、ECDSA P-384
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def main(argv):
    if argv[:1] == ["--new-token"] and len(argv) == 2:
        fd = os.open(argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(48) + "\n")
        print("token written to", argv[1])
        return 0
    if argv[:1] == ["serve"]:
        p = argparse.ArgumentParser(prog="zenos_cleancopy.py serve")
        p.add_argument("--token-file", required=True)
        p.add_argument("--host", default="127.0.0.1")
        p.add_argument("--port", type=int, default=8743)
        p.add_argument("--cert")
        p.add_argument("--key")
        p.add_argument("--jobs", type=int, default=2)
        a = p.parse_args(argv[1:])
        srv = make_server(load_token(a.token_file), a.host, a.port, a.cert, a.key, a.jobs)
        print("ZENOS Clean Copy on %s:%d (%s)" % (a.host, a.port, "TLS" if a.cert else "plain HTTP, local testing only"),
              file=sys.stderr, flush=True)
        srv.serve_forever()
        return 0
    if len(argv) >= 2 and not argv[0].startswith("-"):
        p = argparse.ArgumentParser(prog="zenos_cleancopy.py")
        p.add_argument("file")
        p.add_argument("out_dir")
        p.add_argument("--name")
        p.add_argument("--edit", action="store_true")
        a = p.parse_args(argv)
        os.makedirs(a.out_dir, exist_ok=True)
        try:
            r = clean(a.file, a.out_dir, a.name or a.file, a.edit)
        except (zdisarm.Refused, OSError, ValueError) as e:
            print(json.dumps({"ok": False, "code": zdisarm.reason(str(e))["code"], "why": str(e)}))
            return 1
        print(json.dumps({"ok": True, "path": r["path"], "mime": r["mime"], "kind": r.get("kind")}))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
