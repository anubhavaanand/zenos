// Disarm (docs/DISARM.md): an image or PDF another account sends is never drawn as it came. The page gets a copy
// ZENOS wrote from pixels decoded in the sandbox; a file whose bytes are another format than it claims (FORCEDENTRY's
// PDF named .gif) is refused before any decoder sees it; the original is only a download. Where the sandbox cannot run
// (no bubblewrap), a received image is not shown at all: it fails closed, it is never served as it came.
//   node tests/messenger_disarm.js   (needs messenger/node_modules)
const path = require("path"), os = require("os"), fs = require("fs"), crypto = require("crypto"), { spawn } = require("child_process");
const MSG = path.join(__dirname, "..", "messenger");
const S = require(require.resolve("@signalapp/libsignal-client", { paths: [MSG] }));
const b64 = (u) => Buffer.from(u).toString("base64"), ub = (s) => Buffer.from(s, "base64");
const sha = (x) => crypto.createHash("sha256").update(String(x)).digest("hex");
const base = 19500 + Math.floor(Math.random() * 300), R = `http://127.0.0.1:${base}`, Z = `http://127.0.0.1:${base + 10}`;
const ADMIN = crypto.randomBytes(12).toString("hex");
const procs = [], homes = [];
const home = () => { const h = fs.mkdtempSync(path.join(os.tmpdir(), "zdis-")); homes.push(h); return h; };
const run = (args, env) => { const p = spawn(process.execPath, args, { env: { ...process.env, ...env }, stdio: "ignore" }); procs.push(p); return p; };
const finish = (c) => { for (const p of procs) p.kill(); for (const h of homes) fs.rmSync(h, { recursive: true, force: true }); process.exit(c); };
let fail = 0; const check = (n, c, g) => { console.log((c ? "ok   " : "FAIL ") + n, c ? "" : JSON.stringify(g)); if (!c) fail++; };
const wait = async (f, ms = 15000) => { const t = Date.now(); while (Date.now() - t < ms) { try { const v = await f(); if (v) return v; } catch {} await new Promise((z) => setTimeout(z, 250)); } return null; };
(async () => {
  const RH = home(), ZH = home();
  run([path.join(MSG, "relay.js")], { HOME: RH, ZENOS_RELAY_DIRECTORY: path.join(__dirname, "fixtures", "msg-directory.json"), ZENOS_RELAY_PORT: String(base), ZENOS_RELAY_ADMIN: ADMIN });
  await wait(() => fetch(R + "/trust").then((r) => r.ok));
  run([path.join(MSG, "client.js"), "zenos", String(base + 10)], { HOME: ZH, ZENOS_RELAY: R });
  const lk = () => { try { return fs.readFileSync(path.join(ZH, ".local/share/zenos/msg/store/zenos/local.key"), "utf8"); } catch { return ""; } };
  const api = async (p) => (await fetch(Z + p, { headers: { "X-Zenos-Local": lk() } })).json();
  await wait(async () => lk() && (await fetch(Z + "/api/me", { headers: { "X-Zenos-Local": lk() } })).ok, 30000);

  // the test speaks for sato, a colleague in zenos's organization, with the same libsignal the client uses
  const st = { idkp: S.IdentityKeyPair.generate(), sessions: {}, ids: {} };
  const sess = new (class extends S.SessionStore { async saveSession(a, r) { st.sessions[a.toString()] = r.serialize(); }
    async getSession(a) { const x = st.sessions[a.toString()]; return x ? S.SessionRecord.deserialize(x) : null; }
    async getExistingSessions(as) { return (await Promise.all(as.map((a) => this.getSession(a)))).filter(Boolean); } })();
  const ident = new (class extends S.IdentityKeyStore { async getIdentityKey() { return st.idkp.privateKey; } async getLocalRegistrationId() { return 77; }
    async saveIdentity(a, k) { st.ids[a.name()] = k; return S.IdentityChange.NewOrUnchanged; } async isTrustedIdentity() { return true; } async getIdentity(a) { return st.ids[a.name()] || null; } })();
  const signed = (method, p, obj) => { const raw = obj ? JSON.stringify(obj) : "", ts = String(Date.now());
    const sig = b64(st.idkp.privateKey.sign(Buffer.from(`${method} ${p} ${ts} ${sha(raw)}`)));
    return fetch(R + p, { method, headers: { "Content-Type": "application/json", "X-Zenos-Auth": `sato ${ts} ${sig}` }, body: raw || undefined }).then((r) => r.json()); };
  await fetch(R + "/keys/sato", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "sato", identity: b64(st.idkp.publicKey.serialize()) }) });
  const b = await wait(async () => { const x = await signed("GET", "/keys/zenos"); return x && x.intro ? x : null; });
  await S.processPreKeyBundle(S.PreKeyBundle.new(b.regId, 1, b.preKey ? b.preKey.id : null, b.preKey ? S.PublicKey.deserialize(ub(b.preKey.pub)) : null,
    b.signed.id, S.PublicKey.deserialize(ub(b.signed.pub)), ub(b.signed.sig), S.PublicKey.deserialize(ub(b.identity)),
    b.kyber.id, S.KEMPublicKey.deserialize(ub(b.kyber.pub)), ub(b.kyber.sig)), S.ProtocolAddress.new("zenos", 1), S.ProtocolAddress.new("sato", 1), sess, ident);
  const cert = S.SenderCertificate.deserialize(ub((await fetch(R + "/cert", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ acc: "sato", identity: b64(st.idkp.publicKey.serialize()) }) }).then((r) => r.json())).cert));
  const put = async (m) => { const env = await S.sealedSenderEncryptMessage(Buffer.from(JSON.stringify(m)), S.ProtocolAddress.new("zenos", 1), cert, sess, ident);
    await fetch(R + "/deliver", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mbx: b.intro, uak: null, body: b64(env) }) }); };
  const now = new Date().toISOString().slice(0, 19) + "+0000";
  // the sender's side of an attachment: AES-256-GCM to the relay, the key inside the end-to-end message
  const att = async (buf, name, mime) => { const key = crypto.randomBytes(32), iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", key, iv); const ct = Buffer.concat([c.update(buf), c.final(), c.getAuthTag()]);
    const j = await fetch(R + "/blobs?level=1", { method: "POST", body: ct }).then((r) => r.json());
    return { id: j.id, key: b64(key), iv: b64(iv), sha256: crypto.createHash("sha256").update(buf).digest("hex"), name, mime, size: buf.length }; };
  const zlib = require("zlib");
  const crc = (b) => { let c = ~0; for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xEDB88320 & -(c & 1)); } return (~c) >>> 0; };
  const chunk = (t, d) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([l, td, c]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(4, 0); ihdr.writeUInt32BE(3, 4); ihdr[8] = 8; ihdr[9] = 2;
  const rows = Buffer.concat([0, 1, 2].map(() => Buffer.concat([Buffer.from([0]), Buffer.alloc(12, 0x7f)])));
  const png = Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", zlib.deflateSync(rows)), chunk("IEND", Buffer.alloc(0)), Buffer.from("tail-marker-of-the-original")]);
  const pdf = Buffer.from("%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n");
  const a1 = await att(png, "photo.png", "image/png"), a2 = await att(pdf, "cat.gif", "image/gif");
  await put({ kind: "msg", level: 1, t: now, id: "p1", text: "a photo", att: a1 });
  await put({ kind: "msg", level: 1, t: now, id: "p2", text: "a cat", att: a2 });
  await wait(async () => { const x = await api("/api/all"); return x.some((m) => m.id === "p2") && x.some((m) => m.id === "p1"); }, 20000);
  const get = (sha, q = "") => fetch(Z + "/api/att/" + sha + q, { headers: { "X-Zenos-Local": lk() } });

  const g2 = await get(a2.sha256); const t2 = await g2.text();
  check("a PDF named .gif (FORCEDENTRY's disguise) is refused, never drawn", g2.status === 415 && /says it is gif but its bytes are pdf/.test(t2), [g2.status, t2]);
  const g1 = await get(a1.sha256); const b1 = Buffer.from(await g1.arrayBuffer());
  const asCame = b1.includes(Buffer.from("tail-marker-of-the-original"));
  check("a received image is never served as it came", !asCame, g1.status);
  if (g1.status === 200) {
    check("what the page gets is a PNG ZENOS wrote", g1.headers.get("x-zenos-disarmed") === "1" && b1.subarray(1, 4).toString() === "PNG", g1.headers.get("content-type"));
  } else {
    const t1 = b1.toString();
    check("without the sandbox the image is not shown (fails closed)", g1.status === 415 && /could not be made safe/.test(t1), [g1.status, t1]);
  }
  const g3 = await get(a1.sha256, "?original&dl");
  check("the original is only a download", g3.status === 200 && /^attachment/.test(g3.headers.get("content-disposition") || "") && g3.headers.get("content-type") === "application/octet-stream", [...g3.headers]);
  const audit = fs.readFileSync(path.join(ZH, ".local/share/zenos/audit.log"), "utf8");
  check("refusals are written to the audit log", /msg-attachment-refused/.test(audit));
  console.log(fail ? `${fail} FAILED` : "ALL OK"); finish(fail ? 1 : 0);
})().catch((e) => { console.error(e); finish(1); });
