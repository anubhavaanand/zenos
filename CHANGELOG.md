# Changelog

## Unreleased

- Every web process ZENOS starts (browser, messenger, PDF and image viewers, file picker) now runs in WebKitGTK's sandbox: no network of its own and no view of the home folder beyond read-only program files. A context that cannot be sandboxed is not used. The desktop's file search (Baloo), which parsed every new file in the home folder with Exiv2, Poppler, FFmpeg and the office extractors on its own, is turned off and locked. The package now needs xdg-dbus-proxy. See docs/DISARM.md.
- Disarm (docs/DISARM.md): no file from outside is parsed by a program that holds the person's data or the network. Its real format comes from its bytes, and a file that claims another format (FORCEDENTRY's PDF named .gif) or is two formats at once is refused. The decoder runs in a sandbox, held to that one format, with no network and a time and memory limit; when gVisor's runsc is installed the sandbox is gVisor, so a decoder bug turned on the kernel meets gVisor's own kernel first. Only plain values come out (pixels, sound samples, characters, cell values) and ZENOS writes the copy: pictures as PNG (SVG and AVIF included), PDFs as page pictures with an invisible text layer that can be selected and searched (OCR by Tesseract for scanned pages), Word, Excel, PowerPoint and OpenDocument files as the same kind of PDF to view, or as a new .docx (headings, lists, tables, pictures), .xlsx (values) or .pptx (one picture per slide) to edit, sound as WAV, video as H.264 MP4 written by ZENOS's own encoder, text without control characters, and each file in a ZIP on its own. Pictures are read by two different decoders (ffmpeg and Pillow) and refused when they disagree. Before a sandbox starts, the decoders and every library they load are checked against the checksums their Debian packages shipped. The new ZENOS Viewer is the default for all of these and decides whether a file is shown rebuilt, handed to an editor or refused; a refusal says why in English, with a button for each of twelve languages. The office editors' file pickers and the media library also get only rebuilt copies. HEIC and JPEG XL from outside are not opened. The package now needs Tesseract (English and Japanese) and Pillow, and recommends runsc.
- Clean Copy for servers (`system/sbin/zenos_cleancopy.py`): the same rebuilding as a small HTTPS service for servers, mail and messaging gateways and upload forms, so phones and server applications receive only rebuilt copies. Installs as a Debian package (`zenos-cleancopy_<version>_all.deb`: a system user, a token made at install, a hardened systemd service on 127.0.0.1 until a certificate is given). Token required; TLS 1.3 with X25519MLKEM768; one file per request, refusals say why and pass nothing on. The design is now called Clean Copy. Photos with a camera orientation tag are read upright by both decoders (an iPhone photo was refused because only one of them turned it).
- ZENOS's own peers (key service, audit nodes, data peers, release records, notifications) now trust only the private CA in /etc/zenos/tls/ca.crt when it is present, not the public CAs, so a certificate a public CA issued for the same name is not accepted. The certificate-trust agent (Mozilla's lists) and the network sentinel's model calls also go through the TLS 1.3 / X25519MLKEM768 rules; the vulnerability watch does not, because two of its sources (JVN, the GitHub API) do not offer X25519MLKEM768 yet.
- TLS everywhere ZENOS speaks it (key service, audit nodes, data peers, approval server, and every client of them, Python and Node) is now TLS 1.3 only with the X25519MLKEM768 key exchange (post-quantum hybrid). TLS 1.2 and older are refused, and so are peers that offer only classical key exchange; `/etc/zenos/tls.json` `{"allow_classical_kex": true}` lets X25519 in during a migration (off by default). Server certificates must be ECDSA P-384 or the service does not start; `zenos_tlsca.py` issues P-384 certificates (SHA-384) from your own CA. See system/lib/ztls.py.
- Phone notifications no longer carry message text or event details at any level. They pass through the browser makers' push services, encrypted under the Web Push standard (P-256), which is not quantum-safe.
- Sealed files of L3 and above open in a level room (docs/LEVEL_ROOMS.md): the new root service zenos-roomd runs the viewer under a separate account per level (zenos-room1 to zenos-room5), in the sandbox, with no network and nowhere to write but the room. The key service no longer gives L3+ plaintext to the person's own programs, so none of them can copy it into a lower folder. A changed file comes back sealed at the same level.
- Giving an officer approval again after a revocation needs another officer: the request (`--request-reenrol NAME`) is approved on the officer's own PC with the approving officer's phone near it, and the new key is enrolled with `--approved REQUEST`, once. One administrator can no longer hand an officer's approval to a new phone alone.
- Approval keys can be revoked (`zenos_guardd.py --revoke NAME --reason TEXT`) when a phone is lost or a key leaks: the officer approves nothing from then on, and a revoked key can never be enrolled again or count, even if its file is put back. A passkey is never replaced in place (revoke first). Officers enrolled with a passkey only now receive requests in ZENOS Messages (they were left out). See docs/PHONE_KEYS.md.

## 0.2.4 Developer Preview (published 2026-12-23)

Debian's security updates up to 22 December 2026, in the image. 0.2.4 is cut from 0.2.3 and changes only the
versions it requires; ZENOS's own programs are those of 0.2.3, and nothing listed under Unreleased is in it.

- sudo 1.9.16p2-3+deb13u8 ([DSA-6727-1](https://security-tracker.debian.org/tracker/DSA-6727-1), CVE-2026-155918: a user with a sudo rule from SSSD could make
  sudo skip the site's defaults and run commands as root; CVE-2026-155025, CVE-2026-149763, CVE-2026-150135: crashes).
- WebKitGTK 2.54.5-1~deb13u1 ([DSA-6728-1](https://security-tracker.debian.org/tracker/DSA-6728-1), CVE-2026-112702, CVE-2026-113949, CVE-2026-132500,
  CVE-2026-146739, CVE-2026-154236; [WSA-2026-0008](https://webkitgtk.org/security/WSA-2026-0008.html)).
- Linux kernel 6.12.122-1 (Debian DSA-6716-1, 16 December 2026) is now required in the image: the build stops if the kernel is older. Debian's tracker also lists this version as the fix for CVE-2026-145930 ("Dirty Wrap": a local user can gain root through kernel TLS; a public exploit exists). Installed PCs get the kernel from Debian's security updates and need a restart.
- Four Debian security updates published 11 to 15 December 2026, now required: shadow 1:4.17.5-0+deb13u1 (DSA-6714-1, CVE-2026-150246: a privileged program that passes an attacker's string to usermod or a similar tool could be made to use the attacker's account files), wpa 2:2.10-24+deb13u2 (DSA-6715-1, CVE-2026-149800: a Wi-Fi frame from someone in range can stop an access point or Wi-Fi Direct group), GStreamer bad plugins 1.26.2-3+deb13u4 (DSA-6713-1, 14 CVEs in media parsers) and libheif 1.23.7-2~deb13u1 (DSA-6706-1). The package needs the GStreamer bad plugins at that version, and the image build stops if any of them is older. HEIC from outside stays refused by Clean Copy.
- The package now needs GStreamer base and good plugins 1.26.2-1+deb13u3 or later (Debian DSA-6708-1 and DSA-6709-1) and Node.js 24.24.0 or later (the Node.js December 2026 security release), so an install cannot keep the versions those advisories fix.
- Also new in the image since 0.2.3: OpenSSL 3.5.10 (DSA-6682-1), glibc 2.41-12+deb13u6 (DSA-6693-1), D-Bus 1.16.6 (DSA-6692-1),
  FFmpeg 7.1.6 (DSA-6684-1), libde265 1.1.3 (DSA-6685-1), libtomcrypt (DSA-6721-1), libtdb (DSA-6719-1) and LibreOffice
  26.8.3 (DSA-6675-1; Debian moved it from 25.2).
- The 0.2.3 image was tagged on 28 November but its files did not reach the release page (the upload failed). 0.2.4
  carries its fixes; use 0.2.4.

## 0.2.3 Developer Preview (tagged 2026-11-28; image not published, use 0.2.4)

Two Debian security updates published after 0.2.2 was built, now in the image:

- libzstd 1.5.7+dfsg-1+deb13u1 ([DSA-6657-1](https://www.debian.org/security/dsa-6657-1),
  CVE-2026-124851; [tracker](https://security-tracker.debian.org/tracker/DSA-6657-1)).
- shadow 1:4.17.4-2+deb13u1 ([DSA-6661-1](https://www.debian.org/security/dsa-6661-1), CVE-2026-135901: local
  denial of service through file corruption in newuidmap and newgidmap;
  [tracker](https://security-tracker.debian.org/tracker/DSA-6661-1)).
- The image build now stops if any of these packages is older than its fixed version, so a stale mirror or cache
  cannot ship them unnoticed.
- No change to ZENOS's own programs. flatpak, firefox-esr and thunderbird (DSA-6655-1, DSA-6662-1, DSA-6663-1) are not in
  the image.

## 0.2.2 Developer Preview (published 2026-11-23)

Fixes for four reports made through private security advisories by @anubhavaanand (8 Nov 2026). Thank you.

- [GHSA-gfvc-8h75-76j4](https://github.com/zenos-org/zenos/security/advisories/GHSA-gfvc-8h75-76j4): the conductor's
  provider deny list could be passed by giving a provider as an IP address. A provider is now allowed only by a host
  name; addresses (IPv4, IPv6 and numeric forms) and names without a dot are refused. A name that resolves to a denied
  provider is still not caught: that is next.
- [GHSA-m2jw-c24v-8vf6](https://github.com/zenos-org/zenos/security/advisories/GHSA-m2jw-c24v-8vf6): a `zenos-decide`
  that stopped answering blocked the network sentinel's egress decisions. An answer now has 2 seconds; without it the
  destination is cut and the program restarted.
- [GHSA-q7qh-2x6r-5pjx](https://github.com/zenos-org/zenos/security/advisories/GHSA-q7qh-2x6r-5pjx): without
  `zdistrust.js` the messenger ran trusting every CA. It now refuses to start.
- [GHSA-g59c-684x-c9gw](https://github.com/zenos-org/zenos/security/advisories/GHSA-g59c-684x-c9gw): an external call
  server could be set to carry calls up to L5 on its own say-so. External servers now carry at most L2, unless the
  host's root lists the server in `/etc/zenos/call-servers.json`; servers added before are capped too.
- Java4Shell (CVE-2026-114938) does not concern the image: it contains no Java.

## 0.2.1 Developer Preview (published 2026-11-23)

- What self-audit runs 2, 3 and 4 found, and the weaknesses found while fixing run 3, are published in
  [docs/SELF_AUDIT.md](docs/SELF_AUDIT.md): 0.2.1 carries all their fixes.

- Self-audit run 4, before 0.2.1 (a quick scoped run over the code changed since run 3, and the messenger's
  federation code in full): 17 candidates, all fixed with tests ([docs/SELF_AUDIT.md](docs/SELF_AUDIT.md)). Operators: update the PCs before the audit nodes. A PC now proves its
  key before the node reads its batch, and an updated node refuses batches from PCs that do not.
  Pre-filed plans are now approved for one PC (plans filed before the update are not honoured; file them again).
  Release officers type 16 characters of the SHA-256 (or of a mitigation's record digest) to sign.
  While an L4+ file is open, the account holding it sends nothing, not even on connections opened before.

- Weaknesses found while fixing those of self-audit run 3, in the same parts of the code (the messenger and its
  relay, phone sign-in, calls, push notifications, federation, the key agent and network sentinel, the audit node,
  the key service and the vulnerability watch), are fixed with tests (22 Nov 2026; [docs/SELF_AUDIT.md](docs/SELF_AUDIT.md)). The key agent's unit no longer sets `ProtectControlGroups=yes`: it puts a
  process given L4+ plaintext in a cgroup of its own under `/sys/fs/cgroup/zenos-holders`, so the network sentinel
  sees everything that process starts.

- After GTIG/Mandiant's report on AI-driven intrusion tools (ARTEX and others, 30 Oct 2026): the guard stops the PC
  when survey or directory commands run at machine speed (a stopped PC gets no keys from the key service); services
  where anyone can open a receiving address (webhook.site and the like) are cut for every account; a test goes
  through every file a PC keeps, every 32-byte stretch, and finds nothing that opens a file sealed through the key
  service ([docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).

- Self-audit run 3 of at least 3: 10 weaknesses confirmed and 7 more found by reading the source, all fixed with
  tests; 4 further points the run raised were tightened too ([docs/SELF_AUDIT.md](docs/SELF_AUDIT.md)).
- Operators of the server side: the audit node now answers questions about PCs (health, opening history) only to an
  enrolled reader. Enroll the key service once with `zenos_auditnode.py --enroll-reader keysvc <key>`
  ([docs/KEY_SERVICE.md](docs/KEY_SERVICE.md)); until then the key service releases no keys.
- Release officers: `zenos_release.py sign` now shows what is about to be signed and checks it against the officer's
  own copy of the package (`--deb`), or asks for the start of its SHA-256.

- Self-audit run 2 of at least 3 (Cloudflare's security-audit-skill): 21 confirmed weaknesses (fixed with tests) and 7
  further ones the run pointed at (fixed too), all fixed ([docs/SELF_AUDIT.md](docs/SELF_AUDIT.md)).

- The password vault serves only a browser or messenger that the new root launcher `zenos-launchd` started; it
  records each start (pid, start time, person, program), and other programs of the same person cannot attach to
  such a process (`kernel.yama.ptrace_scope = 1`). Closes the last finding of the first self-audit
  ([docs/SELF_AUDIT.md](docs/SELF_AUDIT.md)). The browser and the messenger start through it when it is installed.

## 0.2.0 Developer Preview (published 2026-11-06)

Still a preview for testing and evaluation; production use of sensitive work waits for an independent audit, see
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). This release brings what was in the source since 0.1.2: the off-PC key
service (keys of newly sealed files no longer kept on the PC), the release ledger for packages and AI models,
ZENOS Office on the LibreOffice engine, approvals with a passkey on the officer's phone, sign-ins in the ledger,
messages across organizations, the conductor for work with several AI models, and ZENOS Data, which keeps a
server program's records with no plaintext and no key at rest. The server side (audit node, key service, storage
and data peers) is released as the `zenos-grid` package next to the installer image.

The published image was rebuilt on 2026-11-06 with what follows, so it is part of 0.2.0:

**Self-audit before the external audit (Cloudflare's security-audit-skill, run 1 of at least 3)**
- 28 weaknesses found in the first pass, 27 fixed with tests: in the messenger and its relay, the guard, the key
  agent and the network sentinel, the AI guard, the approval page, the audit node, ZENOS Data, the vulnerability
  watcher, the package wrapper, the model pinning, the app windows, the office AI relay, the storage grid and the
  repository's automation. One needs a change of design and is not fixed yet. What each one was: [docs/SELF_AUDIT.md](docs/SELF_AUDIT.md)
  (published 6 Nov 2026).
- Changes others may notice: the messenger's local port and the approval page answer only this PC's own window
  (a key in a file only the account can read); a relay takes names, organizations and clearances from its
  directory (`directory.json`, `POST /directory` by its administrator), never from an account's own bundle; a
  storage manifest is signed by its uploader, whose key the file id is bound to (files stored before this need to
  be stored again); an API model's pin covers its whole address (pins made before this need to be made again);
  ZENOS Data sign-in tokens name the server they were made for (`aud`).

**Vulnerability information from outside, and ZENOS's own SBOM**
- `zenos-vulnwatch` (`zvuln.py`, timer every 6 hours): CISA KEV, the Debian security tracker, NVD and JVN (and
  national CERTs' SPDX inventories) matched against the installed packages; each part affected, fixed, mitigated or
  not affected, exploited ones first (`Vuln.lean`: `kev_first`, `severity_before_reach`). Only identifiers, names,
  versions, scores and dates are kept from a source; text, including prompts written for AI agents, is dropped and
  changes nothing (tested). Red in the System Monitor for an exploited vulnerability, counts in the PC's signed
  audit status, changes in the ledger. Mitigations apply only with release officers' signatures
  (`mitigation_needs_signatures`). The sources' hosts are added to the system accounts' allowed destinations.
  The Node.js packages ZENOS ships are matched against OSV's npm list, downloaded whole and never queried, so
  OSV does not learn which packages and versions the PC runs (`npm-inventory.json`, written at build time).
- `tools/sbom.py`: ZENOS's SBOM in SPDX 2.3 and CycloneDX 1.6 for each release (docs/RELEASING.md).
- `tests/test_no_exposed_admin.py`: no service opens a management screen to other machines without TLS, no debug or
  administration paths; the approval page now refuses a network address without TLS.
- docs/NCO_ALIGNMENT.md: each measure of the National Cybersecurity Office's guidance of 5 Nov 2026 and what in
  ZENOS answers it.


**ZENOS Data: server records with no plaintext and no key at rest**
- `zdata.py` for server programs, and key and storage peers (`zenos_datapeer.py`, `zenos-datapeer.service` in
  `zenos-grid`): each record encrypted with its own key, copied to storage peers that hold only ciphertext, its key
  split k-of-n (Shamir over GF(2^8)) and sealed to key peers of different parties. A key peer releases its share only
  for an enrolled server's fresh signed request, a person verified by the organization's sign-in service, a
  registered purpose and a level within the person's clearance (or a grant), within rate limits and while the audit
  node hears from the server; every answer is in its chained ledger. Blind indexes for equality lookups. Lean:
  `DataStore.lean` (`share_sound`, `above_clearance_no_record`, `one_peer_not_enough`). docs/DATA_STORE.md.

**Sign-ins in the ledger**
- A new root service, `zenos-signinledger`, writes sign-ins to the PC into the ledger shipped to the audit nodes:
  sign-in (who, how: login screen, text console or ssh, and the other machine for a remote session), sign-out with
  the session's length, wrong passwords (login screen, lock screen, sudo, su, ssh) and screen locks and unlocks.
  It reads systemd-logind's and PAM's lines in the system journal and keeps its place, so a restart skips nothing.

**Approvals with a passkey in the phone**
- An officer's approval key can be a passkey kept in the phone's secure chip (iPhone: Secure Enclave; Android: the
  hardware key store). It signs the request's digest itself; the PC checks it against the administrator-enrolled
  passkey (`zapprove.py`, `zenos_guardd.py --enroll-passkey`) and the proven decision counts it (zenos-decide
  "passkey_approval", `Approval.lean`). From a set level up (`/etc/zenos/approval.json`), an approval counts only
  when made on the stopped PC's screen with the officer's phone near it (the passkey standard's QR code and
  Bluetooth check): "An officer is here" in My requests. Exceptions, when allowed, are written to the ledger.
  docs/PHONE_KEYS.md, including a proposal for a lost phone.
- Tested on a physical iPhone (5 Nov 2026): passkey made, an approval signed and verified, and the phone-near check
  passed with an iPad in the PC's place. Found: a PC without Bluetooth cannot show nearness; iPhone passkeys are
  synced through iCloud Keychain and keep their counter at 0. Not yet tested on Android.
- The ledger line of each approval and decline now names the passkey (its ID), whether the phone was near the PC,
  whether the person was verified, whether it was an exception, and whether the passkey is synced.

**AI models**
- AI models in the release ledger: a model kept on the PC (weights, tokenizer, settings, adapters) is loaded only
  when every file is the released one, byte for byte, its record is signed by two or more release officers and held
  by a majority of the audit nodes, and the data is within the record's level (`zmodel.py`, `zenos_model.py`,
  zenos-decide "model", proved in `Model.lean`). The models folder is watched (`zenos-supplywatch`: a changed or
  unreleased model is quarantined) and checked hourly (`zenos-integrity`). Models called through an API are pinned
  to provider, address, model and version (zenos-decide "model_api"); refused providers stay refused. See "If a
  model's files are changed" in docs/THREAT_MODEL.md.

**Office files**
- The ZENOS office engine (docs/OFFICE_ENGINE.md; `zoffice.py`): Word, Excel and PowerPoint files, new and old
  formats (.docx .doc .xlsx .xls .pptx .ppt), are read, written and drawn by LibreOffice, run in the ZENOS sandbox
  with no network, the file only in memory, and a locked-down profile (macros never run, no autosave, no update
  check). ZENOS Office (`zenos-office`): the engine draws and edits the document in a ZENOS window; copying out goes
  only through the window and is refused from L3 up; the engine never prints; sealed files open into memory and
  are sealed again on saving. Fonts the files ask for are mapped to free fonts of the same widths.
- The ZENOS Office window is laid out like the office suites people know (Microsoft Office, ONLYOFFICE): a ribbon
  with File, Home, Insert, Layout, Review and View (Formulas and Data for spreadsheets, Design for slides), the font,
  size and style boxes and buttons that follow the engine's state, a name box and formula bar and sheet tabs for
  spreadsheets, a slide list with pictures of the slides, a status bar with the zoom. Commands that would take the
  document out of its place (Save As, Send, Export of a sealed file) are not offered.
- Printing from ZENOS Office goes through the ZENOS print path: the proved decision (`zdecide.flow` to "printer",
  `print_max_level`), the audit log, and the banner (level, file, who, when) on every page of a sealed file. A plain
  file can be exported as PDF next to it; a sealed one cannot.
- Office files open in ZENOS Office from the file manager (`zenos-office.desktop`, the default applications of new
  users).
- tests/office: 642 public files from ministries and municipalities (was 105), measured cell by cell; the check
  runs on every change to the office code and refuses a change that makes any file worse than the baseline.

**Messages**
- Organizations reaching each other (docs/FEDERATION.md; `messenger/federation.js`; Lean: `Federation.lean`):
  each organization runs its own relay, and relays exchange Signal-protocol envelopes only when both
  organizations are on a member list whose entries are signed by at least two responsible bodies. Every
  relay-to-relay request is signed with the sending relay's key (published at `/.well-known/zenos-relay`) and
  decided by `zenos-decide` ("federate"): `unlisted_refused`, `one_signer_not_enough`, `level_bound`,
  `publisher_cannot_message`. People write to `account@organization`; the receiving relay learns which relay sent
  an envelope, not which person. Across organizations: messages, files and rooms (no calls or approvals).
- Files and rooms across organizations: a file sent to `account@organization` stays encrypted on the sender's
  relay and is fetched by the recipient's relay with a signed request, only by a listed organization that may
  receive the file's level. Rooms (groups kept by the members' devices) can include people at several
  organizations; each message goes to each member as its own sealed message and each relay applies its own rules;
  only the room's maker changes the members; the room's level caps every message.
- Disaster alerts from a publish-only member (GEOID): signed, with issuer, label (official or simulation), area,
  source URL and the source's SHA-256; answer cards (safe / need help) counted per device without accounts; only
  counts go to another organization.
- Place (`messenger/zgeo.js`; Lean: `decidePlace`): the device compares its own position and never sends it.
  Location only narrows (outside the office, outside the country), and widens only with a second proof that does
  not come from positioning, during a declared disaster (`gps_alone_changes_nothing`, `widen_needs_all`). Not yet
  wired into the screens.

**System**
- The conductor (`zenos-conductor`, `zorch.py`, docs/ORCHESTRATOR.md; Lean: `Orchestrator.lean`): ZENOS runs a
  task with several frontier models over their APIs, with the person's own keys, and no provider gets the plain
  data or both halves of a record. Masked work: models write code on tokens, ZENOS runs it on the PC in a sandbox
  (`zsandbox.py`: bubblewrap, no network, no home folder, seccomp filter) and accepts a result only when providers
  holding more than half of the weight, at least two of them, agree. Split work: a table's numbers to one
  provider, the text that says what they are to another. Weights per provider and kind of work, measured on the
  PC. Google, Qwen and providers under laws that compel access without due process are refused. Nothing is
  configured by default.
- The update path (after NetamLoader, Kaspersky, 29 Oct 2026): a release ledger for packages (`zsupply.py`,
  `zenos_release.py`, `zenos_pkgcheck.py` as apt's pre-install check; Lean: `Supply.lean`, `install_sound`,
  `one_node_not_enough`, `one_key_not_enough`, `revoked_refused`): a package goes in only when a majority of the
  audit nodes hold the same record for its exact file, signed by at least two release officers, not revoked and
  released to the PC's ring; dpkg reads root-only copies checked again by SHA-256 (`zenos-dpkg`). Off unless
  `/etc/zenos/supply.json` turns it on; every installation is recorded.
- `zenos-supplywatch`: files that appear in apt's download folder are checked at once; anything not in the ledger
  is quarantined and reported. `zenos-integrity` (hourly): installed files against the accepted records, dpkg sums,
  and unowned loader paths (`ld.so.preload`, `LD_PRELOAD`, `.pth`, systemd drop-ins, apt hooks, `NODE_OPTIONS`).
- Network sentinel: system accounts may reach only named destinations (`/etc/zenos/egress-system.json`, monitor by
  default, enforce to cut; Lean: `sysegress_cut_only_unlisted`, `sysegress_listed_kept`).
- Reproducible package builds (`SOURCE_DATE_EPOCH`, fixed modes and times), a build record next to each package,
  and `packaging/repro-check.sh`.
- Key service (`zenos_keysvc.py`, [docs/KEY_SERVICE.md](docs/KEY_SERVICE.md)): with `/etc/zenos/keysvc.json` on a PC,
  the keys of newly sealed files are no longer kept on the PC. The service, on another machine, releases one file's
  key per request after deciding again with its own clearance table, officers and the users assigned to each PC,
  refuses a PC the audit node has not heard from within 90 seconds or that reports a protecting service down,
  limits the keys per minute per user and per PC,
  can require a confirmation on the user's own passkey, and records every release in its own chained log.
  `--reconcile` reports a release the PC's ledger does not show. Lean: `KeyService.lean` (`key_sound`,
  `key_open_sound`, `key_presence`, `key_silent_refused`, `key_unhealthy_refused`, `key_halted_refused`,
  `key_rate_bounded`).
- Old files: `zenos_keyd.py --reseal` seals them again through the key service in place; `--drop-local-keys`
  destroys the keys left on the PC, which then makes no new ones.
- The PC's identity key is made inside the TPM on first start when the PC has one (P-256, never leaves the TPM,
  bound to PCR 7); otherwise a key file as before (`zident.py`, `zenos-identity.service`). Audit nodes and the key
  service accept both kinds.
- Alerts to officers through ZENOS Messages from the audit node and the key service (`znotify.py`).
- Confirmation on the phone, service side: `--origin`, `--messages`, `--enrol-code`, the confirmation page's back
  end; the link goes to the person's Messages, never through the PC, and a signature handed in by the PC does not
  count. The pages themselves are not included yet.
- The key agent, the AI guard and the audit shipping run confined (systemd): no capabilities for keyd, only the
  network ones for the AI guard, only reading for the audit shipping; no writes outside their own state.
- Audit status: each PC also reports whether it is stopped after an anomaly.
- keyd: a grant counts at most a day after the request the officers signed was made (its outer expiry is not
  signed).

## 0.1.2 Developer Preview (2026-10-30)

Still a preview for testing and evaluation. Do not use it for real sensitive data; see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
This release narrows the ways into the kernel. It does not yet stop someone who already has root from reading the
sealing keys; that needs the off-PC key service planned for 0.2 (THREAT_MODEL, "If someone takes root on the PC").

**System**
- The kernel starts in lockdown "integrity" mode (live image and installed PCs, `/etc/default/grub.d/zenos-hardening.cfg`):
  even root cannot load an unsigned module, write to kernel memory or replace the running kernel. Tested with the
  network sentinel: its eBPF sensor still detects and cuts an outgoing send. A PC that needs an unsigned driver
  (DKMS) removes the file and runs `update-grub`.
- Kernel settings (`/usr/lib/sysctl.d/60-zenos-hardening.conf`): Multipath TCP off (the protocol of CVE-2026-98432),
  io_uring off, unprivileged BPF off, BPF JIT hardening, kernel pointers and the kernel log hidden from users,
  kexec off, ptrace limited to a program's own children, stricter link and file protections, no ICMP redirects or
  source routing.
- Rarely used network protocols (DCCP, SCTP, RDS, TIPC and others), old file systems and FireWire are no longer loaded.
- `zenos-restartwindow`: when a kernel fix is installed but not running, the PC restarts by itself while nobody is
  signed in (`kernel_restart = no-session`, the default), or only at night when every session has been idle for an
  hour (`idle`), or never (`off`). Each restart and each held restart goes in the ledger.
- Audit: each PC now sends a signed status with its batches (running and newest kernel, the watchers' state).
  The audit node raises `service-down`, `kernel-fix-not-applied` (and after 24 hours) and reports a PC that
  stops sending after 90 seconds instead of 10 minutes; batches are sent every 10 seconds.

## 0.1.1 Developer Preview (2026-10-28)

Still a preview for testing and evaluation. Do not use it for real sensitive data; see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

**System**
- Level-gated AI is now also enforced in the packet filter (`zenos-aiguard`, root). The key agent records the
  highest level unsealed on the PC and, from L3, waits for the guard to confirm its rules before it hands out the
  plaintext. For every AI service the administrator lists in `/etc/zenos/ai.json` (external, government or
  ministry AI) or the office apps are pointed at (always counted as external), the guard asks `zenos-decide` and
  rejects the service's addresses in the `ZENOS_AI` chain wherever the flow decision says no, for every program on
  the PC. No answer from the decision is a block. The level falls only on a restart or with
  `sudo zenos_aiguard.py reset`.
- The office apps' AI relay asks the guard before each request and shows its reason when an AI is out of reach.
- Lean: `mayFlow_antitone` (a higher level never reaches a place a lower level cannot).

**Apps**
- Images: a Library (music, pictures, playlists, picture albums, Studio projects, made videos) and a Studio: trim
  a song with fades, put a picture on it and export one MP4 (H.264 + AAC). Motion with AI sends one L1 picture and
  the person's words to a video AI they registered under their own account; ZENOS ships no model. Only plain
  files in L1 places are listed. `studio_ai = off` in `/etc/zenos/policy.conf` turns the AI part off.

## 0.1.0 Developer Preview (2026-10-27)

First public preview. Not for real classified data; see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

**System**
- Debian 13 package and a live/installer image (Calamares) for ordinary PCs; KDE Plasma (X11) desktop with the
  ZENOS layout, security folders (L1–L5), level bar and launcher.
- Installer writes out the new system and drops its cached inodes before unmounting it, so a slow machine no
  longer ends the install with "Could not unmount the root of the target system".
- KRunner's command line (Alt+Space) no longer runs shell commands (KDE Kiosk `shell_access=false`, locked).
- Root key agent (`zenos-keyd`): level keys belong to root; files open up to the user's clearance or with an
  officer-signed grant for that exact file; every unseal is recorded.
- Root guard (`zenos-guardd`): bulk reads, transfers to removable media and similar stop the whole session until
  officers release it; terminals are refused for staff; screen capture is refused while an L3+ file is on screen.
- Officers approve on their own devices: release of a stopped PC, access requests and pre-filed operations are
  signed in ZENOS Messages with a key that never leaves the officer's browser, and checked against
  administrator-enrolled keys.
- Tamper-evident ledgers shipped off the PC to audit nodes, which refuse rewritten history and report silent PCs.
- Storage grid (`storage/`, also shipped as the `zenos-grid` server package): sealed files are encrypted again
  per file, erasure-coded 3-of-5 and spread over storage nodes, at most two shards per zone. Every node and
  every PC holds a certificate from the grid administrator (role, highest level, zone); a node refuses every
  request from a peer without one, serves a file only to a PC cleared for its level, and never takes a level
  above its own clearance. A certified grid refuses to run on the public DHT. Certificates expire; the administrator revokes keys with a
  signed list that every node and PC passes on to the peers it meets, checked on every request. Nodes repair lost shards without
  the key. Storage node, bootstrap and audit node run as hardened systemd services (dynamic user, system-call
  filter). Tested on two machines: files restore with two nodes down; an L1 PC holding the capability is refused.
- Audit consortium: audit nodes run by different parties list each other as peers and compare their copies of
  every PC's ledger; a PC that sends different histories to different parties, or an altered copy, is reported
  as a fork on both sides with both parties' signed statements kept as evidence (once, not on every check). The
  consortium's history is the longest prefix a majority of the audit nodes hold identically, each answer signed.
- Signed apt repository tooling; release gate for secrets and real phone numbers; tests and CI.

**Apps**
- Desktop top bar, taskbar, search fields and open-window buttons in the ZENOS Browser tone.
- ZENOS Browser (WebKitGTK): tabs, bookmarks, persistent sign-in, full-screen video.
- Documents, Sheets, Slides: sealed files are edited from a RAM copy and sealed again on close; text of L3+ files
  is copied only into windows of the same level or higher (level clipboard in the key agent), never to other
  programs or the X11 selections; printed pages carry the level and the user, and files above the policy ceiling
  (default L3) are not printed.
- PDF, Images, Video viewers; ZENOS file picker for every app.
- ZENOS Messages (Signal protocol via libsignal): channels, calls (self-hosted LiveKit), calendar, My requests.
  Accounts are bound to the device that registered them; moving to a new device needs the account's own number.
