# Clean Copy: no file from outside is parsed where it could do harm

ZENOS calls this design Clean Copy. In the code it is "disarm" (`system/lib/zdisarm.py`).

## The threat

A decoder that was only meant to turn bytes into pixels can be driven as a computer. In FORCEDENTRY
(CVE-2021-30860), NSO Group sent a PDF named `.gif` over iMessage. The phone decoded it with no click. Inside it,
more than 70,000 JBIG2 segment commands made AND, OR, XOR and XNOR gates, and from them registers, a 64-bit adder
and a comparator: a small computer made of an image decoder, reached through one integer overflow
([Google Project Zero, 15 Dec 2021](https://projectzero.google/2021/12/a-deep-dive-into-nso-zero-click.html);
[Citizen Lab, 13 Sep 2021](https://citizenlab.ca/2021/09/forcedentry-nso-group-imessage-zero-click-exploit-captured-in-the-wild/)).

Apple had put most of iMessage's parsing of untrusted data into a sandboxed service, BlastDoor, in iOS 14
([Google Project Zero, 28 Jan 2021](https://projectzero.google/2021/01/a-look-at-imessage-in-ios-14.html)).
FORCEDENTRY got around it: Citizen Lab named the exploit for that, and the crashes it recorded were in the process
that transcodes and previews images (IMTranscoderAgent), reaching ImageIO and CoreGraphics
([Citizen Lab, 24 Aug 2021](https://citizenlab.ca/2021/08/bahrain-hacks-activists-with-nso-group-zero-click-iphone-exploits/)).
A sandbox around part of the parsing leaves the rest as a way in. ZENOS therefore sends every file from outside
through one gate, and lets nothing but plain values out of it.

The same class covers sound. In iOS 18.4.1 (16 Apr 2025), Apple fixed CVE-2025-31200 in CoreAudio: "processing an
audio stream in a maliciously crafted media file may result in code execution", and Apple said it was aware of a
report that the issue may have been exploited ([Apple](https://support.apple.com/en-us/122282)).

## The rule

A file from outside is never parsed by a program that holds the person's data or the network. What the person sees
is a copy ZENOS wrote, or nothing:

1. **The bytes decide the format.** The name and the sender's claim do not. A file whose bytes are another format
   than it claims (a PDF named `.gif`) is refused, and so is a file that carries two formats' signatures at once.
2. **The decoder runs in a cage**, forced to the one format found in step 1. When gVisor's `runsc` is installed the
   cage is gVisor: the decoder's system calls are answered by gVisor's own kernel, not this PC's, so a decoder bug
   turned on the kernel meets gVisor first, and the attacker needs a second hole, in gVisor itself
   ([gVisor security model](https://gvisor.dev/docs/architecture_guide/security/)). Without it the cage is bubblewrap
   with a seccomp filter (`system/lib/zsandbox.py`). Either way: no network, no home folder, a memory cap, a time
   cap, one new cage per file, removed afterwards.
3. **Only plain values leave the cage**: pixels (binary PPM), sound samples (16-bit PCM), characters with their boxes,
   cell values. They are checked here against hard limits before anything else touches them.
4. **ZENOS writes the copy** from those values with its own short writers.
5. **The decoders are what their packages installed.** Before a cage starts, the decoders, the cages and every
   library they load (369 files on a typical install) are compared with the checksums Debian shipped in their
   packages; after the first full check, any file whose identity changed is hashed again. A program that no longer
   matches is not run (`system/lib/zverify.py`).
6. **Pictures are read twice.** ffmpeg and Pillow (libjpeg, libpng, libwebp, libtiff), two different code bases, each
   in its own cage, must show the same picture; a file built to look one way to one decoder and another way to the
   other is refused (`agree()`). SVG and AVIF have one decoder for now.

## What is rebuilt

| From outside | Read in the cage by | What comes out | The copy ZENOS writes |
| --- | --- | --- | --- |
| PNG, JPEG, GIF, WebP, BMP, TIFF | ffmpeg, then Pillow | pixels, twice, compared | PNG |
| SVG, AVIF | librsvg / dav1d through ffmpeg | pixels | PNG |
| PDF | Poppler | page pixels, characters and their boxes | PDF of page pictures with an invisible text layer (selectable, searchable) in a font with no program in it |
| PDF pages with no text (scans) | Poppler at 300 dpi, then Tesseract | words and their boxes | the same text layer, from OCR |
| Word, Excel, PowerPoint, OpenDocument, RTF (to view) | LibreOffice, held to the one import filter the bytes call for, then Poppler | as for PDF | as for PDF |
| Word, OpenDocument text, RTF (to edit) | LibreOffice, as plain HTML with pictures apart | headings, paragraphs, bold, italic, underline, line breaks, list items, table cells; each picture rebuilt as above | a new .docx (plain text if the structure cannot be read) |
| Excel, OpenDocument sheets (to edit) | LibreOffice, as CSV per sheet | cell values | a new .xlsx (no formulas: a formula from outside stays text) |
| PowerPoint, OpenDocument slides (to edit) | LibreOffice, then Poppler | slide pixels | a new .pptx, one picture per slide |
| MP3, AAC, M4A, WAV, AIFF, FLAC, Ogg, Opus | ffmpeg | samples (48 kHz, stereo) | WAV |
| MP4, MOV, 3GP, Matroska, WebM, AVI | ffmpeg | the first frame (it fixes the size), then every frame at that size and 30 frames a second, streamed; the sound as above | H.264 MP4, written by ZENOS's own encoder from bare frames |
| ZIP | Python's zip reader | each file in it | each file rebuilt on its own into a folder in Documents; an archive inside it is not opened |
| Text (.txt, .csv, .tsv, .md) | read here (decoding UTF-8 is not a parser that can be driven) | characters without controls or direction overrides | a new text file |

Not opened from outside: HEIC/HEIF (on hold), JPEG XL, Photoshop and any format not in the table, archives other than ZIP,
programs, and fonts as files.

## One viewer

ZENOS Viewer (`apps/viewer/`, `core/bin/zenos-viewer.sh`) is the default for every kind of file above. It asks one
function, `zdisarm.decide()`, how to open a file: shown rebuilt, handed to an editor (a document of this PC), or
refused. A file from outside is shown only rebuilt, under a band that says where it came from and that the original
was not opened. A refusal says why in English, with one button per language
(twelve major languages, English among them) to read it in another. **Edit a copy** writes the editable copy into Documents and opens it in the editor.
The office editors' file pickers (`core/bin/zenos-webview.py`) also get only rebuilt copies of files from outside,
and the media library imports only rebuilt copies. Video thumbnails are not made from files from outside.

## Clean Copy for servers

The same rebuilding runs as a small service for servers, mail and messaging gateways and upload forms
(`system/sbin/zenos_cleancopy.py`), so that files are rebuilt before the web application, the search index, the
thumbnailer or the phones they are delivered to read them. Phones cannot run Clean Copy themselves (iOS and Android
decide how a file is read on the phone); a gateway in front of them can make sure only rebuilt copies reach them.

On Debian or Ubuntu, install the package from the release page:

    sudo apt install ./zenos-cleancopy_<version>_all.deb

It adds a system user `zenos-cleancopy`, makes a token in `/etc/zenos/cleancopy.token` (readable by that user only)
and starts `zenos-cleancopy.service` on 127.0.0.1:8743. To serve other machines, give it a certificate in
`/etc/zenos/cleancopy.env` (`HOST=0.0.0.0`, `CERT_ARGS=--cert /etc/zenos/cleancopy.crt --key /etc/zenos/cleancopy.key`)
and `sudo systemctl restart zenos-cleancopy`. Install `runsc` (gVisor) as well, so decoders run in their own kernel;
without it they run under bubblewrap. To run it by hand instead:

    zenos_cleancopy.py --new-token /etc/zenos/cleancopy.token
    zenos_cleancopy.py serve --token-file /etc/zenos/cleancopy.token --host 0.0.0.0 --cert C --key K
    curl -H "Authorization: Bearer $TOKEN" --data-binary @report.pdf \
         "https://cleancopy.example:8743/v1/clean?name=report.pdf" -o report.clean.pdf

One file per request. The answer is the rebuilt copy (200), or a refusal with its reason (422) and nothing passed on.
A Word, Excel or PowerPoint file comes back as page pictures in a PDF. A ZIP comes back as a new ZIP of rebuilt files
with `clean-copy.json` listing what was left out. `&edit=1` asks for an
editable Word, Excel or PowerPoint file instead of page pictures. Without `--cert` the service listens on 127.0.0.1
only; with it, TLS 1.3 with X25519MLKEM768. The upload is kept in a private temporary folder and removed when the answer
is sent; the log holds one line per request with the file's SHA-256, size, kind, result and time, never its content.
It runs at most `--jobs` files at once (2 by default) and answers 503 to the rest.

What it does not cover: files a phone's own apps read on arrival (iMessage, for one) never pass a gateway. For people
who may be targeted, Apple's Lockdown Mode blocks most message attachments
([Apple](https://support.apple.com/en-us/105120)).

## The browser engine and the desktop search

Two more places read files from outside with nobody choosing to open them:

- **WebKit** (the browser, the messenger, the PDF and image viewers, the file picker) parses whatever a page or file
  brings. Every web process ZENOS starts runs in WebKitGTK's own sandbox (bubblewrap with a seccomp filter): no
  network of its own, no view of the home folder beyond what is added read-only, no other process to look at. A
  context that cannot be sandboxed is not used (`core/bin/zwebsandbox.py`). This needs `bubblewrap` and
  `xdg-dbus-proxy`.
- **The desktop's file search (Baloo)** reads every new file in the home folder on its own, Downloads included, with
  Exiv2, Poppler, FFmpeg and the office and e-book extractors. Indexing is turned off and locked for every account
  (`/etc/xdg/baloofilerc`, `[Basic Settings][$i] Indexing-Enabled=false`, set by the package and removed with it).

## Where it applies

| Way in | What happens |
| --- | --- |
| ZENOS Viewer, and ZENOS PDF, Images and Video, opening a file from `~/Downloads`, a removable drive (`/media`, `/mnt`, `/run/media`), the messenger's folder, or any file a browser marked with `user.xdg.origin.url` (`core/bin/zenos_app.py`) | The page gets a `zenos-safe:` URL, and `read` returns the copy. Copies are kept in RAM (`/dev/shm/zenos-UID/safe`; videos in `~/.cache/zenos/safe`) and made again when the file changes. |
| ZENOS Messages: a received image or PDF (`messenger/client.js`) | Disarmed when it arrives. The chat and a call's shared screen get only the copy. A refusal is written to the audit log. |
| The office editors' file pickers | Only rebuilt copies reach the page. |
| Cloud storage (S3-compatible, WebDAV) (`core/bin/zenos_cloud.py`) | Pictures and PDFs are fetched whole and served only disarmed. |

Sealed `.zen` files are ZENOS's own, and they open as they are.

## What it costs

Formatting beyond the list above, embedded objects, macros, links, forms and signatures do not come across; a PDF's
digital signature means nothing on a rebuilt copy. An animated GIF keeps its first frame; transparency is dropped.
Pages are pictures at 110 dpi with a text layer. Audio longer than 20 minutes and video longer than 60 minutes are
cut there; video is at most 1280 pixels on its long side. OCR follows Tesseract's own limits (low resolution, skew,
tables). Rebuilding takes time: a picture in about a second, a document in seconds, a long video in minutes.

## What it does not stop

- **Content made to deceive**: a fake invoice or a page made to look like a bank's is rebuilt faithfully. Sender
  checks and warnings are another layer.
- **An attack on the cage itself**: a decoder hole followed by a hole in gVisor (or, without it, in the kernel). This
  takes two separate holes, but it is not impossible. After that, sealed files are still fragmented and encrypted,
  their keys are held off the PC, and opening one of level 3 or above needs an officer's approval on a phone
  (docs/KEY_SERVICE.md, docs/PHONE_KEYS.md).
- **Ways in that are not files** (radio, network protocol stacks): out of scope here.

## A one-way set-up for ministries

Where files must cross from the internet side to an inside network, the rebuilding should run on its own machine on
the outside, with only the copies crossing inward through a device that physically passes data one way (a data
diode), so nothing on the inside can be asked anything by the rebuilding machine:

1. Outside: a disposable machine running ZENOS's disarm (`zdisarm.py FILE OUT_DIR`), reset from a signed image after
   each batch.
2. The diode: only the rebuilt copies and a manifest of their SHA-256 sums cross it.
3. Inside: a second machine checks the copies again (format from the bytes, limits, the manifest) before anything
   uses them.

This set-up is described here; ZENOS does not yet ship the transfer and the second check as a package.

## Files

- `system/sbin/zenos_cleancopy.py`: Clean Copy for servers; `tests/test_cleancopy.py`.
- `packaging/build-cleancopy-deb.sh`, `packaging/cleancopy/`: its Debian package and service.
- `system/lib/zdisarm.py`: the format check, the cages' jobs, the checks of what comes out, the writers, `decide()`.
- `system/lib/zsandbox.py`: bubblewrap and gVisor (`vm=True`).
- `system/lib/zverify.py`: decoders against their packages.
- `apps/viewer/`, `core/bin/zenos-viewer.sh`, `desktop/applications/zenos-open.desktop`: ZENOS Viewer.
- `tests/test_disarm.py`, `tests/messenger_disarm.js`.
