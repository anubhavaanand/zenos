# Disarm: no outside picture or PDF is parsed where it could do harm

## The threat

A decoder that was only meant to turn bytes into pixels can be driven as a computer. In FORCEDENTRY
(CVE-2021-30860), NSO Group sent a PDF named `.gif` over iMessage. The phone decoded it with no click. Inside it,
more than 70,000 JBIG2 segment commands made AND, OR, XOR and XNOR gates, and from them registers, a 64-bit adder
and a comparator: a small computer made of an image decoder, reached through one integer overflow
([Google Project Zero, 15 Dec 2021](https://projectzero.google/2021/12/a-deep-dive-into-nso-zero-click.html);
[Citizen Lab, 13 Sep 2021](https://citizenlab.ca/2021/09/forcedentry-nso-group-imessage-zero-click-exploit-captured-in-the-wild/)).

Image formats, PDF, fonts and protocols all carry machinery like this. Finding it, and wiring what it offers into
a computer, is search work, and language models make that search cheap. Fixing each decoder bug as it is found
does not close the class. ZENOS therefore changes where outside content is parsed.

## The rule

A picture or PDF from outside is never parsed by a program that holds the person's data or the network. What the
person sees is a copy ZENOS wrote:

1. **The bytes decide the format.** The name and the sender's claim do not. A file whose bytes are another format
   than it claims (a PDF named `.gif`) is refused. So is a file that carries two formats' signatures at once.
2. **The decoder runs in the sandbox** (`system/lib/zsandbox.py`): no network, no home folder, a seccomp filter,
   a memory cap and a CPU-time cap. It is forced to the one format found in step 1, so the file cannot pick
   another decoder. Whatever machine the file builds runs in a cage and is stopped on time (20 s for an image,
   180 s for a PDF).
3. **Only bare pixels leave the sandbox**: binary PPM, a header of two numbers. They are checked against hard
   limits (8192 px a side, 40 million pixels, 300 pages, exact length).
4. **ZENOS writes the copy**: a PNG with only RGB pixels in it, or a PDF whose pages are single Flate images. It has
   no fonts, no JBIG2, no scripts, no actions and no links. WebKit, pdf.js and the viewers parse only this.

Formats ZENOS does not disarm (SVG, AVIF, HEIC, JPEG XL and others) are not shown at all when they come from
outside.

## Where it applies

| Way in | What happens |
| --- | --- |
| ZENOS Messages: a received image or PDF (`messenger/client.js`) | Disarmed when it arrives. The chat and a call's shared screen get only the copy. The original is a download only (`?original&dl`). A refusal is written to the audit log. |
| ZENOS PDF and ZENOS Images opening a file from `~/Downloads`, a removable drive (`/media`, `/mnt`, `/run/media`), the messenger's folder, or any file a browser marked with `user.xdg.origin.url` (`core/bin/zenos_app.py`) | The page gets a `zenos-safe:` URL, and `read` returns the copy. Copies are kept in RAM (`/dev/shm/zenos-UID/safe`) and made again when the file changes. |
| Cloud storage (S3-compatible, WebDAV) (`core/bin/zenos_cloud.py`) | Pictures and PDFs are fetched whole (no partial original) and served only disarmed. |

Sealed `.zen` files are ZENOS's own, and they open as they are.

## What it costs

A disarmed PDF has no selectable text, links or forms. An animated GIF keeps its first frame. Transparency is
dropped. Pages are rendered at 110 dpi.

## Not yet covered

- Video and audio: GStreamer picks decoders by content (`cmd_thumb`, the `<video>` element). This is next.
- Office files from outside (the office apps run LibreOffice and Poppler in the person's own process).
- Fonts in documents opened from outside.

## Files

- `system/lib/zdisarm.py`: the format check, the sandboxed decoders, the check of what comes out, and the writers.
- `tests/test_disarm.py`, `tests/messenger_disarm.js`.
