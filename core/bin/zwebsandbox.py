"""Every web process ZENOS starts runs in WebKitGTK's own sandbox (docs/DISARM.md, "The browser engine").

WebKit parses whatever a page or file brings: pictures, fonts, video, scripts. FORCEDENTRY (CVE-2021-30860) and
the WebP overflow (CVE-2023-4863, which Google said was exploited in the wild) were both decoders turned against
the program that ran them. WebKitGTK can run its web processes inside bubblewrap with a seccomp filter: no network
of their own (the network process fetches for them), no view of the home folder beyond what is added here
read-only, no other process to look at. It is off by default in the WebKit2 4.1 API, so every context ZENOS makes
goes through on() before its first view exists, and a context that cannot be sandboxed is not used.
"""
import gi
gi.require_version("WebKit2", "4.1")
from gi.repository import WebKit2                                                  # noqa: E402


class NoSandbox(RuntimeError):
    pass


def on(ctx=None, read_only=()):
    """turn the sandbox on for ctx (the default context if None), with read_only paths visible to its web
    processes; call before any WebView of that context exists"""
    ctx = ctx or WebKit2.WebContext.get_default()
    for p in read_only:
        if p:
            ctx.add_path_to_sandbox(p, True)
    ctx.set_sandbox_enabled(True)
    if not ctx.get_sandbox_enabled():
        raise NoSandbox("WebKit's sandbox could not be turned on")
    return ctx
