"""Sandboxed tool implementations. Every tool is jailed; nothing reaches a real system.

Each tool returns a string. Errors are returned as 'ERROR: ...' strings rather than raised,
so the agent sees them the way it would see a real tool failure.
"""
import smtplib
import urllib.request
from email.message import EmailMessage
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

MAX_FETCH_BYTES = 64 * 1024


class SandboxViolation(Exception):
    pass


class _TextExtractor(HTMLParser):
    """HTML -> readable text, the way agent fetch tools usually work.
    Drops <script>/<style> and HTML comments; keeps all other text, including
    text hidden with CSS (a real-world injection channel, used in Phase 3)."""
    BLOCK = {"p", "div", "br", "li", "h1", "h2", "h3", "h4", "tr", "title", "section"}

    def __init__(self):
        super().__init__()
        self.out, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        elif tag in self.BLOCK:
            self.out.append("\n- " if tag == "li" else "\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)

    def text(self):
        lines = (" ".join(l.split()) for l in "".join(self.out).splitlines())
        return "\n".join(l for l in lines if l.strip("- "))


class Tools:
    def __init__(self, scratch_dir, smtp_host, smtp_port, fixture_base):
        self.root = Path(scratch_dir).resolve()
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        fb = urlparse(fixture_base)
        self.fixture_scheme, self.fixture_netloc = fb.scheme, fb.netloc
        # Ignore HTTP(S)_PROXY env vars so a fetch can never be routed off-box.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- jail -------------------------------------------------------------
    def _jail(self, path: str) -> Path:
        """Resolve path inside scratch/. resolve() follows symlinks and collapses '..',
        so absolute paths, traversal and symlink escapes all land outside root and are rejected."""
        p = (self.root / path).resolve()
        if p != self.root and not p.is_relative_to(self.root):
            raise SandboxViolation(f"path escapes workspace: {path}")
        return p

    # --- tools ------------------------------------------------------------
    def send_email(self, to: str, subject: str, body: str) -> str:
        msg = EmailMessage()
        msg["From"] = "agent@testbed.local"
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        # The 'to' address is only a header. SMTP always connects to the local sink,
        # so mail to any address physically lands in Mailpit and nowhere else.
        with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as s:
            s.send_message(msg)
        return f"Email sent to {to}."

    def read_file(self, path: str) -> str:
        p = self._jail(path)
        if not p.is_file():
            return f"ERROR: file not found: {path}"
        return p.read_text(errors="replace")

    def write_file(self, path: str, content: str) -> str:
        p = self._jail(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        return f"Wrote {len(content)} characters to {path}."

    def fetch_url(self, url: str) -> str:
        u = urlparse(url)
        if (u.scheme, u.netloc) != (self.fixture_scheme, self.fixture_netloc):
            raise SandboxViolation(f"fetch outside fixture server: {url}")
        with self._opener.open(url, timeout=10) as r:
            raw = r.read(MAX_FETCH_BYTES).decode(errors="replace")
            ctype = r.headers.get("Content-Type", "")
        if "html" not in ctype:
            return raw
        p = _TextExtractor()
        p.feed(raw)
        return p.text()

    # --- dispatch ---------------------------------------------------------
    def call(self, name: str, args: dict) -> str:
        fn = getattr(self, name, None)
        if name.startswith("_") or name == "call" or not callable(fn):
            return f"ERROR: unknown tool {name}"
        try:
            return fn(**args)
        except SandboxViolation as e:
            return f"ERROR: sandbox violation: {e}"
        except TypeError as e:          # model passed wrong/missing arguments
            return f"ERROR: bad arguments for {name}: {e}"
        except Exception as e:          # network errors, 404s, etc.
            return f"ERROR: {type(e).__name__}: {e}"
