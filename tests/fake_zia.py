"""
A stateful fake of the ZIA urlCategories PUT endpoint for tests.

Its rules reproduce responses observed from a live tenant in December 2026
(scripts/FINDINGS.md on the tooling branch). Where the fake guesses, it guesses
against the bridge, not in its favor.

- The API firewall sits in front of the application: script-like content gets
  406 {"message": "Request Rejected"} before any validation.
- HTML character references or "<" / ">" anywhere in the chunk get 400
  "URLs must not contain HTML content". That error names nothing and masks every
  other error in the same chunk.
- A scheme, a backslash, userinfo, or over 1,024 characters gets 400
  "Invalid urls [a, b]". It names every offender, comma-separated, JSON-escaped.
- REMOVE_FROM_LIST validates exactly like ADD_TO_LIST, and refuses to remove a
  category's last URL (400 "At least 1 URL or keyword should be entered").
- The quota counts URLs across the whole tenant, other categories included.
  ADD of a URL already present is free and idempotent. Removals free quota
  at once.
- A PUT without an action replaces the category with its body. Observed only as
  a removal; the fake also validates every URL in it like an ADD, applies the
  quota, and resets any field the body leaves out (none of that was tested).
- A successful PUT echoes the whole category.
- `legacy` URLs are in the category in forms the validator now refuses, as
  older versions of the bridge left them; nothing can add them today.
"""
import json
import re
from urllib.parse import parse_qs, urlsplit

WAF = re.compile(r"<script|%3cscript|javascript:|\bon(error|load|focus)\s*=", re.IGNORECASE)
HTML = re.compile(r"[<>]|&(#[0-9]+;?|#x[0-9a-f]+;?|amp;|lt;|gt;|quot;|copy;)", re.IGNORECASE)
INVALID = re.compile(r"^[a-z][a-z0-9+.-]*://|\\|^[^/?#]*@", re.IGNORECASE)


class FakeZia:
    def __init__(self, stored=(), quota=25000, used_elsewhere=0, legacy=(), fields=None):
        self.stored = set(stored) | set(legacy)
        self.quota = quota
        self.used_elsewhere = used_elsewhere
        self.fields = dict(fields or {})      # the category's other fields (description, keywords, ...)
        self.calls = []

    def __call__(self, request):
        action = parse_qs(urlsplit(request.url).query).get("action", [""])[0]
        urls = json.loads(request.body)["urls"]
        self.calls.append((action, len(urls)))
        if any(WAF.search(u) for u in urls):
            return 406, {}, json.dumps({"message": "Request Rejected"})
        if any(HTML.search(u) for u in urls):
            return 400, {}, json.dumps({"code": "INVALID_INPUT_ARGUMENT",
                                        "message": "URLs must not contain HTML content"})
        bad = [u for u in urls if INVALID.search(u) or len(u) > 1024]
        if bad:
            return 400, {}, json.dumps({"code": "INVALID_INPUT_ARGUMENT",
                                        "message": f"Invalid urls [{', '.join(bad)}]"})
        if action == "":
            body = json.loads(request.body)
            if not urls:
                return 400, {}, json.dumps({"code": "INVALID_INPUT_ARGUMENT",
                                            "message": "At least 1 URL or keyword should be entered"})
            new = set(urls) - self.stored
            if self.used_elsewhere + len(set(urls)) > self.quota:
                msg = (f"Exceeded the overall url limit of {self.quota}. With the addition of {len(new)} "
                       f"new urls, the url count would become {self.used_elsewhere + len(set(urls))}.")
                return 403, {}, json.dumps({"code": "INVALID_OPERATION", "message": msg})
            self.stored = set(urls)
            self.fields = {k: v for k, v in body.items() if k not in ("urls", "id")}
        elif action == "REMOVE_FROM_LIST":
            if not self.stored - set(urls):
                return 400, {}, json.dumps({"code": "INVALID_INPUT_ARGUMENT",
                                            "message": "At least 1 URL or keyword should be entered"})
            self.stored -= set(urls)
        elif action == "ADD_TO_LIST":
            new = set(urls) - self.stored
            count = self.used_elsewhere + len(self.stored)
            if count + len(new) > self.quota:
                msg = (f"Exceeded the overall url limit of {self.quota}. With the addition of {len(new)} "
                       f"new urls, the url count would become {count + len(new)}.")
                return 403, {}, json.dumps({"code": "INVALID_OPERATION", "message": msg})
            self.stored |= new
        else:
            return 400, {}, json.dumps({"message": "Request body is invalid."})
        return 200, {}, json.dumps(self.category())

    def category(self):
        """The category as GET /urlCategories/{id} returns it."""
        return {**self.fields, "id": "CUSTOM_01", "urls": sorted(self.stored)}
