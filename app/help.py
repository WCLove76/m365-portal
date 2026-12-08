"""In-app user guide: Markdown articles in app/help/, with a simple search."""
import re
from functools import lru_cache
from pathlib import Path

import markdown
from fastapi import APIRouter, Depends, HTTPException, Request

from . import auth
from .web import render

router = APIRouter()
HELP_DIR = Path(__file__).parent / "help"
SLUG = re.compile(r"^[a-z0-9-]+$")

@lru_cache
def articles() -> list[dict]:
    """[{slug, title, group, order, text, html}] from files named NN-slug.md. First line '# Title',
    second line '<!-- group: Name -->'."""
    out = []
    for f in sorted(HELP_DIR.glob("*.md")):
        order, _, slug = f.stem.partition("-")
        raw = f.read_text(encoding="utf-8")
        lines = raw.splitlines()
        title = lines[0].lstrip("# ").strip()
        m = re.search(r"<!--\s*group:\s*(.+?)\s*-->", raw)
        body = "\n".join(lines[1:])
        out.append({
            "slug": slug, "title": title, "group": m.group(1) if m else "General", "order": int(order),
            "text": re.sub(r"<!--.*?-->|[#*`|>\[\]]", " ", body),
            "html": markdown.markdown(body, extensions=["tables", "fenced_code", "sane_lists", "toc"]),
        })
    return out


def grouped() -> list[tuple[str, list[dict]]]:
    groups: dict[str, list[dict]] = {}
    for a in articles():
        groups.setdefault(a["group"], []).append(a)
    return list(groups.items())


def search(q: str) -> list[dict]:
    words = [w for w in re.findall(r"\w+", q.lower()) if len(w) > 1]
    if not words:
        return []
    hits = []
    for a in articles():
        text, title = a["text"].lower(), a["title"].lower()
        if not all(w in text or w in title for w in words):
            continue
        score = sum(title.count(w) * 10 + text.count(w) for w in words)
        i = min((text.find(w) for w in words if w in text), default=0)
        start = max(0, i - 80)
        snippet = re.sub(r"\s+", " ", a["text"][start:start + 220]).strip()
        hits.append({**a, "score": score, "snippet": ("…" if start else "") + snippet + "…"})
    return sorted(hits, key=lambda h: -h["score"])


@router.get("/help")
async def help_index(request: Request, q: str = "", user=Depends(auth.current_user)):
    q = q.strip()[:100]
    return render(request, "help.html", groups=grouped(), q=q, results=search(q) if q else None, article=None)


@router.get("/help/{slug}")
async def help_article(request: Request, slug: str, user=Depends(auth.current_user)):
    if not SLUG.match(slug):
        raise HTTPException(404)
    a = next((x for x in articles() if x["slug"] == slug), None)
    if not a:
        raise HTTPException(404)
    return render(request, "help.html", groups=grouped(), q="", results=None, article=a)
