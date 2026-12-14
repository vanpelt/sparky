#!/usr/bin/env python3
"""Pull a week of Clozemaster study data out into a lesson sheet.

    uv run klozar.py lesson                 # last 7 days -> out/<date>-serbian-lesson.md
    uv run klozar.py lesson --days 14
    uv run klozar.py snapshot               # raw per-sentence JSON, for history/diffing
    uv run klozar.py collections            # what's in the account

Clozemaster has no public API. The web app talks to an undocumented JSON API
under /api/v1/lp/<pairing>/, which is what this uses. Two things to know:

  * Every /api/v1 call needs a `Time-Zone-Offset-Hours` header. Omit it and the
    server answers 400 Bad Request, which reads like an auth failure and isn't.
  * Auth is the `_clozemaster_session` cookie. It's HttpOnly, so copy it out of
    DevTools once into .env (see .env.example). Without it the API still answers
    200 — with the public catalog and none of your progress — so we check that
    a username came back rather than trusting the status code.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path

import httpx

HERE = Path(__file__).parent
BASE = "https://www.clozemaster.com"
CLOZE = re.compile(r"\{\{(.+?)\}\}")


# --- config -----------------------------------------------------------------


KEYCHAIN_SERVICE = "klozar-clozemaster"


def load_env() -> dict[str, str]:
    """Read .env next to this script, letting the real environment win."""
    env = {}
    dotenv = HERE / ".env"
    if dotenv.exists():
        for line in dotenv.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip("'\"")
    env.update({k: v for k, v in os.environ.items() if k.startswith("CLOZEMASTER_")})
    return env


# --- cookie storage ---------------------------------------------------------
#
# The session cookie rotates on every response — the server re-issues it with a
# fresh last_request_at, so the idle clock resets each time it's used. Storing
# the rotated value back is what makes a scheduled run keep working forever
# instead of dying on whatever Devise timeout is configured. It's also why a
# static CI secret is the wrong home for it: a secret can't absorb the rotation.


def keychain_read() -> str | None:
    try:
        r = subprocess.run(
            ["security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-w"],
            capture_output=True, text=True,
        )
    except FileNotFoundError:
        return None  # not macOS
    return r.stdout.strip() or None if r.returncode == 0 else None


def keychain_write(value: str) -> bool:
    try:
        r = subprocess.run(
            ["security", "add-generic-password", "-U", "-s", KEYCHAIN_SERVICE,
             "-a", os.environ.get("USER", "klozar"), "-w", value],
            capture_output=True, text=True,
        )
    except FileNotFoundError:
        return False
    return r.returncode == 0


def env_file_write(value: str) -> bool:
    """Update CLOZEMASTER_SESSION in .env, leaving the rest of the file alone."""
    dotenv = HERE / ".env"
    if not dotenv.exists():
        return False
    lines = dotenv.read_text(encoding="utf-8").splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.startswith("CLOZEMASTER_SESSION="):
            lines[i] = f"CLOZEMASTER_SESSION={value}\n"
            dotenv.write_text("".join(lines), encoding="utf-8")
            return True
    return False


def read_session(env: dict[str, str]) -> tuple[str | None, str]:
    """The cookie and where it came from, so the rotated one goes back there."""
    if os.environ.get("CLOZEMASTER_SESSION"):
        return os.environ["CLOZEMASTER_SESSION"], "env"
    kc = keychain_read()
    if kc:
        return kc, "keychain"
    v = env.get("CLOZEMASTER_SESSION")
    if v and v != "paste_the_value_here":
        return v, "dotenv"
    return None, "none"


def write_session(value: str, origin: str) -> None:
    if origin == "keychain":
        keychain_write(value)
    elif origin == "dotenv":
        env_file_write(value)
    # "env" came from the process environment — nothing durable to write back to.


# --- api --------------------------------------------------------------------


class Clozemaster:
    def __init__(self, session: str, pairing: str, origin: str = "env"):
        offset = round(datetime.now().astimezone().utcoffset().total_seconds() / 3600)
        self.pairing = pairing
        self.session = session
        self.origin_value = session
        self.origin = origin
        self.http = httpx.Client(
            base_url=BASE,
            timeout=30,
            cookies={"_clozemaster_session": session},
            headers={
                "Time-Zone-Offset-Hours": str(offset),
                "X-Requested-With": "XMLHttpRequest",
                "Accept": "*/*",
            },
        )

    def get(self, path: str, **params):
        r = self.http.get(path, params=params)
        r.raise_for_status()
        fresh = r.cookies.get("_clozemaster_session")
        if fresh and fresh != self.session:
            self.session = fresh
        return r.json()

    def persist(self) -> None:
        """Save the rolled-forward cookie so the next run starts from a fresh clock."""
        if self.session != self.origin_value:
            write_session(self.session, self.origin)

    def dashboard(self) -> dict:
        """Collections, per-collection stats, and the URLs for everything else."""
        data = self.get(
            f"/api/v1/lp/{self.pairing}",
            include_cefr="true",
            include_fast_track_v2_collections="true",
        )
        if not (data.get("user") or {}).get("username"):
            sys.exit(
                "Not signed in — Clozemaster returned the public catalog with no "
                "progress. Your CLOZEMASTER_SESSION cookie is missing or expired; "
                "recopy it from DevTools (see .env.example)."
            )
        return data

    def sentences(self, collection: dict, scope: str = "playing") -> list[dict]:
        """Every sentence in a collection at the given scope, with your progress.

        per_page is generous on purpose: a 1,000-sentence collection comes back
        in one request, so there's no pagination to get wrong.
        """
        out, page = [], 1
        while True:
            data = self.get(
                collection["collectionClozeSentencesUrl"],
                scope=scope,
                page=page,
                per_page=500,
            )
            batch = data.get("collectionClozeSentences") or []
            out.extend(batch)
            if len(out) >= data.get("total", 0) or not batch:
                return out
            page += 1


# --- shaping ----------------------------------------------------------------


def answer_of(sentence: dict) -> str:
    """The cloze word — the bit the app blanks out."""
    m = CLOZE.search(sentence.get("text") or "")
    return m.group(1) if m else ""


def plain(sentence: dict) -> str:
    return CLOZE.sub(r"\1", sentence.get("text") or "")


# Miss rate alone is a blunt instrument: half the week sits at "1 of 2", and a
# sentence fumbled six days ago has usually been re-drilled since. The default
# order blends three things instead — how badly it went, how recently, and a
# nudge for anything starred by hand. The page carries the same formula in JS so
# the ordering the sheet opens with is the one this produced; keep the two in
# step if you change the weights.
BLEND = {"miss": 0.55, "recency": 0.30, "star": 0.15}


def miss_rate(s: dict) -> float:
    return s.get("numIncorrect", 0) / max(s.get("numPlayed", 0), 1)


def blend_score(s: dict, newest: date, days: int) -> float:
    try:
        age = (newest - date.fromisoformat(s.get("lastPlayedDate") or "")).days
    except ValueError:
        age = days
    recency = max(0.0, 1 - age / max(days, 1))
    return (BLEND["miss"] * miss_rate(s)
            + BLEND["recency"] * recency
            + BLEND["star"] * bool(s.get("favorited")))


def by_blend(items: list[dict], days: int) -> list[dict]:
    """Sorted by the blend, ties broken on miss count then recency.

    Age is measured from the newest day *in the set*, not from today, so a sheet
    re-read in December still ranks the week it covers the way it did when it
    was pulled.
    """
    if not items:
        return []
    stamps = [s["lastPlayedDate"] for s in items if s.get("lastPlayedDate")]
    newest = date.fromisoformat(max(stamps)) if stamps else date.today()
    # Pre-sort on date so the stable sort below leaves recency as the last
    # tiebreak, which is where it belongs.
    out = sorted(items, key=lambda s: s.get("lastPlayedDate") or "", reverse=True)
    out.sort(key=lambda s: (-blend_score(s, newest, days), -s.get("numIncorrect", 0)))
    return out


def collect_week(cm: Clozemaster, days: int) -> dict:
    """Everything played in the last `days`, grouped by how it went."""
    dash = cm.dashboard()
    cutoff = (date.today() - timedelta(days=days)).isoformat()

    played = []
    for collection in dash["collections"]:
        if not collection.get("playing"):
            continue
        for s in cm.sentences(collection):
            if (s.get("lastPlayedDate") or "") >= cutoff:
                s["_collection"] = collection["name"]
                played.append(s)

    struggles = by_blend([s for s in played if s.get("numIncorrect", 0) > 0], days)
    # No creation timestamp is exposed, so "new" is inferred: seen at most twice
    # and last seen inside the window means it almost certainly started here.
    fresh = by_blend([s for s in played if s.get("numPlayed", 0) <= 2], days)
    starred = by_blend([s for s in played if s.get("favorited")], days)

    words = Counter(answer_of(s).lower() for s in played if answer_of(s))

    return {
        "user": dash["user"],
        "cutoff": cutoff,
        "days": days,
        "played": played,
        "struggles": struggles,
        "fresh": fresh,
        "starred": starred,
        "words": words,
    }


# --- output -----------------------------------------------------------------


def entry(s: dict) -> str:
    bits = [f"level {s.get('level', 0)}"]
    if s.get("numIncorrect"):
        bits.append(f"missed {s['numIncorrect']} of {s.get('numPlayed', 0)}")
    else:
        bits.append(f"seen {s.get('numPlayed', 0)}×")
    if s.get("favorited"):
        bits.append("starred")
    line = f"- **{plain(s)}** — {s.get('translation') or ''}\n"
    line += f"  `{answer_of(s)}` · {' · '.join(bits)} · last {s.get('lastPlayedDate')}"
    if s.get("notes"):
        line += f"\n  > {s['notes']}"
    return line


def as_item(s: dict) -> dict:
    """The subset of a sentence the page actually renders.

    No `plain` field — it is `text` with the cloze braces stripped, and the page
    can do that itself rather than carry a second copy of every sentence.
    """
    return {
        "id": s["id"],
        "text": s.get("text") or "",
        "translation": s.get("translation") or "",
        "level": s.get("level", 0),
        "played": s.get("numPlayed", 0),
        "missed": s.get("numIncorrect", 0),
        "favorited": bool(s.get("favorited")),
        "last": s.get("lastPlayedDate") or "",
    }


STANDALONE_HEAD = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="description" content="A week of Serbian practice from Clozemaster, ranked by where I slipped.">
<meta name="color-scheme" content="light dark">
<meta property="og:type" content="website">
<meta property="og:title" content="Serbian Lesson Sheet">
<meta property="og:description" content="A week of Serbian practice from Clozemaster, ranked by where I slipped.">
<style>body{margin:0}img{max-width:100%}[hidden]{display:none!important}</style>
"""


def notes_backend() -> dict | None:
    """The shared-notes store baked into the published page, if configured.

    The token in notes-backend.json is deliberately public — see the note in that
    file. Only url and token reach the page; the schema and comment stay here.
    """
    cfg = HERE / "notes-backend.json"
    if not cfg.exists():
        return None
    data = json.loads(cfg.read_text(encoding="utf-8"))
    if not data.get("url") or not data.get("token"):
        return None
    return {"url": data["url"].rstrip("/"), "token": data["token"]}


def turso_rows(cfg: dict, sql: str, args: list[str]) -> list[list]:
    """One read over Turso's HTTP protocol — the same JSON the page POSTs."""
    resp = httpx.post(
        cfg["url"] + "/v2/pipeline",
        headers={"Authorization": f"Bearer {cfg['token']}"},
        json={"requests": [
            {"type": "execute", "stmt": {
                "sql": sql, "args": [{"type": "text", "value": a} for a in args]}},
            {"type": "close"},
        ]},
        timeout=60,  # a free-tier database idles and takes a while to wake
    )
    resp.raise_for_status()
    result = resp.json()["results"][0]
    if result["type"] == "error":
        raise RuntimeError(result.get("error", {}).get("message", "turso error"))
    return [[c.get("value") for c in row] for row in result["response"]["result"]["rows"]]


def unsaid(root: Path, notes: dict | None, played: list[dict]) -> list[dict]:
    """Sentences whose newest Speak-it mark is "no", ready to lead the next sheet.

    The marks live in the shared store, written during the lesson; the sentences
    themselves come from this week's pull when they were played again (fresher
    counts), otherwise from the archived week they were marked in. A sentence
    later said correctly drops off — only the newest mark counts.
    """
    if not notes:
        return []
    today = date.today().isoformat()
    try:
        rows = turso_rows(
            notes,
            "select sentence_id, said, week from spoken "
            "where week < ? and said <> '' order by week, updated_at",
            [today])
    except Exception as exc:  # the sheet is still worth having without it
        print(f"(skipping “couldn’t say it” — notes store unreachable: {exc})",
              file=sys.stderr)
        return []
    newest: dict[str, tuple[str, str]] = {}
    for sid, said, week in rows:
        newest[str(sid)] = (said, week)
    wanted = {sid: week for sid, (said, week) in newest.items() if said == "no"}
    if not wanted:
        return []

    fresh = {str(s["id"]): as_item(s) for s in played}
    found: dict[str, dict] = {}
    for sid in wanted:
        if sid in fresh:
            found[sid] = fresh[sid]
    # Archived weeks, newest first, for anything not played again since.
    for path in sorted((root / "weeks").glob("*.json"), reverse=True):
        if len(found) == len(wanted):
            break
        try:
            week = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for sec in week.get("sections", []):
            for item in sec.get("items", []):
                sid = str(item.get("id"))
                if sid in wanted and sid not in found:
                    found[sid] = item
    # Most recently failed first.
    return sorted(found.values(), key=lambda i: wanted[str(i["id"])], reverse=True)


# --- conversation card --------------------------------------------------------
#
# The sheet is a list of sentences, and a list gets read, not spoken. The card is
# a ten-minute speaking block built from the same week: the sentences grouped by
# what they have in common, a few open questions in Serbian for the tutor to ask,
# and the week's words to try to use while answering. It is written by `claude -p`
# on this machine — the Claude Code login already here, so no API key to keep —
# and it is optional: if claude is missing or fails, the sheet builds without it.

CARD_SCHEMA = {
    "type": "object",
    "properties": {
        "themes": {
            "type": "array", "minItems": 2, "maxItems": 3,
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "focus": {"type": "string"},
                    "questions": {
                        "type": "array", "minItems": 3, "maxItems": 4,
                        "items": {
                            "type": "object",
                            "properties": {"sr": {"type": "string"}, "en": {"type": "string"}},
                            "required": ["sr", "en"],
                        },
                    },
                    "words": {
                        "type": "array", "minItems": 3, "maxItems": 6,
                        "items": {
                            "type": "object",
                            "properties": {"sr": {"type": "string"}, "en": {"type": "string"}},
                            "required": ["sr", "en"],
                        },
                    },
                },
                "required": ["title", "focus", "questions", "words"],
            },
        },
    },
    "required": ["themes"],
}

CARD_PROMPT = """\
I'm an English speaker learning Serbian (Latin script), roughly A2–B1. Below are
sentences I practiced on Clozemaster since my last lesson, worst first. The word in
{{braces}} is the one I had to supply. Lines marked (couldn't say it) are ones I
failed to produce out loud last lesson.

Build a conversation card for my next in-person lesson, where my tutor and I will
spend about ten minutes just talking. Find 2–3 themes in these sentences — a topic
(work, family, weather, travel…) or a grammar point I keep tripping on (aspect,
a case after a preposition, reflexive verbs…). For each theme:

- title: a short Serbian title, with the English in parentheses
- focus: one English sentence on what the theme practices and why, drawn from
  the sentences (e.g. "you keep missing the genitive after 'bez' and 'od'")
- questions: 3–4 open questions in Serbian the tutor can ask me, using "ti",
  that I'd have to answer in several sentences about my own life — not yes/no,
  not quizzes. Simple enough for my level. Each with an English gloss.
- words: 3–6 words or short phrases from these sentences I should try to use in
  my answers, in dictionary form, each with a brief English gloss. Prefer the
  ones I got wrong.

Use only Latin script. Practiced sentences:

{sentences}
"""


def card_sentences(week: dict, unsaid_items: list[dict], cap: int = 45) -> str:
    lines, seen = [], set()
    for item in unsaid_items:
        seen.add(str(item["id"]))
        lines.append(f"- {item['text']} — {item['translation']} (couldn't say it)")
    for s in week["struggles"]:
        if len(lines) >= cap:
            break
        if str(s["id"]) in seen:
            continue
        seen.add(str(s["id"]))
        lines.append(f"- {s.get('text', '')} — {s.get('translation', '')} "
                     f"(missed {s.get('numIncorrect', 0)} of {s.get('numPlayed', 0)})")
    return "\n".join(lines)


def conversation_card(week: dict, unsaid_items: list[dict]) -> dict | None:
    """Ask `claude -p` for the card. None, with a printed reason, on any failure."""
    sentences = card_sentences(week, unsaid_items)
    if not sentences:
        return None
    cmd = ["claude", "-p", "--output-format", "json", "--tools", "",
           "--no-session-persistence", "--strict-mcp-config",
           "--json-schema", json.dumps(CARD_SCHEMA)]
    print("Writing the conversation card with claude -p…", file=sys.stderr)
    try:
        proc = subprocess.run(cmd, input=CARD_PROMPT.format(sentences=sentences),
                              capture_output=True, text=True, timeout=300,
                              cwd=HERE / "out" if (HERE / "out").is_dir() else None)
        events = json.loads(proc.stdout)
        events = events if isinstance(events, list) else [events]
        result = [e for e in events if e.get("type") == "result"][-1]
        if result.get("is_error"):
            raise RuntimeError(result.get("result") or result.get("subtype"))
        card = result.get("structured_output") or json.loads(result["result"])
        if not card.get("themes"):
            raise RuntimeError("no themes came back")
        return card
    except FileNotFoundError:
        print("(no conversation card — `claude` is not on PATH)", file=sys.stderr)
    except Exception as exc:
        print(f"(no conversation card — {exc})", file=sys.stderr)
    return None


def todays_card(root: Path) -> dict | None:
    """A card already written for today's sheet, so a rebuild doesn't pay twice."""
    path = root / "weeks" / f"{date.today()}.json"
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("conversation")
    except (OSError, json.JSONDecodeError):
        return None


# --- how far back to look ---------------------------------------------------
#
# Lessons are not weekly. Sometimes there are two in a week, sometimes a fortnight
# goes by, and a fixed 7 days either re-shows what the last sheet already covered
# or drops the middle of a long gap. The manifest is the record of when sheets
# were made, and a sheet is made per lesson, so the previous entry is the best
# available answer to "when did we last do this".
#
# It is a proxy, not a log: rebuild the sheet twice in one day for some other
# reason and the next window shrinks accordingly. `--days` overrides it.

DEFAULT_DAYS = 7
MAX_DAYS = 14


def previous_sheet(root: Path, today: date) -> date | None:
    """The newest sheet that isn't today's — today's own entry would measure zero."""
    path = root / "weeks.json"
    if not path.exists():
        return None
    try:
        weeks = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    stamps = sorted({w.get("week") for w in weeks if w.get("week")}, reverse=True)
    for stamp in stamps:
        try:
            when = date.fromisoformat(stamp)
        except ValueError:
            continue
        if when < today:
            return when
    return None


def plural_days(n: int) -> str:
    return f"{n} day" if n == 1 else f"{n} days"


def window(root: Path, days: int | None, cap: int) -> tuple[int, str]:
    """Days to look back, and the reason — printed, because it is now a guess."""
    if days is not None:
        return days, f"{plural_days(days)} (asked for)"
    today = date.today()
    last = previous_sheet(root, today)
    if last is None:
        fallback = min(DEFAULT_DAYS, cap)
        return fallback, f"{plural_days(fallback)} (no earlier sheet to measure from)"
    span = (today - last).days
    if span > cap:
        return cap, (f"{plural_days(cap)} (capped — the last sheet was "
                     f"{plural_days(span)} ago, on {last})")
    return span, f"{plural_days(span)} (since the sheet of {last})"


def update_manifest(root: Path, week: dict, entry_label: str) -> list[dict]:
    """Upsert this week into weeks.json, newest first.

    The manifest is read at page load rather than baked in, so a sheet published
    in March still lists weeks that only exist in May.
    """
    path = root / "weeks.json"
    weeks = []
    if path.exists():
        try:
            weeks = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            weeks = []
    stamp = date.today().isoformat()
    weeks = [w for w in weeks if w.get("week") != stamp]
    weeks.append({
        "week": stamp,
        "label": entry_label,
        "days": week["days"],
        "played": len(week["played"]),
        "missed": len(week["struggles"]),
        "starred": len(week["starred"]),
    })
    weeks.sort(key=lambda w: w["week"], reverse=True)
    path.write_text(json.dumps(weeks, indent=2) + "\n", encoding="utf-8")
    return weeks


def sheet_data(week: dict, limit: int, unsaid_items: list[dict] | None = None,
               card: dict | None = None) -> dict:
    """One week's content — everything the page renders, and nothing else.

    Kept separate from the shell so a week costs a small JSON file instead of a
    whole duplicated HTML document, and so a fix to the shell reaches every past
    week rather than leaving old sheets frozen with old bugs.
    """
    today = date.today()
    start = date.fromisoformat(week["cutoff"])
    # Every matching sentence ships, not just the top `limit`. The page re-orders
    # client-side, and a list pre-cut by one ordering makes every other ordering
    # a lie — "most recent" over the 25 worst is not the most recent. `limit` is
    # how many rows a section opens with; the rest are behind "show all".
    return {
        "week": today.isoformat(),
        "days": week["days"],
        "limit": limit,
        "eyebrow": f"{start:%-d %B} – {today:%-d %B %Y}",
        "title": "Serbian lesson sheet",
        "counts": {
            "played": len(week["played"]),
            "missed": len(week["struggles"]),
            "starred": len(week["starred"]),
        },
        "sections": ([
            {"title": "Couldn’t say it last time",
             "blurb": "Marked “Not yet” in Speak it. Try these out loud first, "
                      "before anything else.",
             "items": unsaid_items},
        ] if unsaid_items else []) + [
            {"title": "Gave me trouble",
             "blurb": "Everything I got wrong this week. The heavier the red edge, "
                      "the worse the ratio. This is the list worth the hour.",
             "items": [as_item(s) for s in week["struggles"]]},
            {"title": "Starred this week",
             "blurb": "Flagged in the app while playing.",
             "items": [as_item(s) for s in week["starred"]]},
            {"title": "New this week",
             "blurb": "Inferred first encounters — seen twice or fewer. Still fragile.",
             "items": [as_item(s) for s in week["fresh"]]},
        ],
        "words": [w for w, n in week["words"].most_common(30) if n > 1],
        "conversation": card,
        "stamp": f"Pulled {today:%-d %B %Y} for {week['user'].get('username')}",
    }


def embed(value) -> str:
    """JSON for a <script> block — "</script>" inside a string would close it."""
    return json.dumps(value, ensure_ascii=False).replace("</", "<\\/")


def render_html(sheet: dict, standalone: bool = False,
                notes: dict | None = None, archive: dict | None = None) -> str:
    """The shell, with one week baked in so the default URL paints at once.

    The artifact host supplies <!doctype>, charset and a small reset, so the
    template is body content only. `standalone` wraps it for GitHub Pages, which
    serves the file as-is — without the charset every č ć š ž đ turns to mojibake.
    """
    tpl = (HERE / "template.html").read_text(encoding="utf-8")
    page = (tpl
            .replace("/*__CONFIG__*/", embed({"notes": notes, "archive": archive}))
            .replace("/*__DATA__*/", embed(sheet)))
    if not standalone:
        return page
    # The <title> and <style> the template opens with belong in <head>; the rest
    # is body. Splitting on the first tag after them keeps that honest.
    head_end = page.index("<div class=\"wrap\">")
    return STANDALONE_HEAD + page[:head_end] + "</head>\n<body>\n" + \
        page[head_end:] + "</body>\n</html>\n"


def render(week: dict, limit: int) -> str:
    today = date.today()
    start = date.fromisoformat(week["cutoff"])
    md = [
        f"# Serbian — {start:%-d %b} to {today:%-d %b %Y}",
        "",
        f"{len(week['played'])} sentences practiced over {week['days']} day"
        f"{'' if week['days'] == 1 else 's'} · "
        f"{len(week['struggles'])} tripped me up · {len(week['starred'])} starred.",
        "",
        "## Gave me trouble",
        "",
        "Ranked on how badly it went, how recently, and whether I starred it. "
        "This is the list worth talking through.",
        "",
    ]
    md += [entry(s) for s in week["struggles"][:limit]] or ["_Clean week — nothing missed._"]

    if week["starred"]:
        md += ["", "## Starred this week", "",
               "Sentences I flagged in the app while playing.", ""]
        md += [entry(s) for s in week["starred"]]

    if week["fresh"]:
        md += ["", "## New this week", "",
               "First encounters — still fragile.", ""]
        md += [entry(s) for s in week["fresh"][:limit]]

    top = [w for w, n in week["words"].most_common(30) if n > 1]
    if top:
        md += ["", "## Words that kept coming up", "", ", ".join(f"`{w}`" for w in top)]

    md += ["", "---", "",
           f"Pulled from Clozemaster on {today:%-d %b %Y} for {week['user'].get('username')}."]
    return "\n".join(md) + "\n"


# --- commands ---------------------------------------------------------------


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    lesson = sub.add_parser("lesson", help="weekly markdown lesson sheet")
    lesson.add_argument("--days", type=int, default=None,
                        help="override the automatic window; default is since the previous sheet")
    lesson.add_argument("--max-days", type=int, default=MAX_DAYS,
                        help="ceiling on the automatic window")
    lesson.add_argument("--limit", type=int, default=25, help="entries per section")
    lesson.add_argument("--out", type=Path, help="default: out/<date>-serbian-lesson.md")
    lesson.add_argument("--stdout", action="store_true", help="print instead of writing")

    art = sub.add_parser("artifact", help="interactive HTML sheet, ready to publish")
    art.add_argument("--days", type=int, default=None,
                        help="override the automatic window; default is since the previous sheet")
    art.add_argument("--max-days", type=int, default=MAX_DAYS,
                        help="ceiling on the automatic window")
    art.add_argument("--limit", type=int, default=25,
                     help="rows a section opens with; the rest are behind “show all”")
    art.add_argument("--out", type=Path, help="default: out/<date>-serbian-lesson.html")

    snap = sub.add_parser("snapshot", help="raw per-sentence JSON")
    snap.add_argument("--scope", default="playing",
                      help="all | playing | favorited | mastered | ready_for_review | ignored")
    snap.add_argument("--out", type=Path, help="default: out/<date>-snapshot.json")

    site = sub.add_parser("site", help="write the sheet into the GitHub Pages tree")
    site.add_argument("--days", type=int, default=None,
                        help="override the automatic window; default is since the previous sheet")
    site.add_argument("--max-days", type=int, default=MAX_DAYS,
                        help="ceiling on the automatic window")
    site.add_argument("--limit", type=int, default=25,
                     help="rows a section opens with; the rest are behind “show all”")
    site.add_argument("--out", type=Path, help="default: index.html beside this script")
    site.add_argument("--no-notes", action="store_true",
                      help="omit the shared-notes store; notes stay per-device")
    site.add_argument("--no-card", action="store_true",
                      help="skip the conversation card (it needs `claude` on PATH)")
    site.add_argument("--new-card", action="store_true",
                      help="rewrite today's conversation card instead of reusing it")

    sub.add_parser("collections", help="list collections and their counts")
    sub.add_parser("auth", help="store the session cookie in the macOS Keychain")

    args = p.parse_args()
    env = load_env()

    if args.cmd == "auth":
        print("Paste the _clozemaster_session cookie value, then press Enter.")
        print("Chrome > DevTools > Application > Cookies > www.clozemaster.com")
        value = sys.stdin.readline().strip()
        if not value:
            sys.exit("Nothing pasted.")
        if not keychain_write(value):
            sys.exit("Could not write to the Keychain — is this macOS?")
        print(f"Stored in the login Keychain as “{KEYCHAIN_SERVICE}”.")
        print("klozar re-saves the rotated cookie after every run, so regular use "
              "keeps it alive.")
        return

    session, origin = read_session(env)
    if not session:
        sys.exit("No session cookie. Run `uv run klozar.py auth` to store one in "
                 "the Keychain. (CLOZEMASTER_SESSION in the environment also works, "
                 "off macOS — but nothing writes the rotated cookie back to it.)")
    cm = Clozemaster(session, env.get("CLOZEMASTER_PAIRING", "srp-eng"), origin)

    out_dir = HERE / "out"

    if args.cmd == "collections":
        for c in cm.dashboard()["collections"]:
            if not c.get("playing"):
                continue
            print(f"{c['name']:<28} playing {c['numPlaying']:>4} · "
                  f"starred {c['numFavorited']:>3} · mastered {c['numMastered']:>3} · "
                  f"due {c['numReadyForReview']:>3}")
        cm.persist()
        return

    if args.cmd == "snapshot":
        dash = cm.dashboard()
        data = {
            c["name"]: cm.sentences(c, scope=args.scope)
            for c in dash["collections"] if c.get("playing")
        }
        out = args.out or out_dir / f"{date.today()}-snapshot.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        cm.persist()
        print(f"{sum(len(v) for v in data.values())} sentences -> {out}")
        return

    if args.cmd == "artifact":
        days, why = window(HERE, args.days, args.max_days)
        print(f"Looking back {why}.")
        week = collect_week(cm, days)
        out = args.out or out_dir / f"{date.today()}-serbian-lesson.html"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_html(sheet_data(week, args.limit)), encoding="utf-8")
        cm.persist()
        print(f"{len(week['played'])} sentences this week -> {out}")
        print("Publish it with the Artifact tool (capabilities: db) to get a link.")
        return

    if args.cmd == "site":
        root = args.out.parent if args.out else HERE
        days, why = window(root, args.days, args.max_days)
        print(f"Looking back {why}.")
        week = collect_week(cm, days)
        # Only the published page gets the shared store; inside an artifact the
        # CSP blocks the fetch anyway, and that copy uses claude.use("db").
        notes = None if args.no_notes else notes_backend()
        back = unsaid(root, notes, week["played"])
        if back:
            print(f"{len(back)} sentences marked “not yet” last time lead the sheet.")
        card = None
        if not args.no_card:
            card = None if args.new_card else todays_card(root)
            if card:
                print("Reusing today's conversation card (--new-card to rewrite it).")
            else:
                card = conversation_card(week, back)
        sheet = sheet_data(week, args.limit, back, card)
        label = f"{date.fromisoformat(week['cutoff']):%-d %b} – {date.today():%-d %b %Y}"
        update_manifest(root, week, label)

        # One HTML shell with the newest week baked in, plus a small JSON per
        # week beside it. Older weeks load as ?week=<date>; the shell is the only
        # copy of the CSS and JS, so fixing it fixes every past sheet too.
        index = args.out or root / "index.html"
        data_file = root / "weeks" / f"{date.today()}.json"
        data_file.parent.mkdir(parents=True, exist_ok=True)
        index.parent.mkdir(parents=True, exist_ok=True)

        data_file.write_text(json.dumps(sheet, ensure_ascii=False, indent=1) + "\n",
                             encoding="utf-8")
        index.write_text(
            render_html(sheet, True, notes,
                        {"manifest": "weeks.json", "base": "weeks/"}),
            encoding="utf-8")
        cm.persist()
        kb = lambda p: p.stat().st_size / 1024
        print(f"{len(week['played'])} sentences this week -> {index} ({kb(index):.0f} KB)")
        print(f"week data -> {data_file} ({kb(data_file):.0f} KB, the only per-week cost)")
        print("Commit and push; the pages.yml workflow publishes it at "
              "https://vanpelt.github.io/sparky/tools/klozar/")
        return

    days, why = window(HERE, args.days, args.max_days)
    print(f"Looking back {why}.", file=sys.stderr)
    week = collect_week(cm, days)
    md = render(week, args.limit)
    cm.persist()
    if args.stdout:
        print(md)
        return
    out = args.out or out_dir / f"{date.today()}-serbian-lesson.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    print(f"{len(week['played'])} sentences this week -> {out}")


if __name__ == "__main__":
    main()
