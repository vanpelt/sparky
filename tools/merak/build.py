"""merak: validate the Serbian emotion lexicon, merge it into one CSV (plus
data.js for the explorer), and report on it.

    uv run build.py                 # validate + write emotions.csv + print report
    uv run build.py --plot map.png  # also draw the valence/arousal map
    uv run build.py --serve 8766    # rebuild, then serve the site at /tools/merak/
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).parent
LEXICON_DIR = ROOT / "data" / "lexicon"
EXPRESSIONS = ROOT / "data" / "expressions.csv"
OUT = ROOT / "emotions.csv"
APP_DATA = ROOT / "data.js"
SITE_ROOT = ROOT.parent.parent  # the repo root, which GitHub Pages publishes

# Order is the order families appear in the merged file and the report.
FAMILIES = [
    "joy", "contentment", "love", "desire", "compassion", "interest",
    "anticipation", "surprise", "pride", "sadness", "fear", "anger",
    "hostility", "disgust", "shame", "boredom", "mood",
]
GENDERS = {"m", "f", "n", "m/f"}
EQUIVALENCE = ["exact", "close", "partial", "none"]
# partial or none: no single English word carries the core meaning.
NO_EQUIVALENT = {"partial", "none"}
REGISTERS = {"neutral", "colloquial", "slang", "literary", "formal", "archaic"}
ORIGINS = {
    "Slavic", "Turkish", "Greek", "Latin", "French", "German", "Italian",
    "English", "unclear",
}
EXPRESSION_TYPES = {"predicative", "idiom", "verb"}

# Nouns whose gender the ending rule below gets wrong, all checked by hand.
GENDER_EXCEPTIONS = {
    "ljubav": "f", "zavist": "f", "strast": "f", "slast": "f",
    "bojazan": "f", "prepast": "f", "kuraž": "f", "bol": "m/f",
}

LEXICON_COLUMNS = [
    "word", "gender", "family", "english", "equivalence", "register",
    "origin", "valence", "arousal", "adjective", "verb", "variants", "concept",
]
OUT_COLUMNS = [
    "word", "gender", "family", "english", "no_english_equivalent",
    "equivalence", "valence", "arousal", "register", "origin",
    "adjective", "verb", "variants", "concept",
]
EXPRESSION_COLUMNS = [
    "expression", "type", "family", "literal", "english", "equivalence",
    "register", "valence", "arousal", "concept",
]


def expected_gender(word: str) -> str:
    """Serbian noun gender from the ending of the head noun (nominative)."""
    head = word.split()[0]
    if head in GENDER_EXCEPTIONS:
        return GENDER_EXCEPTIONS[head]
    if head.endswith("ost") or head.endswith("a"):
        return "f"
    if head.endswith(("o", "e")):
        return "n"
    return "m"


def check_scale(row: dict, field: str, where: str, errors: list[str]) -> None:
    try:
        v = float(row[field])
    except ValueError:
        errors.append(f"{where}: {field} {row[field]!r} is not a number")
        return
    if not 1 <= v <= 9:
        errors.append(f"{where}: {field} {v} is outside 1-9")


def load_lexicon(errors: list[str]) -> list[dict]:
    rows: list[dict] = []
    files = sorted(LEXICON_DIR.glob("*.csv"))
    names = {f.stem for f in files}
    for missing in set(FAMILIES) - names:
        errors.append(f"no file for family {missing!r}")
    for extra in names - set(FAMILIES):
        errors.append(f"{extra}.csv is not a known family")

    for path in files:
        with path.open(newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames != LEXICON_COLUMNS:
                errors.append(f"{path.name}: header is {reader.fieldnames}")
                continue
            for line, row in enumerate(reader, start=2):
                where = f"{path.name}:{line} {row['word']!r}"
                if None in row or any(v is None for v in row.values()):
                    errors.append(f"{where}: wrong number of fields")
                    continue
                row = {k: v.strip() for k, v in row.items()}
                for field in ("word", "gender", "english", "concept", "origin"):
                    if not row[field]:
                        errors.append(f"{where}: {field} is empty")
                if row["family"] != path.stem:
                    errors.append(f"{where}: family {row['family']!r} in {path.name}")
                if row["gender"] not in GENDERS:
                    errors.append(f"{where}: gender {row['gender']!r}")
                elif row["gender"] != expected_gender(row["word"]):
                    errors.append(
                        f"{where}: gender {row['gender']} but the ending suggests "
                        f"{expected_gender(row['word'])} (add to GENDER_EXCEPTIONS if right)"
                    )
                if row["equivalence"] not in EQUIVALENCE:
                    errors.append(f"{where}: equivalence {row['equivalence']!r}")
                if row["register"] not in REGISTERS:
                    errors.append(f"{where}: register {row['register']!r}")
                if row["origin"] not in ORIGINS:
                    errors.append(f"{where}: origin {row['origin']!r}")
                if row["word"] != row["word"].lower():
                    errors.append(f"{where}: lemma should be lower case")
                check_scale(row, "valence", where, errors)
                check_scale(row, "arousal", where, errors)
                row["_file"] = path.name
                rows.append(row)

    # Every lemma and listed variant must be unique across the whole lexicon.
    seen: dict[str, str] = {}
    for row in rows:
        forms = [row["word"]] + [v.strip() for v in row["variants"].split(";") if v.strip()]
        for form in forms:
            if form in seen:
                errors.append(f"{form!r} appears in both {seen[form]} and {row['_file']} ({row['word']})")
            seen[form] = f"{row['_file']} ({row['word']})"

    rows.sort(key=lambda r: FAMILIES.index(r["family"]) if r["family"] in FAMILIES else 99)
    return rows


def load_expressions(errors: list[str]) -> list[dict]:
    rows = []
    with EXPRESSIONS.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames != EXPRESSION_COLUMNS:
            errors.append(f"expressions.csv: header is {reader.fieldnames}")
            return rows
        seen = set()
        for line, row in enumerate(reader, start=2):
            where = f"expressions.csv:{line} {row['expression']!r}"
            if None in row or any(v is None for v in row.values()):
                errors.append(f"{where}: wrong number of fields")
                continue
            if row["expression"] in seen:
                errors.append(f"{where}: duplicate")
            seen.add(row["expression"])
            if row["type"] not in EXPRESSION_TYPES:
                errors.append(f"{where}: type {row['type']!r}")
            if row["family"] not in FAMILIES:
                errors.append(f"{where}: family {row['family']!r}")
            if row["equivalence"] not in EQUIVALENCE:
                errors.append(f"{where}: equivalence {row['equivalence']!r}")
            if row["register"] not in REGISTERS:
                errors.append(f"{where}: register {row['register']!r}")
            check_scale(row, "valence", where, errors)
            check_scale(row, "arousal", where, errors)
            rows.append(row)
    return rows


def write_app_data(rows: list[dict], expressions: list[dict]) -> None:
    """data.js, loaded with a plain <script> so the app also works from file://."""
    words = []
    for row in rows:
        w = {k: row[k] for k in OUT_COLUMNS if k in row}
        w["no_english_equivalent"] = row["equivalence"] in NO_EQUIVALENT
        w["valence"] = float(row["valence"])
        w["arousal"] = float(row["arousal"])
        words.append(w)
    exprs = [
        {**e, "valence": float(e["valence"]), "arousal": float(e["arousal"])}
        for e in expressions
    ]
    payload = {"families": FAMILIES, "words": words, "expressions": exprs}
    APP_DATA.parent.mkdir(exist_ok=True)
    APP_DATA.write_text(
        "// Generated by build.py from data/. Do not edit.\n"
        f"window.MERAK = {json.dumps(payload, ensure_ascii=False, indent=1)};\n",
        encoding="utf-8",
    )


def write_merged(rows: list[dict]) -> None:
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=OUT_COLUMNS, quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()
        for row in rows:
            out = {k: row[k] for k in OUT_COLUMNS if k in row}
            out["no_english_equivalent"] = str(row["equivalence"] in NO_EQUIVALENT).lower()
            writer.writerow(out)


def report(rows: list[dict], expressions: list[dict]) -> None:
    def table(title: str, counter: Counter, total: int) -> None:
        print(f"\n{title}")
        for key, n in counter.most_common():
            print(f"  {key:<14} {n:>4}  {n / total:6.1%}")

    n = len(rows)
    print(f"{n} nouns in {len(FAMILIES)} families, {len(expressions)} expressions")
    table("Gender", Counter(r["gender"] for r in rows), n)
    table("English equivalence", Counter(r["equivalence"] for r in rows), n)
    table("Register", Counter(r["register"] for r in rows), n)
    table("Origin", Counter(r["origin"] for r in rows), n)

    print("\nFamily          n   valence  arousal  no-equiv")
    by_family = defaultdict(list)
    for r in rows:
        by_family[r["family"]].append(r)
    for fam in FAMILIES:
        fr = by_family[fam]
        v = mean(float(r["valence"]) for r in fr)
        a = mean(float(r["arousal"]) for r in fr)
        ne = sum(r["equivalence"] in NO_EQUIVALENT for r in fr)
        print(f"  {fam:<13} {len(fr):>3}   {v:5.2f}    {a:5.2f}    {ne:>3}")

    print("\nShare without an English equivalent, by origin")
    by_origin = defaultdict(list)
    for r in rows:
        by_origin[r["origin"]].append(r["equivalence"] in NO_EQUIVALENT)
    for origin, flags in sorted(by_origin.items(), key=lambda kv: -len(kv[1])):
        print(f"  {origin:<10} {sum(flags):>3}/{len(flags):<4} {sum(flags) / len(flags):6.1%}")

    print("\nCircumplex quadrants (midpoint 5)")
    quad = Counter()
    for r in rows:
        v, a = float(r["valence"]), float(r["arousal"])
        quad[("pleasant" if v >= 5 else "unpleasant") + " / " + ("activated" if a >= 5 else "deactivated")] += 1
    for k, c in quad.most_common():
        print(f"  {k:<26} {c:>4}")

    print("\nNo English equivalent:")
    for r in rows:
        if r["equivalence"] in NO_EQUIVALENT:
            print(f"  {r['word']:<16} {r['equivalence']:<8} {r['english']}")


def plot(rows: list[dict], path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    groups = {
        "positive": ["joy", "contentment", "love", "desire", "compassion", "interest", "anticipation", "pride"],
        "surprise / mood": ["surprise", "mood"],
        "sadness": ["sadness"],
        "fear": ["fear"],
        "anger / hostility": ["anger", "hostility", "disgust"],
        "shame": ["shame"],
        "boredom": ["boredom"],
    }
    colors = ["#2a9d8f", "#8d99ae", "#3a6ea5", "#7b2cbf", "#d62828", "#e76f51", "#6c757d"]
    fig, ax = plt.subplots(figsize=(14, 11), dpi=130)
    for (label, fams), color in zip(groups.items(), colors):
        pts = [r for r in rows if r["family"] in fams]
        ax.scatter(
            [float(r["valence"]) for r in pts], [float(r["arousal"]) for r in pts],
            s=[70 if r["equivalence"] in NO_EQUIVALENT else 22 for r in pts],
            c=color, alpha=0.75, label=label,
            edgecolors=["black" if r["equivalence"] in NO_EQUIVALENT else "none" for r in pts],
        )
        for r in pts:
            bold = r["equivalence"] in NO_EQUIVALENT
            ax.annotate(
                r["word"], (float(r["valence"]), float(r["arousal"])),
                xytext=(3, 2), textcoords="offset points",
                fontsize=7.5 if bold else 5.5, color="black" if bold else "#444",
                fontweight="bold" if bold else "normal",
            )
    ax.axhline(5, color="#bbb", lw=0.8)
    ax.axvline(5, color="#bbb", lw=0.8)
    ax.set_xlim(0.8, 9.2)
    ax.set_ylim(0.8, 9.4)
    ax.set_xlabel("valence  (1 very unpleasant → 9 very pleasant)")
    ax.set_ylabel("arousal  (1 calm, deactivated → 9 intense, activated)")
    ax.set_title("Serbian emotion words: valence × arousal  (bold, ringed = no English equivalent)")
    ax.legend(loc="lower right", fontsize=8, frameon=False)
    fig.tight_layout()
    fig.savefig(path)
    print(f"\nwrote {path}")


def serve(port: int) -> None:
    """Serve the repo root, as GitHub Pages does, so links like ../../ work."""
    handler = partial(SimpleHTTPRequestHandler, directory=str(SITE_ROOT))
    with ThreadingHTTPServer(("127.0.0.1", port), handler) as httpd:
        print(f"\nserving http://localhost:{port}/tools/merak/ (Ctrl-C to stop)", flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--plot", type=Path, help="write a valence/arousal scatter to this PNG")
    ap.add_argument("--quiet", action="store_true", help="validate and write only, no report")
    ap.add_argument("--serve", type=int, metavar="PORT", help="after building, serve the site on this port")
    args = ap.parse_args()

    errors: list[str] = []
    rows = load_lexicon(errors)
    expressions = load_expressions(errors)
    if errors:
        print(f"{len(errors)} problem(s):", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1

    write_merged(rows)
    write_app_data(rows, expressions)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(rows)} rows) and {APP_DATA.relative_to(ROOT)}")
    if not (args.quiet or args.serve):
        report(rows, expressions)
    if args.plot:
        plot(rows, args.plot)
    if args.serve:
        serve(args.serve)
    return 0


if __name__ == "__main__":
    sys.exit(main())
