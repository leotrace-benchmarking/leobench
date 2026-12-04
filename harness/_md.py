"""_md.py, a small markdown-to-HTML renderer for a run README's sections in report.py.

Covers what run READMEs use: ## and ### headings, paragraphs, "- " bullet lists (with indented
continuation lines), pipe tables, **bold** and `code`. Everything is HTML-escaped first, so a
README cannot inject markup into the report. No dependency: the harness runs on a bare python3.
"""

import html
import re


def inline(text):
    """Escape, then apply **bold** and `code`."""
    s = html.escape(text, quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
    return s


def section(md, heading):
    """The body of the first '## <heading...>' section (up to the next '## '), or ''."""
    m = re.search(rf"^##\s+{re.escape(heading)}[^\n]*\n(.*?)(?=^##\s|\Z)", md, re.M | re.S)
    return m.group(1).strip("\n") if m else ""


def render(md):
    """Render a block of markdown to HTML."""
    out, para, items, rows = [], [], [], []

    def flush():
        if para:
            out.append(f'<p class="prose">{inline(" ".join(para))}</p>')
            para.clear()
        if items:
            out.append('<ul class="prose">' + "".join(f"<li>{inline(i)}</li>" for i in items) + "</ul>")
            items.clear()
        if rows:
            cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]
            body = [r for r in cells[1:] if not all(re.fullmatch(r":?-{3,}:?", c) for c in r)]
            head = "".join(f"<th>{inline(c)}</th>" for c in cells[0])
            trs = "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in body)
            out.append(f'<div class="mwrap"><table class="matrix"><tr>{head}</tr>{trs}</table></div>')
            rows.clear()

    for line in md.split("\n"):
        if not line.strip():
            flush()
        elif line.startswith("### "):
            flush()
            out.append(f"<h3>{inline(line[4:].strip())}</h3>")
        elif line.startswith("## "):
            flush()
            out.append(f"<h2>{inline(line[3:].strip())}</h2>")
        elif line.lstrip().startswith("|"):
            if para or items:
                flush()
            rows.append(line)
        elif line.startswith("- "):
            if para or rows:
                flush()
            items.append(line[2:].strip())
        elif items and line.startswith("  "):
            items[-1] += " " + line.strip()
        else:
            if items or rows:
                flush()
            para.append(line.strip())
    flush()
    return "\n".join(out)
