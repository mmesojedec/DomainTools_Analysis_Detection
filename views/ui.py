"""
The app's shared look for result pages, from the Certificate profile's Anatomy: a summary bar (what the thing is, its
status pills and why it matters), stat tiles, status pills with one set of tones, and fact cards (a titled card with
its source, a coloured edge for its status and label / value rows).

Presentation only: tables stay st.dataframe (sort, copy, select, export) and buttons stay Streamlit buttons (a click
inside HTML cannot reach the app), so a page draws its cards with these and keeps its tables and actions around them.

The builders return HTML strings (escaped; `Html` marks a value that is already HTML) so they can be tested without
Streamlit; `show` draws them, with the stylesheet, in one st.html block.
"""
import html

import streamlit as st

# Tone → colour. Streamlit's badge colour names map onto them, so `ip_profile.badges` and friends need no change.
TONES = {"good": "#16a34a", "bad": "#dc2626", "warn": "#ea580c", "info": "#4c68fd", "special": "#7c3aed",
         "neutral": "#64748b"}
STREAMLIT_COLOURS = {"green": "good", "red": "bad", "orange": "warn", "blue": "info", "violet": "special",
                     "gray": "neutral", "grey": "neutral", "primary": "info"}
STATUS_TONES = {"valid": "good", "unauthorized": "bad", "invalid": "bad", "expired": "bad", "unknown": "neutral",
                "not found": "neutral", "private as (collector-local)": "warn"}

CSS = """
<style>
.dt{--dt-line:rgba(127,127,127,.28);--dt-soft:rgba(127,127,127,.08);--dt-mute:rgba(127,127,127,.95);
 --dt-accent:#4c68fd;font-size:14px;line-height:1.45;color:inherit}
.dt *{box-sizing:border-box}
.dt .hero{display:flex;flex-wrap:wrap;gap:12px 20px;align-items:center;justify-content:space-between;padding:14px 18px;
 border:1px solid var(--dt-line);border-radius:14px;
 background:linear-gradient(135deg,rgba(76,104,253,.16),rgba(20,184,166,.07) 60%,transparent)}
.dt .hero .who{min-width:0;flex:1 1 320px}
.dt .hero + .stats,.dt .hero + .card,.dt .stats + .card,.dt .card + .card{margin-top:10px}
.dt .eyebrow{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--dt-mute)}
.dt .hero h3{margin:2px 0 2px;padding:0;font-size:24px;font-weight:700;line-height:1.2;overflow-wrap:anywhere;
 font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.dt .hero h3.plain{font-family:inherit;font-size:20px}
.dt .hero .sub{color:var(--dt-mute);font-size:13px}
.dt .hero .note{flex-basis:100%;font-size:13px;padding-top:10px;border-top:1px solid var(--dt-line)}
.dt .hero .note b{font-weight:700}
.dt .pills{display:flex;flex-wrap:wrap;gap:6px;justify-content:flex-end}
.dt .pill{display:inline-flex;align-items:center;gap:5px;padding:2px 10px;border-radius:999px;font-size:12px;
 font-weight:600;white-space:nowrap;color:var(--dt-tone);border:1px solid var(--dt-tone);
 background:color-mix(in srgb,var(--dt-tone) 14%,transparent)}
.dt .pill:before{content:"";width:6px;height:6px;border-radius:50%;background:var(--dt-tone)}
.dt .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.dt .stat{border:1px solid var(--dt-line);border-radius:12px;padding:10px 14px;background:var(--dt-soft);min-width:0}
.dt .stat small{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--dt-mute);
 white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dt .stat b{font-size:26px;font-weight:700;line-height:1.2;color:var(--dt-tone,inherit)}
.dt .stat b.long{display:block;font-size:17px;line-height:1.3;overflow-wrap:anywhere}
.dt .stat i{font-style:normal;font-size:12px;color:var(--dt-mute);margin-left:4px}
.dt .stat .sub{margin-top:4px;font-size:12px;color:var(--dt-mute);overflow-wrap:anywhere}
.dt .stat .sub .pill{font-size:11px;padding:0 8px}
.dt .stat .meter{height:4px;border-radius:2px;background:var(--dt-line);margin-top:6px;overflow:hidden}
.dt .stat .meter span{display:block;height:100%;background:var(--dt-tone,var(--dt-accent))}
.dt .card{border:1px solid var(--dt-line);border-left:5px solid var(--dt-tone,var(--dt-line));border-radius:12px;
 overflow:hidden;margin-bottom:4px}
.dt .card header{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;padding:9px 12px;background:var(--dt-soft)}
.dt .card header .t{flex:1 1 240px;font-weight:700;min-width:0}
.dt .card header .t small{font-weight:400;font-size:12px;color:var(--dt-mute);margin-left:6px}
.dt .card .lead{padding:9px 12px;border-top:1px solid var(--dt-line);overflow-wrap:anywhere}
.dt .card .empty{padding:10px 12px;color:var(--dt-mute);border-top:1px solid var(--dt-line);font-size:13px}
.dt .row{display:grid;grid-template-columns:150px 1fr;gap:10px;padding:6px 12px;border-top:1px solid var(--dt-line)}
.dt .k{font-size:12.5px;color:var(--dt-mute)}
.dt .k[title]{cursor:help;text-decoration:underline dotted var(--dt-line)}
.dt .v{min-width:0;overflow-wrap:anywhere}
.dt .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.dt .chips{display:flex;flex-wrap:wrap;gap:4px}
.dt .chip{padding:1px 8px;border-radius:6px;border:1px solid var(--dt-line);background:var(--dt-soft);font-size:12.5px}
.dt .chip.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.dt .muted{color:var(--dt-mute)}
.dt .path{display:flex;flex-wrap:wrap;gap:4px 6px;align-items:center;padding:7px 12px;border-top:1px solid var(--dt-line)}
.dt .path .arrow{color:var(--dt-mute);font-size:12px}
.dt .path .why{flex-basis:100%;font-size:12px;color:var(--dt-mute)}
</style>
"""


class Html(str):
    """Text that is already HTML (made by these builders): not escaped again."""


def _e(value):
    return value if isinstance(value, Html) else html.escape("" if value is None else str(value))


def _filled(value):
    return value is not None and str(value).strip() not in ("", "nan", "NaT", "None", "<NA>")


def tone_of(name):
    """A tone from a tone name, a Streamlit colour name or a status word; "neutral" when unknown."""
    key = str(name or "").strip().lower()
    return key if key in TONES else STREAMLIT_COLOURS.get(key) or STATUS_TONES.get(key, "neutral")


SEVERITY_TONES = {"critical": "bad", "high": "bad", "medium-high": "warn", "medium": "warn", "low": "info"}


def severity_tone(severity):
    """An alert severity's tone: Critical and High red, Medium-High and Medium orange, Low blue."""
    return SEVERITY_TONES.get(str(severity or "").strip().lower(), "neutral")


def score_tone(score, high=70, medium=40):
    """A 0–100 risk score's tone: red from `high`, orange from `medium`, green below; None when unknown."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if value != value:
        return None
    return "bad" if value >= high else "warn" if value >= medium else "good"


def _tone_style(tone):
    return f"--dt-tone:{TONES[tone_of(tone)]}" if tone else ""


def pill(text, tone="neutral", title=None):
    tip = f' title="{_e(title)}"' if title else ""
    return Html(f'<span class="pill" style="{_tone_style(tone)}"{tip}>{_e(text)}</span>')


def pills(items, left=False):
    """[(text, tone)] as a row of pills (right-aligned, as in a header; `left` for a row of its own)."""
    style = ' style="justify-content:flex-start"' if left else ""
    return Html(f'<div class="pills"{style}>' + "".join(pill(text, tone) for text, tone in items) + "</div>") \
        if items else Html("")


def chips(values, mono=False):
    values = [v for v in values if _filled(v)]
    css = "chip mono" if mono else "chip"
    return Html('<span class="chips">' + "".join(f'<span class="{css}">{_e(v)}</span>' for v in values) + "</span>")


def mono(text):
    return Html(f'<span class="mono">{_e(text)}</span>')


def hero(title, subtitle="", status=(), note="", note_label="Why it matters", eyebrow="", mono=True):
    """
    The summary bar on top of a profile: the thing (monospace for an address or a hash; `mono=False` for a sentence),
    what it is, its status pills, and one line on why it matters.
    """
    parts = ['<div class="hero"><div class="who">']
    if eyebrow:
        parts.append(f'<div class="eyebrow">{_e(eyebrow)}</div>')
    parts.append(f'<h3{"" if mono else " class=plain"}>{_e(title)}</h3>')
    if subtitle:
        parts.append(f'<div class="sub">{_e(subtitle)}</div>')
    parts.append("</div>" + pills(status))
    if note:
        parts.append(f'<div class="note"><b>{_e(note_label)}:</b> {_e(note)}</div>')
    parts.append("</div>")
    return Html("".join(parts))


def stat(label, value, unit="", help=None, tone=None, share=None, note=None):
    """
    A stat tile: an uppercase label, a big value with its unit, a thin bar when `share` (0..1) is given and an optional
    `note` under it (text, or a pill). A long value (text, not a number) is drawn smaller and wraps.
    """
    value = "–" if not _filled(value) else value
    tip = f' title="{_e(help)}"' if help else ""
    meter = f'<div class="meter"><span style="width:{max(0.0, min(1.0, share)) * 100:.0f}%"></span></div>' \
        if share is not None else ""
    big = ' class="long"' if len(str(value)) > 12 else ""
    sub = f'<div class="sub">{_e(note)}</div>' if _filled(note) else ""
    return Html(f'<div class="stat" style="{_tone_style(tone)}"{tip}><small>{_e(label)}</small>'
                f'<b{big}>{_e(value)}</b>{f"<i>{_e(unit)}</i>" if unit else ""}{meter}{sub}</div>')


def tile(container, label, value, delta=None, *, help=None, tone=None, unit="", share=None, note=None,
         delta_tone=None):
    """
    One stat tile drawn into `container` (a column): the drop-in for `container.metric(label, value, help=...)` where
    a link or button sits under it. `delta` is shown as a pill (in `delta_tone`, neutral by default).
    """
    if delta is not None and not note:
        note = pill(delta, delta_tone or "neutral")
    show(stats([stat(label, value, unit, help, tone, share, note)]), container=container)


def stats(tiles):
    return Html('<div class="stats">' + "".join(tiles) + "</div>")


def card(title, source="", rows=(), tone=None, status=(), lead="", empty="", body=""):
    """
    A fact card: title and source in its header with status pills on the right, a coloured edge for its tone, an
    optional lead line, then label / value rows (rows with no value are left out). `rows` are (label, value) or
    (label, value, help). With no lead and no row, `empty` says why.
    """
    shown = [row for row in rows if _filled(row[1])]
    head = (f'<header><div class="t">{_e(title)}{f"<small>{_e(source)}</small>" if source else ""}</div>'
            f"{pills(status)}</header>")
    extra, body = body, f'<div class="lead">{_e(lead)}</div>' if lead else ""
    if extra:   # paths bring their own padding; anything else is a lead line
        body += extra if str(extra).startswith('<div class="path">') else f'<div class="lead">{_e(extra)}</div>'
    for row in shown:
        tip = f' title="{_e(row[2])}"' if len(row) > 2 and row[2] else ""
        body += f'<div class="row"><div class="k"{tip}>{_e(row[0])}</div><div class="v">{_e(row[1])}</div></div>'
    if not body and empty:
        body = f'<div class="empty">{_e(empty)}</div>'
    return Html(f'<div class="card" style="{_tone_style(tone)}">{head}{body}</div>')


def block(*parts):
    """The parts in one styled block (what `show` draws)."""
    return CSS + '<div class="dt">' + "".join(parts) + "</div>"


def show(*parts, container=None):
    (container or st).html(block(*parts))


def section(title, count=None, source="", help=None, container=None):
    """A section's heading over a table or widgets (Streamlit markdown, so its help icon works): title, a count
    badge, its source."""
    text = (f'<span style="font-size:15px;font-weight:700">{_e(title)}</span>'
            + (f' <span style="font-size:12px;font-weight:700;padding:0 8px;border-radius:999px;'
               f'background:rgba(76,104,253,.18)">{count:,}</span>' if count is not None else "")
            + (f' <span style="font-size:12px;opacity:.75">{_e(source)}</span>' if source else ""))
    (container or st).markdown(text, help=help, unsafe_allow_html=True)


def bullets(lines):
    """Lines as a list; **bold** in a line is kept (the rest is escaped)."""
    import re
    items = "".join("<li>" + re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", _e(line)) + "</li>" for line in lines)
    return Html(f'<ul style="margin:0;padding-left:18px">{items}</ul>')


def group(title, help=None, container=None):
    """A page group's heading (bigger than `section`, with a rule above): Overview, Alerts, Infrastructure…"""
    (container or st).markdown(
        f'<div style="font-size:20px;font-weight:700;border-top:1px solid rgba(127,127,127,.28);padding-top:14px;'
        f'margin-top:10px">{_e(title)}</div>', help=help, unsafe_allow_html=True)


def path(steps, note=""):
    """One chain, e.g. domain → IP → prefix → origin network: `steps` are text (a chip), Html (a pill) or None (left
    out), joined by arrows, with an optional note under it. Goes into a card's `body`."""
    parts = [step if isinstance(step, Html) else chips([step], mono=True) for step in steps if _filled(step)]
    why = f'<span class="why">{_e(note)}</span>' if note else ""
    return Html('<div class="path">' + '<span class="arrow">→</span>'.join(parts) + why + "</div>")
