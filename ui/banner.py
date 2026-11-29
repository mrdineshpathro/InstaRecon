"""
InstaRecon - ASCII banner (branding).

Renders "InstaRecon" with the pyfiglet ``slant`` font, coloured with an
Instagram-style gradient (magenta -> orange).  A static ASCII fallback is
used when pyfiglet is unavailable so the CLI never crashes on branding.
"""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from config import APP_NAME, ETHICAL_TAGLINE, TAGLINE, VERSION

# Instagram-inspired gradient stops (RGB).
_GRADIENT_STOPS: list[tuple[int, int, int]] = [
    (193, 53, 132),   # #C13584 - purple magenta
    (225, 48, 108),   # #E1306C - instagram pink
    (253, 29, 29),    # #FD1D1D - red
    (247, 119, 55),   # #F77737 - orange
    (245, 133, 41),   # #F58529 - amber
]

# Static fallback art (in case pyfiglet is missing).
_FALLBACK_ART = r"""
  ___ _____ _   ___  __
 / __|_   _/_\ | \ \/ /
 \__ \ | |/ _ \| |\/  /
 |___/ |_/_/ \_\_| \_/
"""


def _lerp(a: tuple[int, int, int], b: tuple[int, int, int],
          t: float) -> tuple[int, int, int]:
    """Linear interpolation between two RGB colours."""
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))  # type: ignore[return-value]


def color_at(t: float) -> str:
    """Return the gradient hex colour for normalised position ``t``."""
    t = max(0.0, min(1.0, t))
    segments = len(_GRADIENT_STOPS) - 1
    pos = t * segments
    index = min(int(pos), segments - 1)
    frac = pos - index
    r, g, b = _lerp(_GRADIENT_STOPS[index], _GRADIENT_STOPS[index + 1], frac)
    return f"#{r:02x}{g:02x}{b:02x}"


def _gradient_text(raw: str) -> Text:
    """Colourise ASCII art with a left-to-right Instagram gradient."""
    text = Text(no_wrap=True)
    lines = [line.rstrip() for line in raw.splitlines()]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    max_width = max((len(line) for line in lines), default=1) or 1

    for row, line in enumerate(lines):
        for col, char in enumerate(line):
            if char == " ":
                text.append(" ")
            else:
                # Blend column position with a slight row tilt so the
                # gradient feels diagonal like the Instagram mark.
                t = (col / max_width) * 0.85 + (row / max(len(lines), 1)) * 0.15
                text.append(char, style=f"bold {color_at(t)}")
        if row < len(lines) - 1:
            text.append("\n")
    return text


def render_banner(console: Console, show_tagline: bool = True) -> None:
    """Print the InstaRecon banner, gradient tagline and version."""
    try:
        import pyfiglet  # type: ignore

        art = pyfiglet.figlet_format(APP_NAME, font="slant")
    except Exception:
        art = _FALLBACK_ART

    console.print()
    console.print(_gradient_text(art))
    if show_tagline:
        subtitle = Text(justify="center")
        subtitle.append(TAGLINE, style="italic bright_white")
        subtitle.append("\n")
        subtitle.append(f"v{VERSION}  ·  ", style="dim")
        subtitle.append(ETHICAL_TAGLINE, style="bold bright_yellow")
        console.print(subtitle)
    console.print()
