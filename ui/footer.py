"""
InstaRecon - footer, developer links and Buy-Me-a-Coffee QR code.

* :func:`render_footer` - attribution box with clickable links plus the
  mandatory "educational / ethical OSINT use only" warning.
* :func:`render_qr`     - renders ``assets/bmc_qr.png`` in the terminal
  using Unicode half-block pixels (Pillow powered), which works in any
  modern terminal without needing sixel/kitty graphics support.
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from config import (
    APP_NAME,
    BMC_URL,
    ETHICS_WARNING,
    GITHUB_URL,
    INSTAGRAM_URL,
    QR_IMAGE,
    VERSION,
)

# Clickable developer links shown in the footer box.
LINKS: list[tuple[str, str]] = [
    ("GitHub", GITHUB_URL),
    ("Instagram", INSTAGRAM_URL),
    ("Buy Me a Coffee", BMC_URL),
]


def render_footer(console: Console, compact: bool = False) -> None:
    """Print the attribution / links / ethics-warning box."""
    body = Text(justify="left")
    body.append(f"{APP_NAME} v{VERSION}\n", style="bold bright_magenta")
    body.append("Developer & author: Dinesh Pathro\n\n", style="dim")

    for label, url in LINKS:
        body.append(f"  {label:<17}", style="bold white")
        body.append(url, style="underline bright_cyan link " + url)
        body.append("\n")

    if not compact:
        body.append("\n")
        body.append(f"  {ETHICS_WARNING}", style="bold bright_yellow")

    console.print(
        Panel(
            body,
            title="[bold magenta]About / Support[/]",
            title_align="left",
            border_style="magenta",
            padding=(0, 2),
        )
    )


def render_qr(
    console: Console,
    path: Path | str = QR_IMAGE,
    width: int = 46,
    caption: str = "Scan to Buy Me a Coffee ☕",
) -> None:
    """Render the QR PNG as half-block characters inside a panel."""
    qr_path = Path(path)
    if not qr_path.exists():
        console.print(
            f"[yellow][!] QR image not found at {qr_path}[/]"
        )
        return

    try:
        art = _halfblock_image(qr_path, width=width)
    except Exception as exc:  # pragma: no cover - Pillow missing/corrupt
        console.print(f"[yellow][!] Could not render QR: {exc}[/]")
        return

    console.print()
    console.print(
        Panel(
            art,
            title=f"[bold yellow]{caption}[/]",
            title_align="center",
            border_style="yellow",
            padding=(0, 1),
        )
    )
    console.print(
        Text(f"  {BMC_URL}", style="underline bright_cyan link " + BMC_URL,
             justify="center")
    )
    console.print()


# --------------------------------------------------------------------------
# Half-block renderer (Pillow)
# --------------------------------------------------------------------------
def _halfblock_image(path: Path, width: int = 46) -> Text:
    """Convert an image into a ``Text`` of ▀ half-block pixels.

    Each terminal cell shows two vertically stacked pixels: the top pixel
    becomes the foreground colour and the bottom pixel the background of
    the ``▀`` glyph - a universally supported way to draw images.
    """
    from PIL import Image  # imported lazily (footer stays import-cheap)

    if width % 2:
        width += 1  # pair rows cleanly

    with Image.open(path) as img:
        img = img.convert("RGB")
        # Keep the source aspect ratio: cells are ~2x taller than wide,
        # so a square image needs width x width pixels.
        width_px = width
        height_px = width  # square source (QR); keeps cells square-ish
        resized = img.resize((width_px, height_px), Image.Resampling.BOX)
        pixels = resized.load()

        text = Text(no_wrap=True)
        for y in range(0, height_px - 1, 2):
            for x in range(width_px):
                top = _quantise(pixels[x, y])
                bottom = _quantise(pixels[x, y + 1])
                text.append(
                    "▀",
                    style=(
                        f"rgb({top[0]},{top[1]},{top[2]}) "
                        f"on rgb({bottom[0]},{bottom[1]},{bottom[2]})"
                    ),
                )
            if y + 2 < height_px - 1:
                text.append("\n")
    return text


def _quantise(rgb: tuple[int, int, int]) -> tuple[int, int, int]:
    """Snap blur artefacts to pure black/white while keeping brand colour.

    Instagram QR codes carry a coloured logo in the middle - those pixels
    keep their colour so the QR still looks like the original artwork.
    """
    r, g, b = rgb
    luminance = 0.299 * r + 0.587 * g + 0.114 * b
    saturation = max(r, g, b) - min(r, g, b)

    if luminance < 110:
        return (0, 0, 0)            # QR module - black
    if saturation > 70:             # coloured logo / accent pixels
        return (r, g, b)
    return (255, 255, 255)          # quiet zone - white
