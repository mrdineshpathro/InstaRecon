"""
InstaRecon UI package.

Rich-based presentation layer:

* banner  - pyfiglet ASCII banner with an Instagram-style gradient
* footer  - developer attribution, ethical warning and QR code
* display - all report tables, panels, spinners and progress bars
"""

from ui.banner import render_banner
from ui.footer import render_footer, render_qr
from ui.display import DisplayManager

__all__ = ["render_banner", "render_footer", "render_qr", "DisplayManager"]
