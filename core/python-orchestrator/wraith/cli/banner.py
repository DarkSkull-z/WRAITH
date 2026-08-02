"""ASCII banner shown on interactive runs."""

BANNER = r"""
 _    __   __ ___ _      _
| |   \ \ / /| _ \ |    /_\  _ __  _ __
| |__  \ V / |  _/ |__ / _ \| ' \| '  \
|____|  \_/  |_| |____/_/ \_\_|_|_|_|_|_|
"""

TAGLINE = "phantom-grade web recon & vuln detection"


def render_banner() -> str:
    return f"\033[38;5;48m{BANNER}\033[0m\033[38;5;245m{TAGLINE}\033[0m"
