"""
dsd/utils/theme.py
==================
Theme management for DSD.

Provides a Catppuccin-inspired dark/light palette system and a
ThemeManager that applies Qt stylesheets and persists the user's choice.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from PySide6.QtWidgets import QApplication

logger = logging.getLogger(__name__)

# ------------------------------------------------------------------ #
#  Palettes                                                             #
# ------------------------------------------------------------------ #

PALETTES: dict[str, dict[str, str]] = {
    "mocha": {
        # Catppuccin Mocha (dark)
        "base":     "#1e1e2e",
        "mantle":   "#181825",
        "crust":    "#11111b",
        "surface0": "#313244",
        "surface1": "#45475a",
        "surface2": "#585b70",
        "overlay0": "#6c7086",
        "overlay1": "#7f849c",
        "overlay2": "#9399b2",
        "subtext":  "#a6adc8",
        "text":     "#cdd6f4",
        "lavender": "#b4befe",
        "blue":     "#89b4fa",
        "sapphire": "#74c7ec",
        "sky":      "#89dceb",
        "teal":     "#94e2d5",
        "green":    "#a6e3a1",
        "yellow":   "#f9e2af",
        "peach":    "#fab387",
        "maroon":   "#eba0ac",
        "red":      "#f38ba8",
        "mauve":    "#cba6f7",
        "pink":     "#f5c2e7",
        "flamingo": "#f2cdcd",
        "rosewater":"#f5e0dc",
    },
    "latte": {
        # Catppuccin Latte (light)
        "base":     "#eff1f5",
        "mantle":   "#e6e9ef",
        "crust":    "#dce0e8",
        "surface0": "#ccd0da",
        "surface1": "#bcc0cc",
        "surface2": "#acb0be",
        "overlay0": "#9ca0b0",
        "overlay1": "#8c8fa1",
        "overlay2": "#7c7f93",
        "subtext":  "#6c6f85",
        "text":     "#4c4f69",
        "lavender": "#7287fd",
        "blue":     "#1e66f5",
        "sapphire": "#209fb5",
        "sky":      "#04a5e5",
        "teal":     "#179299",
        "green":    "#40a02b",
        "yellow":   "#df8e1d",
        "peach":    "#fe640b",
        "maroon":   "#e64553",
        "red":      "#d20f39",
        "mauve":    "#8839ef",
        "pink":     "#ea76cb",
        "flamingo": "#dd7878",
        "rosewater":"#dc8a78",
    },
}

THEME_LABELS: dict[str, str] = {
    "mocha": "Dark (Mocha)",
    "latte": "Light (Latte)",
}

# Module-level active palette (defaults to dark)
active_palette: dict[str, str] = PALETTES["mocha"]


# ------------------------------------------------------------------ #
#  Stylesheet builder                                                   #
# ------------------------------------------------------------------ #

def _build_stylesheet(p: dict[str, str]) -> str:
    """Build a Qt stylesheet from a palette dict."""
    return f"""
QMainWindow, QDialog, QWidget {{
    background-color: {p['base']};
    color: {p['text']};
    font-family: "Segoe UI", "SF Pro Display", sans-serif;
}}

QFrame#card {{
    background-color: {p['surface0']};
    border: 1px solid {p['surface1']};
    border-radius: 8px;
}}

QFrame#nav_panel {{
    background-color: {p['mantle']};
    border-right: 1px solid {p['surface0']};
}}

QTabWidget::pane {{
    border: none;
    background: {p['base']};
}}

QTabBar::tab {{
    background: {p['mantle']};
    color: {p['subtext']};
    padding: 8px 16px;
    border: none;
    border-bottom: 2px solid transparent;
}}

QTabBar::tab:selected {{
    color: {p['text']};
    border-bottom: 2px solid {p['blue']};
    background: {p['base']};
}}

QPushButton {{
    background-color: {p['surface0']};
    color: {p['text']};
    border: 1px solid {p['surface1']};
    border-radius: 6px;
    padding: 6px 14px;
}}

QPushButton:hover {{
    background-color: {p['surface1']};
    border-color: {p['blue']};
}}

QPushButton:pressed {{
    background-color: {p['surface2']};
}}

QPushButton#primary {{
    background-color: {p['blue']};
    color: {p['base']};
    border: none;
    font-weight: bold;
}}

QPushButton#primary:hover {{
    background-color: {p['lavender']};
}}

QLineEdit, QTextEdit, QPlainTextEdit, QComboBox {{
    background-color: {p['surface0']};
    color: {p['text']};
    border: 1px solid {p['surface1']};
    border-radius: 6px;
    padding: 5px 8px;
    selection-background-color: {p['blue']};
    selection-color: {p['base']};
}}

QComboBox::drop-down {{
    border: none;
    padding-right: 8px;
}}

QTableWidget {{
    background-color: {p['base']};
    color: {p['text']};
    gridline-color: {p['surface0']};
    border: 1px solid {p['surface0']};
    border-radius: 6px;
}}

QTableWidget::item:selected {{
    background-color: {p['surface1']};
    color: {p['text']};
}}

QHeaderView::section {{
    background-color: {p['mantle']};
    color: {p['subtext']};
    border: none;
    border-bottom: 1px solid {p['surface0']};
    padding: 6px 8px;
    font-weight: bold;
}}

QScrollBar:vertical {{
    background: {p['mantle']};
    width: 8px;
    border-radius: 4px;
}}

QScrollBar::handle:vertical {{
    background: {p['surface2']};
    border-radius: 4px;
}}

QScrollBar:horizontal {{
    background: {p['mantle']};
    height: 8px;
    border-radius: 4px;
}}

QScrollBar::handle:horizontal {{
    background: {p['surface2']};
    border-radius: 4px;
}}

QLabel#section_header {{
    color: {p['text']};
    font-weight: bold;
}}

QStatusBar {{
    background-color: {p['mantle']};
    color: {p['subtext']};
    border-top: 1px solid {p['surface0']};
}}

QSplitter::handle {{
    background: {p['surface0']};
}}

QProgressBar {{
    background: {p['surface0']};
    border: 1px solid {p['surface1']};
    border-radius: 4px;
    text-align: center;
    color: {p['text']};
}}

QProgressBar::chunk {{
    background: {p['blue']};
    border-radius: 3px;
}}

QMessageBox {{
    background-color: {p['base']};
    color: {p['text']};
}}
"""


# ------------------------------------------------------------------ #
#  ThemeManager                                                         #
# ------------------------------------------------------------------ #

_SETTINGS_KEY = "theme"


class ThemeManager:
    """
    Manages theme selection, persistence, and application for DSD.

    Usage::

        theme_mgr = ThemeManager(app)
        theme_mgr.apply_saved_theme()        # on startup
        theme_mgr.apply_theme("latte")       # on user change
        key = theme_mgr.current_theme()      # "mocha" | "latte"
    """

    def __init__(self, app: "QApplication") -> None:
        self._app = app
        self._current: str = "mocha"
        self._db = None  # set later via set_db()

    def set_db(self, db) -> None:
        """Attach a DatabaseManager so theme preference can be persisted there too."""
        self._db = db

    # ---------------------------------------------------------------- #

    def current_theme(self) -> str:
        """Return the key of the currently active theme."""
        return self._current

    def apply_theme(self, key: str) -> None:
        """Apply a palette by key and save the preference."""
        global active_palette

        if key not in PALETTES:
            logger.warning("Unknown theme key %r; falling back to mocha", key)
            key = "mocha"

        self._current = key
        active_palette = PALETTES[key]
        self._app.setStyleSheet(_build_stylesheet(active_palette))
        self._save_preference(key)
        logger.debug("Theme applied: %s", key)

    def apply_saved_theme(self) -> None:
        """Load and apply the persisted theme (falls back to mocha)."""
        key = self._load_preference()
        self.apply_theme(key)

    # ---------------------------------------------------------------- #
    #  Persistence (Qt QSettings)                                       #
    # ---------------------------------------------------------------- #

    def _load_preference(self) -> str:
        try:
            from PySide6.QtCore import QSettings
            qs = QSettings("DSD Project", "DSD")
            return str(qs.value(_SETTINGS_KEY, "mocha"))
        except Exception:
            return "mocha"

    def _save_preference(self, key: str) -> None:
        try:
            from PySide6.QtCore import QSettings
            qs = QSettings("DSD Project", "DSD")
            qs.setValue(_SETTINGS_KEY, key)
        except Exception:
            pass
        if self._db is not None:
            try:
                self._db.set_setting(_SETTINGS_KEY, key)
            except Exception:
                pass
