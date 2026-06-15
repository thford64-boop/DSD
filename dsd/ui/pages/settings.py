"""
dsd/ui/pages/settings.py
=========================
Settings page.

Provides:
- Theme switching (Dark / Light)
- Database location info, "open data folder", and "clear all data"
- About / version information
"""

import logging
from typing import TYPE_CHECKING

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QComboBox, QFrame, QScrollArea, QMessageBox,
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont

from dsd import __version__, __author__
from dsd.ui.widgets.common import SectionHeader, EthicsNotice
from dsd.utils import theme
from dsd.utils.helpers import open_path_in_explorer

if TYPE_CHECKING:
    from dsd.core.database import DatabaseManager
    from dsd.utils.theme import ThemeManager

logger = logging.getLogger(__name__)


class SettingsPage(QScrollArea):
    """Application settings & preferences page."""

    def __init__(
        self,
        db: "DatabaseManager",
        theme_manager: "ThemeManager",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._db = db
        self._theme = theme_manager

        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        self.setWidget(container)
        self._layout = QVBoxLayout(container)
        self._layout.setContentsMargins(0, 0, 16, 16)
        self._layout.setSpacing(16)

        self._build_ui()

    # ------------------------------------------------------------------ #
    #  UI construction                                                      #
    # ------------------------------------------------------------------ #

    def _build_ui(self) -> None:
        layout = self._layout

        title = QLabel("Settings")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        layout.addWidget(title)

        # ---- Appearance ----
        layout.addWidget(SectionHeader("Appearance"))
        layout.addWidget(self._build_appearance_card())

        # ---- Data management ----
        layout.addWidget(SectionHeader("Data"))
        layout.addWidget(self._build_data_card())

        # ---- About ----
        layout.addWidget(SectionHeader("About"))
        layout.addWidget(self._build_about_card())

        layout.addWidget(EthicsNotice())
        layout.addStretch()

    def _build_appearance_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        outer = QVBoxLayout(card)
        outer.setContentsMargins(16, 12, 16, 12)
        outer.setSpacing(6)

        row = QHBoxLayout()
        row.setSpacing(12)

        theme_lbl = QLabel("Theme:")
        theme_lbl.setFont(QFont("Segoe UI", 10))
        theme_lbl.setFixedWidth(60)

        self._theme_combo = QComboBox()
        self._theme_keys = list(theme.PALETTES.keys())
        for key in self._theme_keys:
            self._theme_combo.addItem(theme.THEME_LABELS.get(key, key.title()), key)

        current = self._theme.current_theme()
        if current in self._theme_keys:
            self._theme_combo.setCurrentIndex(self._theme_keys.index(current))
        self._theme_combo.currentIndexChanged.connect(self._on_theme_changed)
        self._theme_combo.setMinimumWidth(200)

        row.addWidget(theme_lbl)
        row.addWidget(self._theme_combo)
        row.addStretch()

        outer.addLayout(row)

        note = QLabel(
            "Most of the interface updates immediately. A few elements "
            "(e.g. the colour accents on the Dashboard stat cards) pick "
            "up the new theme fully after restarting DSD."
        )
        note.setFont(QFont("Segoe UI", 9))
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {theme.active_palette['subtext']}; background: transparent;")
        outer.addWidget(note)

        return card

    def _build_data_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        outer = QVBoxLayout(card)
        outer.setContentsMargins(16, 12, 16, 12)
        outer.setSpacing(8)

        path_lbl = QLabel(f"Database location:\n{self._db.db_path}")
        path_lbl.setFont(QFont("Segoe UI", 10))
        path_lbl.setWordWrap(True)
        outer.addWidget(path_lbl)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)

        open_btn = QPushButton("📂  Open Data Folder")
        open_btn.setMinimumHeight(36)
        open_btn.clicked.connect(self._open_data_folder)

        clear_btn = QPushButton("🗑  Clear All Data")
        clear_btn.setMinimumHeight(36)
        clear_btn.setStyleSheet(f"QPushButton {{ color: {theme.active_palette['red']}; }}")
        clear_btn.clicked.connect(self._clear_all_data)

        btn_row.addWidget(open_btn)
        btn_row.addWidget(clear_btn)
        btn_row.addStretch()

        outer.addLayout(btn_row)
        return card

    def _build_about_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        outer = QVBoxLayout(card)
        outer.setContentsMargins(16, 12, 16, 12)
        outer.setSpacing(4)

        name_lbl = QLabel("🛡  DSD — Defensive Security Dashboard")
        name_lbl.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))

        ver_lbl = QLabel(f"Version {__version__}   ·   {__author__}")
        ver_lbl.setFont(QFont("Segoe UI", 10))
        ver_lbl.setStyleSheet(f"color: {theme.active_palette['subtext']}; background: transparent;")

        desc_lbl = QLabel(
            "DSD combines network scanning (via Nmap), packet capture "
            "analysis (via Scapy), and a built-in recommendation engine "
            "to help you understand and harden the systems you are "
            "authorised to assess. Reports can be exported as Markdown, "
            "HTML, or PDF from the Recommendations page."
        )
        desc_lbl.setFont(QFont("Segoe UI", 10))
        desc_lbl.setWordWrap(True)

        outer.addWidget(name_lbl)
        outer.addWidget(ver_lbl)
        outer.addWidget(desc_lbl)
        return card

    # ------------------------------------------------------------------ #
    #  Actions                                                              #
    # ------------------------------------------------------------------ #

    def _on_theme_changed(self, index: int) -> None:
        key = self._theme_combo.itemData(index)
        if key:
            self._theme.apply_theme(key)

    def _open_data_folder(self) -> None:
        try:
            open_path_in_explorer(str(self._db.db_path.parent))
        except Exception:
            logger.exception("Failed to open data folder")
            QMessageBox.warning(
                self, "Could Not Open Folder",
                f"Could not open the data folder.\nLocation:\n{self._db.db_path.parent}",
            )

    def _clear_all_data(self) -> None:
        reply = QMessageBox.question(
            self,
            "Clear All Data",
            "This will permanently delete all scans, packet captures, "
            "discovered hosts, and recommendations stored by DSD.\n\n"
            "This cannot be undone. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._db.clear_all_data()
            QMessageBox.information(
                self, "Data Cleared",
                "All stored scans, captures, and recommendations have been deleted.",
            )
