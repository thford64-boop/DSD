"""
dsd/ui/widgets/common.py
=========================
Shared reusable widgets used throughout DSD:
- StatCard: metric display card for the dashboard
- SeverityBadge: coloured severity label
- SectionHeader: styled section heading
- EthicsNotice: authorization reminder banner
"""

from PySide6.QtWidgets import (
    QFrame, QLabel, QVBoxLayout, QHBoxLayout, QWidget,
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont


# ------------------------------------------------------------------ #
#  StatCard                                                             #
# ------------------------------------------------------------------ #

class StatCard(QFrame):
    """
    A simple metric card showing an icon, number, and label.

    Used on the dashboard to display at-a-glance statistics.
    """

    def __init__(
        self,
        icon: str,
        value: str,
        label: str,
        accent_colour: str = "#89b4fa",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("card")
        self.setMinimumSize(150, 110)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(4)

        icon_lbl = QLabel(icon)
        icon_lbl.setFont(QFont("Segoe UI Emoji", 24))
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignLeft)

        self._value_lbl = QLabel(value)
        font = QFont("Segoe UI", 26, QFont.Weight.Bold)
        self._value_lbl.setFont(font)
        self._value_lbl.setStyleSheet(f"color: {accent_colour}; background: transparent;")

        self._label_lbl = QLabel(label)
        self._label_lbl.setFont(QFont("Segoe UI", 10))
        self._label_lbl.setStyleSheet("color: #a6adc8; background: transparent;")

        layout.addWidget(icon_lbl)
        layout.addWidget(self._value_lbl)
        layout.addWidget(self._label_lbl)
        layout.addStretch()

    def set_value(self, value: str) -> None:
        """Update the displayed metric value."""
        self._value_lbl.setText(value)


# ------------------------------------------------------------------ #
#  SeverityBadge                                                        #
# ------------------------------------------------------------------ #

_SEV_STYLES = {
    "critical": "background-color:#e74c3c; color:white; border-radius:4px; padding:2px 8px; font-weight:bold;",
    "warning":  "background-color:#f39c12; color:white; border-radius:4px; padding:2px 8px; font-weight:bold;",
    "info":     "background-color:#2980b9; color:white; border-radius:4px; padding:2px 8px; font-weight:bold;",
}


class SeverityBadge(QLabel):
    """A small coloured badge showing a severity level."""

    def __init__(self, severity: str, parent: QWidget | None = None) -> None:
        super().__init__(severity.upper(), parent)
        self.setStyleSheet(_SEV_STYLES.get(severity.lower(), _SEV_STYLES["info"]))
        self.setFont(QFont("Segoe UI", 9))
        self.setFixedHeight(22)


# ------------------------------------------------------------------ #
#  SectionHeader                                                        #
# ------------------------------------------------------------------ #

class SectionHeader(QLabel):
    """A styled section heading label."""

    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setObjectName("section_header")
        self.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))


# ------------------------------------------------------------------ #
#  EthicsNotice                                                         #
# ------------------------------------------------------------------ #

class EthicsNotice(QFrame):
    """
    Authorization reminder banner shown at the top of scan/capture pages.

    Reminds users that DSD must only be used on systems they own
    or have explicit written permission to assess.
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setStyleSheet(
            "QFrame { background-color: #2d2a1e; border: 1px solid #f39c12; "
            "border-radius: 6px; padding: 4px; }"
        )

        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)

        icon = QLabel("⚠️")
        icon.setFont(QFont("Segoe UI Emoji", 14))
        icon.setStyleSheet("background: transparent; border: none;")

        text = QLabel(
            "<b>Authorization Required:</b> Use DSD only on networks and systems "
            "that <b>you own</b> or have <b>explicit written permission</b> to assess. "
            "Unauthorized scanning may violate computer-fraud laws."
        )
        text.setWordWrap(True)
        text.setStyleSheet("color: #f39c12; background: transparent; border: none;")
        text.setFont(QFont("Segoe UI", 10))

        layout.addWidget(icon)
        layout.addWidget(text, 1)


# ------------------------------------------------------------------ #
#  LoadingOverlay                                                        #
# ------------------------------------------------------------------ #

class LoadingOverlay(QFrame):
    """Semi-transparent overlay with a status message while work is in progress."""

    def __init__(self, message: str = "Working…", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setStyleSheet(
            "QFrame { background-color: rgba(0,0,0,0.6); border-radius: 8px; }"
        )

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        spinner = QLabel("⏳")
        spinner.setFont(QFont("Segoe UI Emoji", 32))
        spinner.setAlignment(Qt.AlignmentFlag.AlignCenter)
        spinner.setStyleSheet("background: transparent;")

        self._msg_lbl = QLabel(message)
        self._msg_lbl.setFont(QFont("Segoe UI", 13))
        self._msg_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._msg_lbl.setStyleSheet("color: white; background: transparent;")

        layout.addWidget(spinner)
        layout.addWidget(self._msg_lbl)

    def set_message(self, msg: str) -> None:
        self._msg_lbl.setText(msg)
