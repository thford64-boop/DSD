"""
dsd/ui/pages/dashboard.py
==========================
Dashboard overview page.

Shows:
- Four stat cards (scans, captures, hosts, recommendations)
- Recent scan list
- Recent capture list
- Quick-action buttons
"""

from typing import Callable, TYPE_CHECKING

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QFrame, QScrollArea, QSizePolicy,
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont

from dsd.ui.widgets.common import StatCard, SectionHeader, EthicsNotice
from dsd.utils.helpers import format_dt

if TYPE_CHECKING:
    from dsd.core.database import DatabaseManager


class DashboardPage(QScrollArea):
    """
    Main dashboard page showing system overview and quick stats.
    """

    def __init__(
        self,
        db: "DatabaseManager",
        navigate_cb: Callable[[int], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._db = db
        self._nav = navigate_cb

        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        self.setWidget(container)
        self._layout = QVBoxLayout(container)
        self._layout.setContentsMargins(0, 0, 16, 16)
        self._layout.setSpacing(16)

        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        layout = self._layout

        # Page title
        title = QLabel("Dashboard")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        layout.addWidget(title)

        # Ethics notice
        layout.addWidget(EthicsNotice())

        # ---- Stat cards row ----
        cards_row = QHBoxLayout()
        cards_row.setSpacing(12)

        self._card_scans = StatCard("🔍", "0", "Total Scans", "#89b4fa")
        self._card_captures = StatCard("📦", "0", "Packet Captures", "#a6e3a1")
        self._card_hosts = StatCard("🖥", "0", "Unique Hosts", "#fab387")
        self._card_recs = StatCard("🔒", "0", "Recommendations", "#f38ba8")

        for card in (self._card_scans, self._card_captures, self._card_hosts, self._card_recs):
            cards_row.addWidget(card)

        layout.addLayout(cards_row)

        # ---- Quick actions ----
        actions_row = QHBoxLayout()
        actions_row.setSpacing(12)

        btn_scan = QPushButton("➕  New Network Scan")
        btn_scan.setMinimumHeight(40)
        btn_scan.clicked.connect(lambda: self._nav(1))

        btn_cap = QPushButton("📂  Import Packet Capture")
        btn_cap.setMinimumHeight(40)
        btn_cap.clicked.connect(lambda: self._nav(2))

        btn_report = QPushButton("📄  View Recommendations")
        btn_report.setMinimumHeight(40)
        btn_report.clicked.connect(lambda: self._nav(3))

        for btn in (btn_scan, btn_cap, btn_report):
            actions_row.addWidget(btn)
        actions_row.addStretch()

        layout.addLayout(actions_row)

        # ---- Recent scans ----
        layout.addWidget(SectionHeader("Recent Scans"))

        self._scan_table = self._make_table(
            ["Target", "Profile", "Status", "Hosts", "Date"]
        )
        self._scan_table.setMaximumHeight(200)
        layout.addWidget(self._scan_table)

        # ---- Recent captures ----
        layout.addWidget(SectionHeader("Recent Packet Captures"))

        self._cap_table = self._make_table(
            ["Filename", "Packets", "Date"]
        )
        self._cap_table.setMaximumHeight(180)
        layout.addWidget(self._cap_table)

        # ---- System info ----
        layout.addWidget(SectionHeader("System Status"))
        self._status_frame = QFrame()
        self._status_frame.setObjectName("card")
        status_layout = QVBoxLayout(self._status_frame)
        status_layout.setContentsMargins(16, 12, 16, 12)
        status_layout.setSpacing(6)

        self._nmap_lbl = QLabel()
        self._scapy_lbl = QLabel()
        self._reportlab_lbl = QLabel()

        for lbl in (self._nmap_lbl, self._scapy_lbl, self._reportlab_lbl):
            lbl.setFont(QFont("Segoe UI", 10))
            lbl.setStyleSheet("background: transparent;")
            status_layout.addWidget(lbl)

        layout.addWidget(self._status_frame)
        layout.addStretch()

    # ------------------------------------------------------------------ #

    def refresh(self) -> None:
        """Reload all dashboard data from the database."""
        stats = self._db.get_dashboard_stats()
        self._card_scans.set_value(str(stats["scans"]))
        self._card_captures.set_value(str(stats["captures"]))
        self._card_hosts.set_value(str(stats["unique_hosts"]))
        self._card_recs.set_value(str(stats["recommendations"]))

        # Populate scan table
        scans = self._db.get_scans(limit=10)
        self._scan_table.setRowCount(0)
        for row in scans:
            r = self._scan_table.rowCount()
            self._scan_table.insertRow(r)
            # Count hosts for this scan
            hosts = self._db.get_scan_hosts(row["id"])
            status_icon = {"running": "⏳", "completed": "✅", "error": "❌"}.get(
                row["status"], "❓"
            )
            items = [
                row["target"],
                row["profile"],
                f"{status_icon} {row['status']}",
                str(len(hosts)),
                format_dt(row["created_at"]),
            ]
            for col, text in enumerate(items):
                item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self._scan_table.setItem(r, col, item)

        # Populate capture table
        captures = self._db.get_captures(limit=10)
        self._cap_table.setRowCount(0)
        for row in captures:
            r = self._cap_table.rowCount()
            self._cap_table.insertRow(r)
            items = [
                row["filename"],
                f"{row['packet_count']:,}",
                format_dt(row["created_at"]),
            ]
            for col, text in enumerate(items):
                item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self._cap_table.setItem(r, col, item)

        # System status
        self._update_system_status()

    def _update_system_status(self) -> None:
        """Check which optional dependencies are available."""
        import shutil

        nmap = shutil.which("nmap") is not None
        self._nmap_lbl.setText(
            f"{'✅' if nmap else '❌'}  Nmap — "
            f"{'installed and ready' if nmap else 'not found — install Nmap to enable network scanning'}"
        )

        try:
            import scapy  # noqa: F401
            scapy_ok = True
        except ImportError:
            scapy_ok = False
        self._scapy_lbl.setText(
            f"{'✅' if scapy_ok else '❌'}  Scapy — "
            f"{'installed and ready' if scapy_ok else 'not found — run: pip install scapy'}"
        )

        try:
            import reportlab  # noqa: F401
            rl_ok = True
        except ImportError:
            rl_ok = False
        self._reportlab_lbl.setText(
            f"{'✅' if rl_ok else '⚠️'}  ReportLab — "
            f"{'installed (PDF export available)' if rl_ok else 'not found — run: pip install reportlab  (HTML/MD export still works)'}"
        )

    # ------------------------------------------------------------------ #

    @staticmethod
    def _make_table(headers: list[str]) -> QTableWidget:
        t = QTableWidget(0, len(headers))
        t.setHorizontalHeaderLabels(headers)
        t.horizontalHeader().setStretchLastSection(True)
        t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        t.verticalHeader().setVisible(False)
        t.setAlternatingRowColors(True)
        t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t.setShowGrid(False)
        return t
