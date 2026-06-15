"""
dsd/ui/pages/recommendations.py
================================
Security Recommendations page.

Displays all stored recommendations filtered by severity,
with export capability.
"""

import logging
from typing import Callable, TYPE_CHECKING

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QTextEdit, QSplitter, QComboBox,
    QFrame, QFileDialog, QMessageBox,
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QColor

from dsd.ui.widgets.common import SectionHeader
from dsd.core.reporter import Reporter
from dsd.utils.helpers import format_dt
from dsd.utils import theme

if TYPE_CHECKING:
    from dsd.core.database import DatabaseManager

logger = logging.getLogger(__name__)


def _sev_colour(severity: str) -> str:
    """Look up the current theme's colour for a severity level."""
    mapping = {"critical": "red", "warning": "peach", "info": "blue"}
    key = mapping.get(severity.lower(), "blue")
    return theme.active_palette.get(key, "#cdd6f4")


class RecommendationsPage(QWidget):
    """Shows all security recommendations from scans and captures."""

    def __init__(
        self,
        db: "DatabaseManager",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._db = db
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(12)

        title = QLabel("Security Recommendations")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        root.addWidget(title)

        # Filter + export bar
        bar = QHBoxLayout()
        bar.setSpacing(10)

        filter_lbl = QLabel("Filter:")
        filter_lbl.setFont(QFont("Segoe UI", 10))
        filter_lbl.setFixedWidth(45)

        self._severity_filter = QComboBox()
        self._severity_filter.addItems(["All", "Critical", "Warning", "Info"])
        self._severity_filter.setMinimumWidth(110)
        self._severity_filter.currentIndexChanged.connect(self.refresh)

        self._source_filter = QComboBox()
        self._source_filter.addItems(["All Sources", "Scan", "Capture"])
        self._source_filter.setMinimumWidth(120)
        self._source_filter.currentIndexChanged.connect(self.refresh)

        refresh_btn = QPushButton("🔄  Refresh")
        refresh_btn.setMinimumWidth(100)
        refresh_btn.clicked.connect(self.refresh)

        export_btn = QPushButton("📄  Export Report")
        export_btn.setMinimumWidth(130)
        export_btn.clicked.connect(self._export)

        bar.addWidget(filter_lbl)
        bar.addWidget(self._severity_filter)
        bar.addWidget(self._source_filter)
        bar.addWidget(refresh_btn)
        bar.addStretch()
        bar.addWidget(export_btn)

        root.addLayout(bar)

        # Summary row
        self._summary_lbl = QLabel()
        self._summary_lbl.setFont(QFont("Segoe UI", 10))
        self._summary_lbl.setStyleSheet("color: #a6adc8;")
        root.addWidget(self._summary_lbl)

        # Splitter: table + detail
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)

        # Recommendations table
        table_frame = QFrame()
        table_layout = QVBoxLayout(table_frame)
        table_layout.setContentsMargins(0, 0, 0, 0)
        table_layout.addWidget(SectionHeader("Findings"))

        self._table = QTableWidget(0, 5)
        self._table.setHorizontalHeaderLabels(
            ["Severity", "Title", "Source Type", "Source", "Date"]
        )
        self._table.horizontalHeader().setStretchLastSection(False)
        self._table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self._table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self._table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self._table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self._table.verticalHeader().setVisible(False)
        self._table.setAlternatingRowColors(True)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.itemSelectionChanged.connect(self._on_row_selected)
        table_layout.addWidget(self._table)

        splitter.addWidget(table_frame)

        # Detail pane
        detail_frame = QFrame()
        detail_layout = QVBoxLayout(detail_frame)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        detail_layout.addWidget(SectionHeader("Description"))
        self._detail_text = QTextEdit()
        self._detail_text.setReadOnly(True)
        self._detail_text.setFont(QFont("Segoe UI", 10))
        self._detail_text.setMaximumHeight(200)
        detail_layout.addWidget(self._detail_text)

        splitter.addWidget(detail_frame)
        splitter.setSizes([400, 180])

        root.addWidget(splitter, 1)

        self._all_recs: list = []
        self.refresh()

    def refresh(self) -> None:
        """Reload recommendations from the database and apply filters."""
        self._all_recs = self._db.get_recommendations()
        self._apply_filters()

    def _apply_filters(self) -> None:
        sev_filter = self._severity_filter.currentText().lower()
        src_filter = self._source_filter.currentText().lower()

        self._table.setRowCount(0)
        counts = {"critical": 0, "warning": 0, "info": 0}

        for rec in self._all_recs:
            sev = rec["severity"].lower()
            src_type = rec["source_type"].lower()

            if sev_filter != "all" and sev != sev_filter:
                continue
            if src_filter == "scan" and src_type != "scan":
                continue
            if src_filter == "capture" and src_type != "capture":
                continue

            counts[sev] = counts.get(sev, 0) + 1

            r = self._table.rowCount()
            self._table.insertRow(r)

            icon = {"critical": "🔴", "warning": "🟡", "info": "🔵"}.get(sev, "⚪")
            colour = _sev_colour(sev)

            sev_item = QTableWidgetItem(f"{icon} {sev.capitalize()}")
            sev_item.setForeground(QColor(colour))
            sev_item.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
            sev_item.setData(Qt.ItemDataRole.UserRole, rec["id"])

            items = [
                sev_item,
                QTableWidgetItem(rec["title"]),
                QTableWidgetItem(rec["source_type"].capitalize()),
                QTableWidgetItem(str(rec["source_id"])),
                QTableWidgetItem(format_dt(rec["created_at"])),
            ]
            for col, item in enumerate(items):
                if col > 0:
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self._table.setItem(r, col, item)

        total = sum(counts.values())
        self._summary_lbl.setText(
            f"{total} finding(s):  "
            f"🔴 {counts['critical']} critical  "
            f"🟡 {counts['warning']} warning  "
            f"🔵 {counts['info']} info"
        )

    def _on_row_selected(self) -> None:
        rows = self._table.selectedItems()
        if not rows:
            return
        row = self._table.currentRow()
        # Find matching rec by id
        rec_id = self._table.item(row, 0).data(Qt.ItemDataRole.UserRole) if row >= 0 else None
        if rec_id is None:
            return
        for rec in self._all_recs:
            if rec["id"] == rec_id:
                sev = rec["severity"]
                colour = _sev_colour(sev)
                self._detail_text.setHtml(
                    f"<html><body style='font-family:Segoe UI;font-size:11pt;'>"
                    f"<h3 style='color:{colour};'>{rec['title']}</h3>"
                    f"<p><b>Severity:</b> {sev.capitalize()}</p>"
                    f"<p><b>Source:</b> {rec['source_type'].capitalize()} (ID {rec['source_id']})</p>"
                    f"<p><b>Date:</b> {format_dt(rec['created_at'])}</p>"
                    f"<hr/>"
                    f"<p>{rec['description']}</p>"
                    f"</body></html>"
                )
                return

    def _export(self) -> None:
        """Export recommendations as HTML, Markdown, or PDF."""
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export Recommendations",
            "dsd_recommendations",
            "HTML Report (*.html);;Markdown Report (*.md);;PDF Report (*.pdf)",
        )
        if not path:
            return

        # Determine format
        if path.endswith(".md"):
            fmt = "markdown"
        elif path.endswith(".pdf"):
            fmt = "pdf"
        else:
            fmt = "html"

        recs_data = [
            {
                "severity": r["severity"],
                "title": r["title"],
                "description": r["description"],
                "source": f"{r['source_type']} #{r['source_id']}",
            }
            for r in self._all_recs
        ]

        reporter = Reporter()
        data = reporter.build_report_data(
            title="DSD Security Recommendations Report",
            recommendations=recs_data,
        )
        ok = reporter.export(data, path, fmt)

        if ok:
            QMessageBox.information(self, "Export Complete", f"Report saved to:\n{path}")
        else:
            QMessageBox.critical(self, "Export Failed", f"Could not write report to:\n{path}")
