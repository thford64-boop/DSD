"""
dsd/ui/pages/history.py
========================
Assessment History page.

Shows a unified timeline of all past scans and packet-capture analyses,
with the ability to view details or delete individual records.
"""

import json
import logging
from typing import Callable, TYPE_CHECKING

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QTextEdit, QSplitter, QFrame,
    QComboBox, QMessageBox,
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QColor

from dsd.ui.widgets.common import SectionHeader
from dsd.utils.helpers import format_dt, human_bytes

if TYPE_CHECKING:
    from dsd.core.database import DatabaseManager

logger = logging.getLogger(__name__)

_TYPE_LABELS = {
    "scan":    "🔍 Scan",
    "capture": "📦 Capture",
}


class HistoryPage(QWidget):
    """Assessment history UI page."""

    def __init__(
        self,
        db: "DatabaseManager",
        status_cb: Callable[[str], None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._db = db
        self._status = status_cb or (lambda msg: None)
        self._rows: list[dict] = []   # merged list of scans + captures

        self._build_ui()
        self.refresh()

    # ---------------------------------------------------------------- #
    #  UI construction                                                   #
    # ---------------------------------------------------------------- #

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(12)

        # Title row
        title_row = QHBoxLayout()
        title = QLabel("Assessment History")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        title_row.addWidget(title)
        title_row.addStretch()

        # Filter combo
        filter_lbl = QLabel("Show:")
        filter_lbl.setFont(QFont("Segoe UI", 10))
        self._filter_combo = QComboBox()
        self._filter_combo.addItem("All", "all")
        self._filter_combo.addItem("Scans only", "scan")
        self._filter_combo.addItem("Captures only", "capture")
        self._filter_combo.currentIndexChanged.connect(self._apply_filter)

        refresh_btn = QPushButton("🔄  Refresh")
        refresh_btn.setMinimumWidth(100)
        refresh_btn.clicked.connect(self.refresh)

        title_row.addWidget(filter_lbl)
        title_row.addWidget(self._filter_combo)
        title_row.addWidget(refresh_btn)
        root.addLayout(title_row)

        # ---- Splitter ----
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)

        # History table
        table_frame = QFrame()
        table_layout = QVBoxLayout(table_frame)
        table_layout.setContentsMargins(0, 0, 0, 0)
        table_layout.addWidget(SectionHeader("Records"))

        self._table = QTableWidget(0, 5)
        self._table.setHorizontalHeaderLabels(
            ["Type", "Target / File", "Status / Size", "Started", "Actions"]
        )
        self._table.horizontalHeader().setStretchLastSection(False)
        self._table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self._table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        self._table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.ResizeToContents
        )
        self._table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.ResizeToContents
        )
        self._table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.ResizeToContents
        )
        self._table.verticalHeader().setVisible(False)
        self._table.setAlternatingRowColors(True)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.itemSelectionChanged.connect(self._on_selection_changed)
        table_layout.addWidget(self._table)

        splitter.addWidget(table_frame)

        # Detail pane
        detail_frame = QFrame()
        detail_layout = QVBoxLayout(detail_frame)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        detail_layout.addWidget(SectionHeader("Details"))

        self._detail_text = QTextEdit()
        self._detail_text.setReadOnly(True)
        self._detail_text.setFont(QFont("Consolas", 10))
        self._detail_text.setPlaceholderText("Select a record above to view its details.")
        detail_layout.addWidget(self._detail_text)

        splitter.addWidget(detail_frame)
        splitter.setSizes([350, 200])
        root.addWidget(splitter, 1)

        # Bottom summary label
        self._count_label = QLabel("")
        self._count_label.setFont(QFont("Segoe UI", 9))
        self._count_label.setStyleSheet("color: #a6adc8;")
        root.addWidget(self._count_label)

    # ---------------------------------------------------------------- #
    #  Data loading                                                      #
    # ---------------------------------------------------------------- #

    def refresh(self) -> None:
        """Reload all records from the database."""
        self._rows = []

        try:
            for row in self._db.get_scans(limit=200):
                self._rows.append({
                    "kind": "scan",
                    "id": row["id"],
                    "label": row["target"],
                    "status": row["status"],
                    "started_at": row["started_at"],
                    "summary": row["summary_json"] or "",
                })
        except Exception as exc:
            logger.warning("Could not load scans: %s", exc)

        try:
            for row in self._db.get_captures(limit=200):
                self._rows.append({
                    "kind": "capture",
                    "id": row["id"],
                    "label": row["filename"],
                    "status": human_bytes(row["total_bytes"] or 0),
                    "started_at": row["captured_at"],
                    "summary": row["analysis_json"] or "",
                })
        except Exception as exc:
            logger.warning("Could not load captures: %s", exc)

        # Sort by date descending
        self._rows.sort(key=lambda r: r["started_at"] or "", reverse=True)
        self._apply_filter()

    def _apply_filter(self) -> None:
        kind_filter = self._filter_combo.currentData()
        if kind_filter == "all":
            visible = self._rows
        else:
            visible = [r for r in self._rows if r["kind"] == kind_filter]

        self._populate_table(visible)
        self._count_label.setText(f"{len(visible)} record(s) shown")

    # ---------------------------------------------------------------- #
    #  Table population                                                  #
    # ---------------------------------------------------------------- #

    def _populate_table(self, rows: list[dict]) -> None:
        self._table.setRowCount(0)
        self._detail_text.clear()

        for row in rows:
            r = self._table.rowCount()
            self._table.insertRow(r)

            # Store row data for retrieval on selection
            self._table.setItem(r, 0, self._make_item(_TYPE_LABELS.get(row["kind"], row["kind"])))
            self._table.setItem(r, 1, self._make_item(row["label"] or "—"))
            self._table.setItem(r, 2, self._make_item(row["status"] or "—"))
            self._table.setItem(r, 3, self._make_item(format_dt(row["started_at"] or "")))

            # Delete button in last column
            del_btn = QPushButton("🗑 Delete")
            del_btn.setFixedHeight(26)
            del_btn.setStyleSheet("QPushButton { font-size: 9pt; }")
            del_btn.clicked.connect(lambda checked, row_data=row: self._delete_record(row_data))
            self._table.setCellWidget(r, 4, del_btn)

            # Store metadata on item for detail view
            self._table.item(r, 0).setData(Qt.ItemDataRole.UserRole, row)

        self._table.resizeRowsToContents()

    @staticmethod
    def _make_item(text: str) -> QTableWidgetItem:
        item = QTableWidgetItem(text)
        item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        return item

    # ---------------------------------------------------------------- #
    #  Selection / detail view                                           #
    # ---------------------------------------------------------------- #

    def _on_selection_changed(self) -> None:
        sel = self._table.selectedItems()
        if not sel:
            self._detail_text.clear()
            return
        row_data = self._table.item(self._table.currentRow(), 0).data(Qt.ItemDataRole.UserRole)
        if not row_data:
            return
        self._show_detail(row_data)

    def _show_detail(self, row_data: dict) -> None:
        lines = [
            f"Type:       {row_data['kind'].title()}",
            f"ID:         {row_data['id']}",
            f"Target:     {row_data['label']}",
            f"Status:     {row_data['status']}",
            f"Date:       {format_dt(row_data['started_at'] or '')}",
            "",
        ]

        summary = row_data.get("summary", "")
        if summary:
            try:
                parsed = json.loads(summary)
                lines.append("── Summary ──────────────────────────────────")
                lines.append(json.dumps(parsed, indent=2))
            except Exception:
                lines.append(summary)

        self._detail_text.setPlainText("\n".join(lines))

    # ---------------------------------------------------------------- #
    #  Delete                                                            #
    # ---------------------------------------------------------------- #

    def _delete_record(self, row_data: dict) -> None:
        answer = QMessageBox.question(
            self,
            "Confirm Delete",
            f"Permanently delete this {row_data['kind']} record?\n\n"
            f"{row_data['label']}\n{format_dt(row_data['started_at'] or '')}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        try:
            if row_data["kind"] == "scan":
                self._db.delete_scan(row_data["id"])
            else:
                self._db.delete_capture(row_data["id"])
            self._status(f"Deleted {row_data['kind']} record #{row_data['id']}.")
        except Exception as exc:
            QMessageBox.critical(self, "Delete Failed", str(exc))

        self.refresh()
