"""
dsd/ui/pages/capture.py
========================
Packet Capture Analysis page.

Allows users to:
- Load a .pcap / .pcapng file via file dialog
- Analyse it in a background thread using PacketAnalyzer
- View protocol distribution, top talkers, and plain-English explanations
- Save results to the database
"""

import json
import logging
from pathlib import Path
from typing import Callable, TYPE_CHECKING

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QTextEdit, QSplitter, QFrame,
    QFileDialog, QMessageBox, QProgressBar, QGroupBox,
)
from PySide6.QtCore import Qt, QThread, Signal, QObject
from PySide6.QtGui import QFont

from dsd.ui.widgets.common import EthicsNotice, SectionHeader
from dsd.core.packet_analyzer import PacketAnalyzer, CaptureAnalysis
from dsd.core.recommendations import RecommendationEngine
from dsd.utils.helpers import human_bytes, format_dt

if TYPE_CHECKING:
    from dsd.core.database import DatabaseManager

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------ #
#  Background worker                                                    #
# ------------------------------------------------------------------ #

class CaptureWorker(QObject):
    """Runs packet analysis in a background QThread."""

    finished = Signal(object)   # CaptureAnalysis
    error = Signal(str)

    def __init__(self, file_path: str) -> None:
        super().__init__()
        self._file_path = file_path

    def run(self) -> None:
        try:
            analyzer = PacketAnalyzer()
            result = analyzer.analyze(self._file_path)
            self.finished.emit(result)
        except Exception as exc:
            logger.exception("Capture analysis failed")
            self.error.emit(str(exc))


# ------------------------------------------------------------------ #
#  Capture page                                                         #
# ------------------------------------------------------------------ #

class CapturePage(QWidget):
    """Packet capture analysis UI page."""

    def __init__(
        self,
        db: "DatabaseManager",
        status_cb: Callable[[str], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._db = db
        self._status = status_cb
        self._thread: QThread | None = None
        self._worker: CaptureWorker | None = None
        self._current_file: str = ""

        self._build_ui()

    # ---------------------------------------------------------------- #
    #  UI construction                                                   #
    # ---------------------------------------------------------------- #

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(12)

        # Title
        title = QLabel("Packet Capture Analysis")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        root.addWidget(title)

        root.addWidget(EthicsNotice())

        # ---- File controls ----
        file_group = QGroupBox("Capture File")
        file_layout = QHBoxLayout(file_group)
        file_layout.setSpacing(10)

        self._file_label = QLabel("No file selected")
        self._file_label.setFont(QFont("Segoe UI", 10))
        self._file_label.setStyleSheet("color: #a6adc8;")

        browse_btn = QPushButton("📂  Browse…")
        browse_btn.setMinimumWidth(120)
        browse_btn.clicked.connect(self._browse_file)

        self._analyse_btn = QPushButton("▶  Analyse")
        self._analyse_btn.setMinimumWidth(110)
        self._analyse_btn.setEnabled(False)
        self._analyse_btn.clicked.connect(self._start_analysis)

        file_layout.addWidget(self._file_label, 1)
        file_layout.addWidget(browse_btn)
        file_layout.addWidget(self._analyse_btn)

        root.addWidget(file_group)

        # Progress bar
        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setMaximumHeight(6)
        self._progress.setVisible(False)
        root.addWidget(self._progress)

        # ---- Results splitter ----
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)

        # Left: protocol & talker tables
        left_frame = QFrame()
        left_layout = QVBoxLayout(left_frame)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(10)

        # Summary row
        self._summary_label = QLabel("")
        self._summary_label.setFont(QFont("Segoe UI", 10))
        self._summary_label.setStyleSheet("color: #a6adc8;")
        self._summary_label.setWordWrap(True)
        left_layout.addWidget(self._summary_label)

        # Protocol table
        left_layout.addWidget(SectionHeader("Protocol Distribution"))
        self._proto_table = QTableWidget(0, 3)
        self._proto_table.setHorizontalHeaderLabels(["Protocol", "Packets", "%"])
        self._proto_table.horizontalHeader().setStretchLastSection(True)
        self._proto_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self._proto_table.verticalHeader().setVisible(False)
        self._proto_table.setAlternatingRowColors(True)
        self._proto_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._proto_table.setMaximumHeight(200)
        left_layout.addWidget(self._proto_table)

        # Top talkers table
        left_layout.addWidget(SectionHeader("Top Source IPs"))
        self._talkers_table = QTableWidget(0, 3)
        self._talkers_table.setHorizontalHeaderLabels(["IP Address", "Sent", "Received"])
        self._talkers_table.horizontalHeader().setStretchLastSection(True)
        self._talkers_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self._talkers_table.verticalHeader().setVisible(False)
        self._talkers_table.setAlternatingRowColors(True)
        self._talkers_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        left_layout.addWidget(self._talkers_table, 1)

        splitter.addWidget(left_frame)

        # Right: explanations
        right_frame = QFrame()
        right_layout = QVBoxLayout(right_frame)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.addWidget(SectionHeader("Analysis & Explanations"))

        self._explanation_text = QTextEdit()
        self._explanation_text.setReadOnly(True)
        self._explanation_text.setFont(QFont("Segoe UI", 10))
        self._explanation_text.setPlaceholderText(
            "Load and analyse a .pcap or .pcapng file to see findings here."
        )
        right_layout.addWidget(self._explanation_text, 1)

        splitter.addWidget(right_frame)
        splitter.setSizes([400, 350])
        root.addWidget(splitter, 1)

    # ---------------------------------------------------------------- #
    #  File selection                                                    #
    # ---------------------------------------------------------------- #

    def _browse_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open Packet Capture",
            "",
            "Packet Captures (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if path:
            self._current_file = path
            self._file_label.setText(Path(path).name)
            self._file_label.setStyleSheet("")
            self._analyse_btn.setEnabled(True)

    # ---------------------------------------------------------------- #
    #  Analysis lifecycle                                                #
    # ---------------------------------------------------------------- #

    def _start_analysis(self) -> None:
        if not self._current_file:
            return

        self._analyse_btn.setEnabled(False)
        self._progress.setVisible(True)
        self._proto_table.setRowCount(0)
        self._talkers_table.setRowCount(0)
        self._explanation_text.clear()
        self._summary_label.setText("")
        self._status(f"Analysing {Path(self._current_file).name}…")

        self._thread = QThread()
        self._worker = CaptureWorker(self._current_file)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self._on_analysis_done)
        self._worker.error.connect(self._on_analysis_error)
        self._worker.finished.connect(self._thread.quit)
        self._worker.error.connect(self._thread.quit)
        self._thread.start()

    def _reset_controls(self) -> None:
        self._analyse_btn.setEnabled(bool(self._current_file))
        self._progress.setVisible(False)

    # ---------------------------------------------------------------- #
    #  Results handling                                                  #
    # ---------------------------------------------------------------- #

    def _on_analysis_done(self, result: CaptureAnalysis) -> None:
        self._reset_controls()

        if result.error:
            QMessageBox.critical(self, "Analysis Error", result.error)
            self._status(f"Analysis failed: {result.error[:80]}")
            return

        # Persist to DB
        try:
            capture_id = self._db.save_capture(
                filename=result.filename,
                file_path=result.file_path,
                packet_count=result.packet_count,
                total_bytes=result.total_bytes,
                duration_seconds=result.duration_seconds,
                analysis_json=json.dumps(result.to_summary_dict()),
            )
            # Save recommendations
            engine = RecommendationEngine()
            recs = engine.from_capture(result.to_summary_dict())
            for rec in recs:
                self._db.save_recommendation(
                    "capture", capture_id,
                    rec.severity, rec.title, rec.description,
                )
        except Exception as exc:
            logger.warning("Failed to persist capture: %s", exc)

        # Summary
        duration = f"{result.duration_seconds:.1f}s" if result.duration_seconds else "?"
        self._summary_label.setText(
            f"📦  {result.packet_count:,} packets  │  "
            f"💾  {human_bytes(result.total_bytes)}  │  "
            f"⏱  {duration}  │  "
            f"📅  {format_dt(result.start_time or '')}"
        )

        # Protocol table
        self._proto_table.setRowCount(0)
        for proto in result.protocols:
            r = self._proto_table.rowCount()
            self._proto_table.insertRow(r)
            for col, text in enumerate([
                proto.name,
                f"{proto.count:,}",
                f"{proto.percentage:.1f}%",
            ]):
                item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self._proto_table.setItem(r, col, item)

        # Top talkers table
        self._talkers_table.setRowCount(0)
        for stat in result.top_sources[:15]:
            r = self._talkers_table.rowCount()
            self._talkers_table.insertRow(r)
            for col, text in enumerate([
                stat.ip,
                f"{stat.sent:,}",
                f"{stat.received:,}",
            ]):
                item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self._talkers_table.setItem(r, col, item)

        # Explanations
        lines = []
        for exp in result.explanations:
            lines.append(f"• {exp}")
        self._explanation_text.setPlainText("\n\n".join(lines) if lines else "No notable findings.")

        self._status(
            f"Analysis complete — {result.packet_count:,} packets, "
            f"{len(result.protocols)} protocols detected."
        )

    def _on_analysis_error(self, message: str) -> None:
        self._reset_controls()
        QMessageBox.critical(self, "Analysis Error", message)
        self._status(f"Analysis error: {message[:80]}")
