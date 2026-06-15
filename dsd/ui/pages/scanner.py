"""
dsd/ui/pages/scanner.py
========================
Network Scanner page.

Allows users to:
- Enter a target (IP/CIDR)
- Choose a scan profile
- Run Nmap scans in a background thread
- View results in a host/port table
- See plain-English explanations
"""

import json
import logging
from typing import Callable, TYPE_CHECKING

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QComboBox, QTableWidget,
    QTableWidgetItem, QHeaderView, QTextEdit, QSplitter,
    QGroupBox, QFrame, QMessageBox, QProgressBar,
)
from PySide6.QtCore import Qt, QThread, Signal, QObject
from PySide6.QtGui import QFont

from dsd.ui.widgets.common import EthicsNotice, SectionHeader
from dsd.core.scanner import NetworkScanner, SCAN_PROFILES, ScanResult, HostResult, nmap_available
from dsd.core.recommendations import RecommendationEngine
from dsd.utils.helpers import format_dt

if TYPE_CHECKING:
    from dsd.core.database import DatabaseManager

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------ #
#  Background worker                                                    #
# ------------------------------------------------------------------ #

class ScanWorker(QObject):
    """Runs an Nmap scan in a background QThread."""

    finished = Signal(object)   # ScanResult
    error = Signal(str)

    def __init__(self, target: str, profile: str) -> None:
        super().__init__()
        self._target = target
        self._profile = profile

    def run(self) -> None:
        try:
            scanner = NetworkScanner()
            result = scanner.run_scan(self._target, self._profile)
            self.finished.emit(result)
        except Exception as exc:
            self.error.emit(str(exc))


# ------------------------------------------------------------------ #
#  Scanner page                                                         #
# ------------------------------------------------------------------ #

class ScannerPage(QWidget):
    """Network scanner UI page."""

    def __init__(
        self,
        db: "DatabaseManager",
        status_cb: Callable[[str], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._db = db
        self._status = status_cb
        self._scan_id: int | None = None
        self._thread: QThread | None = None
        self._worker: ScanWorker | None = None

        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(12)

        # Title
        title = QLabel("Network Scanner")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        root.addWidget(title)

        root.addWidget(EthicsNotice())

        # ---- Scan controls ----
        ctrl_group = QGroupBox("Scan Configuration")
        ctrl_layout = QHBoxLayout(ctrl_group)
        ctrl_layout.setSpacing(10)

        target_lbl = QLabel("Target:")
        target_lbl.setFont(QFont("Segoe UI", 10))
        target_lbl.setFixedWidth(60)
        self._target_input = QLineEdit()
        self._target_input.setPlaceholderText(
            "e.g.  192.168.1.1  or  192.168.1.0/24  or  localhost"
        )
        self._target_input.setMinimumWidth(260)
        self._target_input.returnPressed.connect(self._start_scan)

        profile_lbl = QLabel("Profile:")
        profile_lbl.setFont(QFont("Segoe UI", 10))
        profile_lbl.setFixedWidth(60)
        self._profile_combo = QComboBox()
        for key, info in SCAN_PROFILES.items():
            self._profile_combo.addItem(info["label"], key)
        self._profile_combo.currentIndexChanged.connect(self._on_profile_change)
        self._profile_combo.setMinimumWidth(180)

        self._scan_btn = QPushButton("▶  Start Scan")
        self._scan_btn.setMinimumWidth(130)
        self._scan_btn.clicked.connect(self._start_scan)

        self._stop_btn = QPushButton("⏹  Stop")
        self._stop_btn.setMinimumWidth(90)
        self._stop_btn.setEnabled(False)
        self._stop_btn.clicked.connect(self._stop_scan)

        ctrl_layout.addWidget(target_lbl)
        ctrl_layout.addWidget(self._target_input, 1)
        ctrl_layout.addWidget(profile_lbl)
        ctrl_layout.addWidget(self._profile_combo)
        ctrl_layout.addWidget(self._scan_btn)
        ctrl_layout.addWidget(self._stop_btn)

        root.addWidget(ctrl_group)

        # Profile description
        self._profile_desc = QLabel()
        self._profile_desc.setFont(QFont("Segoe UI", 9))
        self._profile_desc.setStyleSheet("color: #a6adc8; padding-left: 4px;")
        self._profile_desc.setWordWrap(True)
        root.addWidget(self._profile_desc)
        self._on_profile_change()  # populate description

        # Progress bar (hidden when not scanning)
        self._progress = QProgressBar()
        self._progress.setRange(0, 0)   # indeterminate
        self._progress.setMaximumHeight(6)
        self._progress.setVisible(False)
        root.addWidget(self._progress)

        # ---- Results splitter ----
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)

        # Hosts table
        hosts_frame = QFrame()
        hosts_layout = QVBoxLayout(hosts_frame)
        hosts_layout.setContentsMargins(0, 0, 0, 0)
        hosts_layout.addWidget(SectionHeader("Discovered Hosts"))

        self._host_table = QTableWidget(0, 5)
        self._host_table.setHorizontalHeaderLabels(
            ["IP Address", "Hostname", "State", "OS", "Open Ports"]
        )
        self._host_table.horizontalHeader().setStretchLastSection(True)
        self._host_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self._host_table.verticalHeader().setVisible(False)
        self._host_table.setAlternatingRowColors(True)
        self._host_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._host_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._host_table.itemSelectionChanged.connect(self._on_host_selected)
        hosts_layout.addWidget(self._host_table)
        splitter.addWidget(hosts_frame)

        # Details pane
        detail_frame = QFrame()
        detail_layout = QVBoxLayout(detail_frame)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        detail_layout.addWidget(SectionHeader("Port Details & Explanations"))

        self._port_table = QTableWidget(0, 6)
        self._port_table.setHorizontalHeaderLabels(
            ["Port", "Protocol", "State", "Service", "Version", "Explanation"]
        )
        self._port_table.horizontalHeader().setStretchLastSection(True)
        self._port_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self._port_table.verticalHeader().setVisible(False)
        self._port_table.setAlternatingRowColors(True)
        self._port_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._port_table.setWordWrap(True)
        detail_layout.addWidget(self._port_table)

        splitter.addWidget(detail_frame)
        splitter.setSizes([300, 200])
        root.addWidget(splitter, 1)

        # Nmap availability notice
        if not nmap_available():
            notice = QLabel(
                "⚠  Nmap is not installed or not on your PATH. "
                "Download Nmap from https://nmap.org/download.html and install it to enable scanning."
            )
            notice.setStyleSheet(
                "background: #2d1e1e; color: #f38ba8; border: 1px solid #f38ba8; "
                "border-radius: 6px; padding: 10px;"
            )
            notice.setWordWrap(True)
            root.insertWidget(2, notice)

        # Store host results for selection lookup
        self._host_results: list[HostResult] = []

    # ------------------------------------------------------------------ #
    #  Scan lifecycle                                                       #
    # ------------------------------------------------------------------ #

    def _start_scan(self) -> None:
        target = self._target_input.text().strip()
        if not target:
            QMessageBox.warning(self, "No Target", "Please enter a target IP or CIDR range.")
            return

        if not nmap_available():
            QMessageBox.warning(
                self,
                "Nmap Not Found",
                "Nmap is not installed. Please install Nmap (https://nmap.org) "
                "and ensure it is on your system PATH.",
            )
            return

        profile_key = self._profile_combo.currentData()
        self._scan_id = self._db.create_scan(target, profile_key)

        self._scan_btn.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._progress.setVisible(True)
        self._host_table.setRowCount(0)
        self._port_table.setRowCount(0)
        self._host_results.clear()
        self._status(f"Scanning {target}…")

        # Background thread
        self._thread = QThread()
        self._worker = ScanWorker(target, profile_key)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self._on_scan_finished)
        self._worker.error.connect(self._on_scan_error)
        self._worker.finished.connect(self._thread.quit)
        self._worker.error.connect(self._thread.quit)
        self._thread.start()

    def _stop_scan(self) -> None:
        if self._thread and self._thread.isRunning():
            self._thread.quit()
            self._thread.wait(2000)
        self._reset_controls()
        self._status("Scan stopped by user.")

    def _reset_controls(self) -> None:
        self._scan_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._progress.setVisible(False)

    # ------------------------------------------------------------------ #
    #  Results handling                                                     #
    # ------------------------------------------------------------------ #

    def _on_scan_finished(self, result: ScanResult) -> None:
        self._reset_controls()

        if result.error:
            QMessageBox.critical(self, "Scan Error", result.error)
            self._status(f"Scan failed: {result.error[:80]}")
            if self._scan_id is not None:
                self._db.finish_scan(self._scan_id, "error")
            return

        # Persist results
        import json as _json
        summary = _json.dumps({
            "host_count": result.host_count,
            "open_port_count": result.open_port_count,
        })
        if self._scan_id is not None:
            self._db.finish_scan(
                self._scan_id, "completed", result.raw_xml, summary
            )
            for host in result.hosts:
                self._db.save_scan_host(
                    self._scan_id,
                    host.ip_address,
                    host.hostname,
                    host.state,
                    host.os_guess,
                    [p.__dict__ for p in host.ports],
                )

        # Save recommendations
        engine = RecommendationEngine()
        host_dicts = [h.to_dict() for h in result.hosts]
        recs = engine.from_scan_hosts(host_dicts)
        for rec in recs:
            self._db.save_recommendation(
                "scan", self._scan_id or 0,
                rec.severity, rec.title, rec.description,
            )

        # Populate UI
        self._host_results = result.hosts
        self._populate_host_table(result.hosts)

        self._status(
            f"Scan complete — {result.host_count} host(s) found, "
            f"{result.open_port_count} open port(s)."
        )

    def _on_scan_error(self, message: str) -> None:
        self._reset_controls()
        QMessageBox.critical(self, "Scan Error", message)
        self._status(f"Scan error: {message[:80]}")

    # ------------------------------------------------------------------ #
    #  Table population                                                     #
    # ------------------------------------------------------------------ #

    def _populate_host_table(self, hosts: list[HostResult]) -> None:
        self._host_table.setRowCount(0)
        for host in hosts:
            r = self._host_table.rowCount()
            self._host_table.insertRow(r)
            open_ports = [p for p in host.ports if p.state == "open"]
            state_icon = "🟢" if host.state == "up" else "🔴"
            items = [
                host.ip_address,
                host.hostname or "—",
                f"{state_icon} {host.state}",
                host.os_guess or "Unknown",
                str(len(open_ports)),
            ]
            for col, text in enumerate(items):
                item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self._host_table.setItem(r, col, item)
        self._host_table.resizeRowsToContents()

    def _on_host_selected(self) -> None:
        sel = self._host_table.selectedItems()
        if not sel:
            return
        row = self._host_table.currentRow()
        if row < 0 or row >= len(self._host_results):
            return
        host = self._host_results[row]
        self._populate_port_table(host)

    def _populate_port_table(self, host: HostResult) -> None:
        self._port_table.setRowCount(0)
        for port in host.ports:
            r = self._port_table.rowCount()
            self._port_table.insertRow(r)
            state_icon = {"open": "🟢", "closed": "🔴", "filtered": "🟡"}.get(
                port.state, "❓"
            )
            items = [
                str(port.port),
                port.protocol,
                f"{state_icon} {port.state}",
                port.service,
                port.version,
                port.explanation,
            ]
            for col, text in enumerate(items):
                item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                if col == 5:
                    item.setToolTip(text)
                self._port_table.setItem(r, col, item)
        self._port_table.resizeRowsToContents()

    # ------------------------------------------------------------------ #
    #  Profile description                                                  #
    # ------------------------------------------------------------------ #

    def _on_profile_change(self) -> None:
        key = self._profile_combo.currentData()
        if key and key in SCAN_PROFILES:
            self._profile_desc.setText(
                f"ℹ  {SCAN_PROFILES[key]['description']}"
            )
