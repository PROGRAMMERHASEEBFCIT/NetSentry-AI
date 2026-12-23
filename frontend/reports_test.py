import sys

from PySide6.QtWidgets import QApplication

from frontend.pages.reports import ReportsPage

from frontend.styles.theme import DARK_THEME

app = QApplication(sys.argv)

window = ReportsPage()

window.setWindowTitle("NetSentry AI - Reports Test")

window.setStyleSheet(DARK_THEME)

window.resize(1000, 750)

window.show()

sys.exit(app.exec())
