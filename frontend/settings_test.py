import sys

from PySide6.QtWidgets import QApplication

from frontend.pages.settings import SettingsPage

from frontend.styles.theme import DARK_THEME

# Initialize graphical application

app = QApplication(sys.argv)


# Create Settings page

window = SettingsPage()

window.setWindowTitle("NetSentry AI - Settings Test")

window.setStyleSheet(DARK_THEME)

window.resize(1000, 800)

window.show()


# Start application

sys.exit(app.exec())
