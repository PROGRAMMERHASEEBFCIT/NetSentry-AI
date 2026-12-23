import sys

from pathlib import Path

from PySide6.QtWidgets import QApplication
from PySide6.QtGui import QIcon

from frontend.main_window import MainWindow

from version import (
    APP_NAME,
    APP_VERSION,
    APP_DESCRIPTION
)


# Section 1: Application paths

PROJECT_ROOT = Path(__file__).resolve().parents[1]

ICON_DIRECTORY = PROJECT_ROOT / "assets" / "icons"


# Section 2: Application icon

def load_application_icon():

    icon = QIcon()

    sizes = [32, 48, 64, 128, 256, 512]

    for size in sizes:

        icon_path = (
            ICON_DIRECTORY
            / f"netsentry-ai-{size}.png"
        )

        if icon_path.is_file():

            icon.addFile(str(icon_path))

    return icon


# Section 3: Application startup

def main():

    app = QApplication(sys.argv)

    # Application identity

    app.setApplicationName(APP_NAME)

    app.setApplicationDisplayName(APP_NAME)

    app.setApplicationVersion(APP_VERSION)

    app.setOrganizationName("NetSentry AI")

    app.setDesktopFileName("netsentry-ai")

    # Application branding

    icon = load_application_icon()

    app.setWindowIcon(icon)

    # Initialize main window

    window = MainWindow()

    window.setWindowIcon(icon)

    window.show()

    return app.exec()


# Section 4: Entry point

if __name__ == "__main__":

    raise SystemExit(main())
