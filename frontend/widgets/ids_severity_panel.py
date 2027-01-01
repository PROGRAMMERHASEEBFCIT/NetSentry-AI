"""Reusable IDS severity statistics dashboard."""

from PySide6.QtWidgets import (
    QWidget,
    QGridLayout
)

from frontend.widgets.stat_card import StatCard


class IDSSeverityPanel(QWidget):

    CARD_DEFINITIONS = (
        ("total", "Total Alerts", "#38BDF8"),
        ("critical", "Critical", "#DC2626"),
        ("high", "High", "#F87171"),
        ("medium", "Medium", "#FB923C"),
        ("low", "Low", "#FACC15"),
        ("informational", "Informational", "#60A5FA"),
        ("unclassified", "Unclassified", "#94A3B8")
    )

    def __init__(self, parent=None):

        super().__init__(parent)

        self.cards = {}

        layout = QGridLayout(self)

        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        for index, definition in enumerate(
            self.CARD_DEFINITIONS
        ):

            key, title, color = definition

            card = StatCard(
                title,
                "0",
                color=color
            )

            self.cards[key] = card

            row = index // 4
            column = index % 4

            layout.addWidget(
                card,
                row,
                column
            )

        for column in range(4):

            layout.setColumnStretch(column, 1)

    def update_statistics(self, statistics):

        if not isinstance(statistics, dict):

            raise TypeError(
                "Expected a statistics dictionary."
            )

        validated = {}

        for key in self.cards:

            value = statistics[key]

            if type(value) is not int or value < 0:

                raise ValueError(
                    f"Invalid severity count: {key}"
                )

            validated[key] = value

        severity_total = sum(
            value
            for key, value in validated.items()
            if key != "total"
        )

        if validated["total"] != severity_total:

            raise ValueError(
                "Severity accounting mismatch."
            )

        for key, card in self.cards.items():

            card.set_value(validated[key])

    def clear_statistics(self):

        for card in self.cards.values():

            card.set_value("0")

    def show_unavailable(self):

        for card in self.cards.values():

            card.set_value("--")
