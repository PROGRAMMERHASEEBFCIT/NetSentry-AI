"""Reusable real-time traffic visualization widget."""

import pyqtgraph as pg

from PySide6.QtWidgets import (
    QFrame,
    QLabel,
    QVBoxLayout
)


class LiveTrafficChart(QFrame):

    def __init__(
        self,
        title,
        y_label,
        units,
        color="#38BDF8"
    ):

        super().__init__()

        self.setMinimumHeight(220)

        self.setStyleSheet("""
            QFrame {
                background-color: #111827;
                border: 1px solid #263244;
                border-radius: 12px;
            }

            QLabel {
                background-color: transparent;
                border: none;
                color: #E2E8F0;
                font-size: 16px;
                font-weight: bold;
            }
        """)

        layout = QVBoxLayout(self)

        layout.setContentsMargins(15, 12, 15, 12)

        self.heading = QLabel(title)

        layout.addWidget(self.heading)

        self.plot = pg.PlotWidget()

        self.plot.setBackground("#111827")

        self.plot.showGrid(
            x=True,
            y=True,
            alpha=0.15
        )

        self.plot.setMouseEnabled(
            x=False,
            y=False
        )

        self.plot.hideButtons()

        self.plot.setMenuEnabled(False)

        self.plot.setLabel(
            "left",
            y_label,
            units=units
        )

        self.plot.setLabel(
            "bottom",
            "Elapsed time",
            units="s"
        )

        for axis_name in ("left", "bottom"):

            axis = self.plot.getAxis(axis_name)

            axis.setPen("#475569")

            axis.setTextPen("#94A3B8")

            axis.enableAutoSIPrefix(False)

        self.curve = self.plot.plot(
            [],
            [],
            pen=pg.mkPen(
                color=color,
                width=2
            ),
            symbol="o",
            symbolSize=4,
            symbolBrush=color,
            symbolPen=None
        )

        self.plot.setYRange(
            0,
            1,
            padding=0
        )

        self.plot.setXRange(
            0,
            10,
            padding=0
        )

        layout.addWidget(self.plot)

    def update_series(self, timestamps, values):

        if len(timestamps) != len(values):

            raise ValueError(
                "Timestamp and value counts must match."
            )

        self.curve.setData(
            timestamps,
            values
        )

        if len(timestamps) == 0:

            self.plot.setXRange(
                0,
                10,
                padding=0
            )

            self.plot.setYRange(
                0,
                1,
                padding=0
            )

            return

        left = timestamps[0]

        right = max(
            timestamps[-1],
            left + 10
        )

        maximum = max(values)

        self.plot.setXRange(
            left,
            right,
            padding=0.02
        )

        self.plot.setYRange(
            0,
            max(maximum * 1.15, 1e-6),
            padding=0
        )

    def clear(self):

        self.update_series([], [])
