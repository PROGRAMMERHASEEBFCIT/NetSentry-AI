import pyqtgraph as pg

from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout

# Section 1: Reusable traffic chart


class TrafficChart(QFrame):

    def __init__(self, title):

        super().__init__()

        self.setMinimumHeight(280)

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

        layout.setContentsMargins(15, 15, 15, 15)

        # Chart heading

        heading = QLabel(title)

        layout.addWidget(heading)

        # Create graphical plot

        self.plot = pg.PlotWidget()

        self.plot.setBackground("#111827")

        self.plot.showGrid(x=False, y=True, alpha=0.15)

        self.plot.setMouseEnabled(x=False, y=False)

        self.plot.hideButtons()

        self.plot.setMenuEnabled(False)

        self.plot.setLabel("left", "Packets")

        layout.addWidget(self.plot)

    # Section 2: Display bar chart

    def update_chart(self, labels, values, color="#38BDF8"):

        self.plot.clear()

        # Generate bar positions

        positions = list(range(len(labels)))

        # Create bars

        bars = pg.BarGraphItem(
            x=positions, height=values, width=0.6, brush=color, pen=None
        )

        self.plot.addItem(bars)

        # Configure horizontal axis

        bottom_axis = self.plot.getAxis("bottom")

        ticks = list(zip(positions, labels))

        bottom_axis.setTicks([ticks])

        # Configure vertical axis

        maximum = max(values, default=0)

        self.plot.setYRange(0, max(maximum * 1.2, 1), padding=0)

        if labels:

            self.plot.setXRange(-0.6, len(labels) - 0.4, padding=0)
