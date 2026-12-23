from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout

# Section 1: Reusable statistics card


class StatCard(QFrame):

    def __init__(self, title, value, color="#38BDF8"):

        super().__init__()

        self.setMinimumHeight(120)

        self.setStyleSheet("""
            QFrame {
                background-color: #111827;
                border: 1px solid #263244;
                border-radius: 12px;
            }

            QLabel {
                background-color: transparent;
                border: none;
            }
        """)

        layout = QVBoxLayout(self)

        layout.setContentsMargins(20, 15, 20, 15)

        # Card title

        self.title_label = QLabel(title)

        self.title_label.setStyleSheet("""
            color: #94A3B8;
            font-size: 13px;
        """)

        # Card value

        self.value_label = QLabel(str(value))

        self.value_label.setStyleSheet(f"""
            color: {color};
            font-size: 30px;
            font-weight: bold;
        """)

        layout.addWidget(self.title_label)

        layout.addWidget(self.value_label)

        layout.addStretch()

    # Section 2: Update card value

    def set_value(self, value):

        self.value_label.setText(str(value))
