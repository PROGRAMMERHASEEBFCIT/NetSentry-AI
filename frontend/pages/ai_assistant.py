from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QPlainTextEdit,
    QLineEdit,
)

from frontend.workers.ai_worker import AIWorker

from ai_engine.ai_client import check_ai_server

from ai_engine.interactive_assistant import load_network_intelligence

# Section 1: AI Assistant page


class AIAssistantPage(QWidget):

    def __init__(self):

        super().__init__()

        self.worker = None

        self.intelligence = None

        self.setup_interface()

        self.refresh_intelligence()

    # Section 2: Main interface

    def setup_interface(self):

        layout = QVBoxLayout(self)

        layout.setContentsMargins(30, 25, 30, 25)

        layout.setSpacing(15)

        # Page header

        header = QHBoxLayout()

        title = QLabel("AI Security Assistant")

        title.setObjectName("pageTitle")

        header.addWidget(title)

        header.addStretch()

        self.connection_status = QLabel("Checking AI...")

        header.addWidget(self.connection_status)

        layout.addLayout(header)

        description = QLabel(
            "Ask questions about your network using "
            "the local hybrid intelligence engine."
        )

        description.setObjectName("description")

        description.setWordWrap(True)

        layout.addWidget(description)

        # Section 3: Suggested questions

        suggestion_title = QLabel("Suggested Questions")

        layout.addWidget(suggestion_title)

        suggestions = QHBoxLayout()

        questions = ["Total packets", "Total alerts", "ICMP percentage"]

        for question in questions:

            button = QPushButton(question)

            button.setStyleSheet("""
                QPushButton {
                    background-color: #1E293B;
                    color: #67E8F9;
                    border: 1px solid #334155;
                    border-radius: 6px;
                    padding: 10px;
                }

                QPushButton:hover {
                    background-color: #164E63;
                }
            """)

            button.clicked.connect(
                lambda checked=False, q=question: self.use_suggestion(q)
            )

            suggestions.addWidget(button)

        layout.addLayout(suggestions)

        # Section 4: Chat display

        self.chat_display = QPlainTextEdit()

        self.chat_display.setReadOnly(True)

        self.chat_display.setStyleSheet("""
            QPlainTextEdit {
                background-color: #111827;
                color: #E2E8F0;
                border: 1px solid #263244;
                border-radius: 10px;
                padding: 15px;
                font-size: 14px;
            }
        """)

        self.chat_display.setPlainText(
            "NetSentry AI\n\n"
            "Welcome to your local security assistant.\n\n"
            "Ask questions about captured packets, "
            "security alerts, network protocols "
            "or historical statistics.\n\n"
            "AI-generated interpretations require "
            "human verification."
        )

        layout.addWidget(self.chat_display, 1)

        # Section 5: Question input

        input_layout = QHBoxLayout()

        self.question_input = QLineEdit()

        self.question_input.setPlaceholderText("Ask a question about your network...")

        self.question_input.setMaxLength(2000)

        self.question_input.setMinimumHeight(45)

        self.question_input.setStyleSheet("""
            QLineEdit {
                background-color: #111827;
                color: #FFFFFF;
                border: 1px solid #334155;
                border-radius: 8px;
                padding: 10px;
            }

            QLineEdit:focus {
                border: 1px solid #38BDF8;
            }
        """)

        self.question_input.returnPressed.connect(self.send_question)

        input_layout.addWidget(self.question_input, 1)

        self.send_button = QPushButton("Send")

        self.send_button.setMinimumHeight(45)

        self.send_button.setStyleSheet("""
            QPushButton {
                background-color: #164E63;
                color: #67E8F9;
                font-weight: bold;
                border-radius: 8px;
                padding: 10px 25px;
            }

            QPushButton:hover {
                background-color: #155E75;
            }

            QPushButton:disabled {
                background-color: #334155;
                color: #64748B;
            }
        """)

        self.send_button.clicked.connect(self.send_question)

        input_layout.addWidget(self.send_button)

        layout.addLayout(input_layout)

        # Section 6: Assistant controls

        controls = QHBoxLayout()

        self.refresh_button = QPushButton("Refresh Intelligence")

        self.refresh_button.clicked.connect(self.refresh_intelligence)

        controls.addWidget(self.refresh_button)

        self.clear_button = QPushButton("Clear Chat")

        self.clear_button.clicked.connect(self.clear_chat)

        controls.addWidget(self.clear_button)

        controls.addStretch()

        self.processing_status = QLabel("Ready")

        self.processing_status.setObjectName("footer")

        controls.addWidget(self.processing_status)

        layout.addLayout(controls)

    # Section 7: Load network intelligence

    def refresh_intelligence(self):

        try:

            self.intelligence = load_network_intelligence()

            if self.intelligence.get("current_network"):

                self.processing_status.setText(
                    "Network intelligence loaded"
                )

            else:

                self.processing_status.setText(
                    "No capture yet - general assistance available"
                )

        except Exception as error:

            self.intelligence = None

            self.processing_status.setText("Network data unavailable")

            self.chat_display.appendPlainText(f"\nData Error: {error}\n")

        self.update_connection_status()

    # Section 8: Check AI connection

    def update_connection_status(self):

        if check_ai_server():

            self.connection_status.setText("● AI Online")

            self.connection_status.setStyleSheet("color: #34D399; font-weight: bold;")

        else:

            self.connection_status.setText("● AI Offline")

            self.connection_status.setStyleSheet("color: #FBBF24; font-weight: bold;")

    # Section 9: Suggested questions

    def use_suggestion(self, question):

        if self.worker is not None:

            return

        self.question_input.setText(question)

        self.send_question()

    # Section 10: Process user question

    def send_question(self):

        if not self.isEnabled():
            return

        if self.worker is not None:

            return

        question = self.question_input.text().strip()

        if not question:

            return

        if self.intelligence is None:

            self.chat_display.appendPlainText(
                "\nNetwork intelligence unavailable. " "Refresh the data first.\n"
            )

            return

        self.chat_display.appendPlainText(f"\n\nYOU:\n{question}\n")

        self.question_input.clear()

        self.set_processing(True)

        # Create background worker

        self.worker = AIWorker(question, self.intelligence)

        # Connect worker signals

        self.worker.response_ready.connect(self.display_response)

        self.worker.error_occurred.connect(self.display_error)

        self.worker.finished.connect(self.finish_processing)

        # Start background execution

        self.worker.start()

    # Section 11: Display AI response

    def display_response(self, result):

        response = result["response"]

        source = result["response_source"]

        response_time = result["response_time"]

        self.chat_display.appendPlainText(f"\nNETSENTRY AI:\n{response}\n")

        self.chat_display.appendPlainText(
            f"Source: {source}\n" f"Response Time: {response_time:.6f} seconds\n"
        )

        if result["completion_reason"] == "length":

            self.chat_display.appendPlainText("Warning: Response may be truncated.\n")

    # Section 12: Display processing errors

    def display_error(self, error):

        self.chat_display.appendPlainText(f"\nAssistant Error:\n{error}\n")

    # Section 13: Processing state

    def set_processing(self, processing):

        self.send_button.setEnabled(not processing)

        self.question_input.setEnabled(not processing)

        self.refresh_button.setEnabled(not processing)

        self.clear_button.setEnabled(not processing)

        if processing:

            self.processing_status.setText("Analyzing question...")

        else:

            self.processing_status.setText("Ready")

    # Section 14: Worker cleanup

    def finish_processing(self):

        if self.worker is not None:

            self.worker.deleteLater()

            self.worker = None

        self.set_processing(False)

        self.question_input.setFocus()

    # Section 15: Check background activity

    def is_busy(self):

        return self.worker is not None

    # Section 16: Clear chat history

    def clear_chat(self):

        self.chat_display.clear()

        self.chat_display.appendPlainText(
            "NetSentry AI\n\n" "Chat cleared. Ask a new question."
        )
