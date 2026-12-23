from PySide6.QtCore import QThread, Signal

from ai_engine.interactive_assistant import ask_assistant

# Section 1: Background AI worker


class AIWorker(QThread):

    response_ready = Signal(dict)

    error_occurred = Signal(str)

    # Section 2: Constructor

    def __init__(self, question, intelligence):

        super().__init__()

        self.question = question

        self.intelligence = intelligence

    # Section 3: Background execution

    def run(self):

        try:

            result = ask_assistant(self.question, self.intelligence)

            self.response_ready.emit(result)

        except Exception as error:

            self.error_occurred.emit(str(error))
