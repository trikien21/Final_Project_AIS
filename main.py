import sys

from PyQt5.QtWidgets import QApplication

from ui.authentication import AuthWindow
from ui.main_window import MainWindow


def main() -> None:
    app = QApplication(sys.argv)
    auth_window = AuthWindow()
    main_window = MainWindow()

    def on_logged_in(username: str) -> None:
        auth_window.close()
        main_window.set_username(username)
        main_window.show()

    auth_window.authenticated.connect(on_logged_in)
    auth_window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()