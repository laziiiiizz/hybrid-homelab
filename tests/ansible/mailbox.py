"""Fake mail server: needs STARTTLS and a login, and writes each mail to a folder."""

import ssl
import sys
import time
from pathlib import Path

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import SMTP, AuthResult, LoginPassword

# aiosmtpd asks for "User Name"; real servers ask like this
SMTP.AuthLoginUsernameChallenge = "Username:"
SMTP.AuthLoginPasswordChallenge = "Password:"


class Mailbox:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.count = 0

    async def handle_DATA(self, server, session, envelope):  # noqa: N802
        self.count += 1
        recipients = ",".join(envelope.rcpt_tos)
        text = f"RCPT {recipients}\nTLS {session.ssl is not None}\n".encode() + envelope.content
        # Rename last, so the test never reads half a mail
        part = self.folder / f"{self.count}.part"
        part.write_bytes(text)
        part.rename(self.folder / f"{self.count}.eml")
        return "250 OK"


def main() -> None:
    folder, cert, key, user, password = sys.argv[1:]
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(cert, key)

    def login(server, session, envelope, mechanism, data):
        want = LoginPassword(user.encode(), password.encode())
        return AuthResult(success=data == want)

    Controller(
        Mailbox(Path(folder)),
        hostname="127.0.0.1",
        port=2525,
        server_hostname="localhost",
        tls_context=context,
        require_starttls=True,
        authenticator=login,
        auth_required=True,
    ).start()
    time.sleep(600)


if __name__ == "__main__":
    main()
