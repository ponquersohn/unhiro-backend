import getpass
import sys

from app.security.service import password

if __name__ == "__main__":
    if sys.argv[1:] != ["reset-admin-password"]:
        raise SystemExit("Expected reset-admin-password")
    p = getpass.getpass("New administrator password: ")
    if not p or p != getpass.getpass("Confirm password: "):
        raise SystemExit("Invalid confirmation")
    password(p)
