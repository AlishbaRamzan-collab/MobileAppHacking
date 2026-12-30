import os
import pwd
import sys
from pathlib import Path


def _prepare_data_directory(uid: int, gid: int) -> None:
    data_dir = Path("/app/data")
    data_dir.mkdir(parents=True, exist_ok=True)
    if data_dir.stat().st_uid == uid:
        return

    for current, directories, files in os.walk(data_dir, followlinks=False):
        os.chown(current, uid, gid, follow_symlinks=False)
        for name in directories + files:
            os.chown(Path(current) / name, uid, gid, follow_symlinks=False)


def main() -> None:
    account = pwd.getpwnam("scanner")
    if os.geteuid() == 0:
        _prepare_data_directory(account.pw_uid, account.pw_gid)
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)

    if len(sys.argv) < 2:
        raise SystemExit("A command is required.")
    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()
