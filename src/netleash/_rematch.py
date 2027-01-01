"""Child-process worker for time-limited regex matching (kept import-light on purpose)."""

import re


def search_worker(pattern, text, conn):
    try:
        conn.send("ready")  # start-up done: the parent's time limit starts now
        conn.send(re.search(pattern, text) is not None)
    finally:
        conn.close()
