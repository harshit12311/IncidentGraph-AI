import json
import os
import tempfile
import time
import uuid
from pathlib import Path


class SpoolFullError(RuntimeError):
    pass


class DurableSpool:
    def __init__(self, directory, max_bytes=10 * 1024 * 1024):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        self.max_bytes = max_bytes

    def enqueue(self, payload):
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
        current_size = sum(
            item.stat().st_size
            for item in self.directory.glob("*.json")
            if item.is_file()
        )
        if current_size + len(encoded.encode("utf-8")) > self.max_bytes:
            raise SpoolFullError("Agent spool capacity reached.")

        filename = f"{time.time_ns():020d}-{uuid.uuid4().hex}.json"
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".spool-", dir=self.directory
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as file:
                file.write(encoded)
                file.flush()
                os.fsync(file.fileno())
            os.chmod(temporary_name, 0o600)
            os.replace(temporary_name, self.directory / filename)
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)
        return filename

    def pending(self):
        return sorted(
            path for path in self.directory.glob("*.json") if path.is_file()
        )

    def read(self, path):
        return json.loads(Path(path).read_text(encoding="utf-8"))

    def acknowledge(self, path):
        Path(path).unlink()
