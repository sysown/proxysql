"""Capture aborts must leave unrelated listeners alone."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class TestCaptureOwnership(unittest.TestCase):
    def test_occupied_port_does_not_run_shutdown(self):
        script = Path(__file__).with_name("capture.bash").resolve()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "bin").mkdir()
            (root / "src/proxysql").symlink_to("/bin/true")
            marker = root / "mysql-called"
            stubs = {
                "ss": "#!/bin/sh\nprintf 'LISTEN 0 128 127.0.0.1:16362 0.0.0.0:*\\n'\n",
                "mysql": '#!/bin/sh\ntouch "$CAPTURE_TEST_MARKER"\n',
            }
            for name, content in stubs.items():
                path = root / "bin" / name
                path.write_text(content)
                path.chmod(0o755)
            env = dict(os.environ, WORKSPACE=str(root),
                       CAPTURE_TEST_MARKER=str(marker),
                       PATH=str(root / "bin") + os.pathsep + os.environ["PATH"])
            run = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("already in use", run.stderr)
            self.assertFalse(marker.exists(), "cleanup must not contact an existing listener")
