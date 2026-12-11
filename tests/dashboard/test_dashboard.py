"""Tests for platform-specific local dashboard behavior."""
import base64
import unittest
from unittest.mock import MagicMock, patch

from security_auditor.dashboard import server


class PlatformTests(unittest.TestCase):
    def test_windows_picker_commands(self):
        with patch.object(server.os, "name", "nt"), patch.object(server.shutil, "which", return_value="powershell.exe"):
            for kind, dialog, value in (("directory", "FolderBrowserDialog", "SelectedPath"),
                                        ("file", "OpenFileDialog", "FileName")):
                command = server.picker_command(kind)
                self.assertIn("-STA", command)
                script = base64.b64decode(command[-1]).decode("utf-16le")
                self.assertIn(dialog, script)
                self.assertIn(value, script)
                self.assertIn("UTF8", script)

    def test_windows_cancel_uses_tree_termination(self):
        proc = MagicMock(pid=123)
        proc.poll.side_effect = [None, 0]
        with patch.object(server.os, "name", "nt"), patch.object(server.subprocess, "CREATE_NO_WINDOW", 0, create=True), patch.object(server.subprocess, "run") as run:
            server.stop_process(proc)
        self.assertEqual(run.call_args.args[0], ["taskkill", "/PID", "123", "/T", "/F"])
        proc.kill.assert_not_called()

    def test_windows_cancel_falls_back_if_taskkill_unavailable(self):
        proc = MagicMock(pid=123)
        proc.poll.return_value = None
        with patch.object(server.os, "name", "nt"), patch.object(server.subprocess, "CREATE_NO_WINDOW", 0, create=True), patch.object(server.subprocess, "run", side_effect=OSError):
            server.stop_process(proc)
        proc.kill.assert_called_once()


if __name__ == "__main__":
    unittest.main()
