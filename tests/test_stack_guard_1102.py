# stack-guard — Copyright (c) 2026 House of Solance. PolyForm Noncommercial 1.0.0. Required Notice: Copyright (c) 2026 House of Solance (https://github.com/SolanceLab)
"""1.10.2: Windows scheduled-task program paths with spaces; Windows home paths hidden case-insensitively."""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "plugin", "scripts"))
import stack_guard as sg  # noqa: E402


class TaskProgram(unittest.TestCase):
    def make(self, d, *parts):
        path = os.path.join(d, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w").close()
        return path

    def test_unquoted_path_with_spaces(self):
        with tempfile.TemporaryDirectory() as d:
            f = self.make(d, "First Last", "app.exe")
            self.assertEqual(sg.windows_task_program(f + " "), [f])
            self.assertEqual(sg.windows_task_program(f + " --x 1"), [f, "--x", "1"])

    def test_eaten_opening_quote(self):
        with tempfile.TemporaryDirectory() as d:
            f = self.make(d, "Program Files (x86)", "ASUS", "Update", "AsusUpdate.exe")
            self.assertEqual(sg.windows_task_program(f + '" /c"'), [f, "/c"])

    def test_quoted_line_unchanged(self):
        line = '"C:\\Program Files\\x.exe" --a b'
        self.assertEqual(sg.windows_task_program(line), ["C:\\Program Files\\x.exe", "--a", "b"])
        self.assertEqual(sg.windows_task_program(line), sg.split_windows_command(line))

    def test_nonexistent_launcher_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            f = self.make(d, "Program Files", "x.exe")
            line = 'cmd /c "%s"' % f
            self.assertEqual(sg.windows_task_program(line), sg.split_windows_command(line))
            self.assertEqual(sg.windows_task_program(line)[0], "cmd")

    def test_powershell_relative_falls_back(self):
        line = "powershell .\\update.exe"
        self.assertEqual(sg.windows_task_program(line), ["powershell", ".\\update.exe"])
        line = 'powershell "C:\\Windows\\System32\\whoami.exe"'
        self.assertEqual(sg.windows_task_program(line), ["powershell", "C:\\Windows\\System32\\whoami.exe"])

    def test_exe_appended(self):
        with tempfile.TemporaryDirectory() as d:
            exe = self.make(d, "My Tools", "run.exe")
            base = os.path.join(d, "My Tools", "run")
            self.assertEqual(sg.windows_task_program(base + " --go"), [exe, "--go"])

    def test_unresolvable_equals_split(self):
        line = "some tool --flag"
        self.assertEqual(sg.windows_task_program(line), sg.split_windows_command(line))

    def test_existing_file_with_spaces_no_extension(self):
        with tempfile.TemporaryDirectory() as d:
            f = self.make(d, "my tool")
            self.assertEqual(sg.windows_task_program(f + " --go"), [f, "--go"])


class TildeWindows(unittest.TestCase):
    def test_case_insensitive(self):
        with mock.patch.object(sg, "platform_name", return_value="windows"), \
                mock.patch.dict(os.environ, {"STACK_GUARD_HOME": "C:\\Users\\First Last"}):
            self.assertEqual(sg.tilde("c:\\users\\first last\\AppData\\app.exe"), "~\\AppData\\app.exe")
            self.assertEqual(sg.tilde("D:\\other\\app.exe"), "D:\\other\\app.exe")


if __name__ == "__main__":
    unittest.main()
