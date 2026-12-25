import unittest

from click.testing import CliRunner

from app.main import cli, read_file, run_command


class SafeReferenceTests(unittest.TestCase):
    def test_allowed_actions(self):
        self.assertEqual(run_command("status"), "ready")
        self.assertEqual(run_command("version"), "1.0")

    def test_unrecognized_action_rejected(self):
        for action in ("unknown", "status; echo fixture"):
            with self.subTest(action=action), self.assertRaises(ValueError):
                run_command(action)

    def test_known_document(self):
        self.assertEqual(read_file("welcome.txt"), "Pipeline security demonstration.\n")

    def test_arbitrary_paths_rejected(self):
        for name in ("../welcome.txt", "/etc/passwd", "missing.txt"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                read_file(name)

    def test_cli_action_and_read(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["command", "status"])
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.output.strip(), "ready")
        result = runner.invoke(cli, ["read", "welcome.txt"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("security demonstration", result.output)

    def test_cli_invalid_input_fails_without_traceback(self):
        runner = CliRunner()
        for args in (["command", "unknown"], ["read", "../welcome.txt"]):
            result = runner.invoke(cli, args)
            self.assertNotEqual(result.exit_code, 0)
            self.assertNotIn("Traceback", result.output)


if __name__ == "__main__":
    unittest.main()
