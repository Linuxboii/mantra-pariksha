import hashlib
import io
import json
import math
import unittest
from unittest import mock

from mantra_pariksha import breach, cli, generate


class BreachTests(unittest.TestCase):
    def test_only_prefix_is_sent(self):
        sent = []
        pw = "hunter2"
        full = hashlib.sha1(pw.encode()).hexdigest().upper()

        def fake_fetch(prefix):
            sent.append(prefix)
            return (f"0000000000000000000000000000000000A:0\r\n"
                    f"{full[5:]}:1234\r\n"
                    f"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3\r\n")

        self.assertEqual(breach.pwned_count(pw, fetch=fake_fetch), 1234)
        self.assertEqual(sent, [full[:5]])
        self.assertEqual(len(sent[0]), 5)

    def test_not_found_and_padding(self):
        _, suffix = breach.sha1_split("not-in-the-list")
        body = "0123456789ABCDEF0123456789ABCDEF012:7\n" + suffix + ":0\n"
        self.assertEqual(breach.parse_range(body, suffix), 0)
        self.assertEqual(breach.parse_range("", suffix), 0)

    def test_prefix_validation(self):
        with self.assertRaises(ValueError):
            breach.http_fetch("password")


class GenerateTests(unittest.TestCase):
    def test_wordlist(self):
        self.assertEqual(len(generate.wordlist()), 7776)

    def test_passphrase_shape_and_entropy(self):
        p = generate.generate(words=5, separator=" ")
        self.assertEqual(len(p.text.split(" ")), 5)
        self.assertAlmostEqual(p.entropy_bits, 5 * math.log2(7776))

    def test_extras_increase_entropy(self):
        base = generate.generate(4).entropy_bits
        more = generate.generate(4, add_digit=True, add_symbol=True)
        self.assertGreater(more.entropy_bits, base)
        self.assertTrue(any(c.isdigit() for c in more.text))

    def test_uses_secrets(self):
        with mock.patch("secrets.choice", side_effect=lambda seq: seq[0]) as m:
            p = generate.generate(3)
        self.assertEqual(m.call_count, 3)
        w = generate.wordlist()[0]
        self.assertEqual(p.text, f"{w}-{w}-{w}")

    def test_invalid(self):
        with self.assertRaises(ValueError):
            generate.generate(0)


class CLITests(unittest.TestCase):
    def run_cli(self, argv, stdin=""):
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(stdin)):
            rc = cli.main(argv, out=out)
        return rc, out.getvalue()

    def test_getpass_default(self):
        out = io.StringIO()
        with mock.patch("getpass.getpass", return_value="letmein") as gp:
            rc = cli.main(["--no-color"], out=out)
        gp.assert_called_once()
        self.assertEqual(rc, 1)
        self.assertIn("VERY WEAK", out.getvalue())
        self.assertNotIn("letmein", out.getvalue())

    def test_stdin_json_strong(self):
        rc, text = self.run_cli(["audit", "--stdin", "--json"],
                                "q8#Vt2!mZr9@Lp4$Xw\n")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text)["score"], 4)

    def test_breach_flag_marks_weak(self):
        with mock.patch.object(cli, "pwned_count", return_value=99):
            rc, text = self.run_cli(["audit", "--stdin", "--breach",
                                     "--no-color"], "q8#Vt2!mZr9@Lp4$Xw\n")
        self.assertEqual(rc, 1)
        self.assertIn("seen 99 times", text)

    def test_generate_json(self):
        rc, text = self.run_cli(["generate", "-n", "2", "-w", "4", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(text)
        self.assertEqual(len(data), 2)
        self.assertEqual(len(data[0]["passphrase"].split("-")), 4)

    def test_empty_input(self):
        rc, _ = self.run_cli(["audit", "--stdin"], "")
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
