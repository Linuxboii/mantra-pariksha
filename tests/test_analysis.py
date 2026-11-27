import math
import unittest

from mantra_pariksha import analysis as a


def kinds(pw):
    return [m.kind for m in a.analyze(pw).sequence]


class EntropyTests(unittest.TestCase):
    def test_pool_and_naive(self):
        self.assertEqual(a.pool_size("abc"), 26)
        self.assertEqual(a.pool_size("aB3"), 62)
        self.assertAlmostEqual(a.naive_entropy("abcd"), 4 * math.log2(26))
        self.assertEqual(a.naive_entropy(""), 0.0)

    def test_classes(self):
        self.assertEqual(a.charset_classes("aZ9!"),
                         ["lowercase", "uppercase", "digits", "symbols"])


class PatternTests(unittest.TestCase):
    def test_common_password(self):
        rep = a.analyze("password")
        self.assertEqual(rep.score, 0)
        self.assertEqual(kinds("password"), ["dictionary"])
        self.assertLess(rep.bits, 5)

    def test_bundled_list_size(self):
        self.assertGreaterEqual(len(a.common_passwords()), 990)

    def test_l33t(self):
        ms = [m for m in a.dictionary_matches("dr4g0n") if m.length == 6]
        self.assertTrue(ms)
        self.assertTrue(ms[0].info["l33t"])
        self.assertEqual(ms[0].info["word"], "dragon")

    def test_reversed(self):
        ms = [m for m in a.dictionary_matches("nogard") if m.length == 6]
        self.assertTrue(ms and ms[0].info["reversed"])

    def test_keyboard_walk(self):
        ms = a.keyboard_matches("xx5tgbyhn")
        self.assertTrue(any(m.token == "5tgb" or "5tgb" in m.token for m in ms))
        row = a.keyboard_matches("asdfgh")
        self.assertEqual(len(row), 1)
        self.assertEqual(row[0].info["turns"], 1)

    def test_sequence(self):
        ms = a.sequence_matches("x1234567y")
        self.assertEqual(ms[0].token, "1234567")
        desc = a.sequence_matches("zyxw")[0]
        self.assertEqual(desc.info["direction"], "descending")
        self.assertEqual(a.sequence_matches("a1b2"), [])

    def test_repeat(self):
        ms = a.repeat_matches("zzzzz")
        self.assertEqual(ms[0].info, {"unit_len": 1, "count": 5})
        ms = a.repeat_matches("blahblahblah")
        self.assertEqual(ms[0].info, {"unit_len": 4, "count": 3})

    def test_dates(self):
        toks = {m.token for m in a.date_matches("born15081990")
                if m.kind == "date"}
        self.assertIn("15081990", toks)
        toks = {m.token for m in a.date_matches("x2001-09-11x")}
        self.assertIn("2001-09-11", toks)
        self.assertFalse([m for m in a.date_matches("31022001")
                          if m.kind == "date" and m.length == 8])
        years = [m for m in a.date_matches("hello1987") if m.kind == "year"]
        self.assertEqual(years[0].token, "1987")

    def test_english_words(self):
        self.assertIn("word", kinds("correct-battery-staple"))


class ScoringTests(unittest.TestCase):
    def test_ordering(self):
        weak = a.analyze("qwerty123").bits
        mid = a.analyze("Summer2024!").bits
        strong = a.analyze("xK9#mQ2$vL7&pR4!").bits
        self.assertLess(weak, mid)
        self.assertLess(mid, strong)

    def test_random_is_strong(self):
        rep = a.analyze("xK9#mQ2$vL7&pR4!")
        self.assertEqual(rep.score, 4)
        self.assertEqual(rep.sequence, [])

    def test_pattern_entropy_never_exceeds_naive(self):
        for pw in ["password1", "aaaaaaaaaaaa", "Tr0ub4dor&3", "zx"]:
            rep = a.analyze(pw)
            self.assertLessEqual(rep.bits, rep.naive_bits + 1e-9)

    def test_crack_times_monotonic(self):
        rep = a.analyze("monkeyrabbit42")
        secs = [s for _, _, s, _ in rep.crack_times]
        self.assertEqual(secs, sorted(secs, reverse=True))

    def test_human_time(self):
        self.assertEqual(a.human_time(0.2), "instant")
        self.assertEqual(a.human_time(45), "45 seconds")
        self.assertEqual(a.human_time(3600), "1 hour")
        self.assertEqual(a.human_time(86400 * 3), "3 days")
        self.assertEqual(a.human_time(3.2e9 * 10), "centuries")

    def test_score_thresholds(self):
        self.assertEqual(a.score_for(10), 0)
        self.assertEqual(a.score_for(1e5), 1)
        self.assertEqual(a.score_for(1e7), 2)
        self.assertEqual(a.score_for(1e9), 3)
        self.assertEqual(a.score_for(1e12), 4)

    def test_json_masks_tokens(self):
        d = a.analyze("password").to_dict()
        self.assertEqual(d["patterns"][0]["token"], "********")
        d = a.analyze("password").to_dict(show_tokens=True)
        self.assertEqual(d["patterns"][0]["token"], "password")


if __name__ == "__main__":
    unittest.main()
