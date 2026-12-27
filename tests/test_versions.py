import unittest

from stackdash.versions import (AFFECTED, CHECK, NO, assess, fixed_in, make_range as R, parse, parse_expression)


class Versions(unittest.TestCase):
    def test_order(self):
        names = ["3.14.0a1", "3.14.0b1", "3.14.0-rc.1", "3.14.0", "3.14.1", "3.14.10", "3.15"]
        parsed = [parse(n) for n in names]
        self.assertEqual(sorted(parsed, key=lambda v: v.key()), parsed)
        self.assertTrue(parse("9.8") < parse("9.8p1"))
        self.assertTrue(parse("1.1.1") < parse("1.1.1w"))
        self.assertTrue(parse("v1.2").same(parse("1.2.0")))
        self.assertIsNone(parse("latest"))

    def test_bounds(self):
        r = [R("3.12.0", True, "3.12.4", False)]
        for version, want in {"3.12.0": AFFECTED, "3.12.3": AFFECTED, "3.12.4": NO, "3.11.9": NO, "3.13": NO,
                              "3.12.4rc1": AFFECTED, "": CHECK, "latest": CHECK}.items():
            self.assertEqual(assess(version, r), want, version)
        self.assertEqual(assess("2.0", [R("1.0", True, "2.0", True)]), AFFECTED)
        self.assertEqual(assess("1.0", [R("1.0", False, "2.0")]), NO)

    def test_short_version_is_not_guessed(self):
        self.assertEqual(assess("3.12", [R("3.12.0", True, "3.12.4")]), CHECK)
        self.assertEqual(assess("3.12", [R("3.12.1", True, "3.13.0")]), CHECK)
        self.assertEqual(assess("3.12", [R(end="3.13.2")]), AFFECTED)
        self.assertEqual(assess("16.3", [R("16.0", True, "16.4")]), AFFECTED)
        self.assertEqual(assess("3.12", [R(exact="3.12.5")]), CHECK)

    def test_wildcard_end(self):
        self.assertEqual(assess("6.1.70", [R("6.1.66", True, "6.1.*", True)]), AFFECTED)
        self.assertEqual(assess("6.2.0", [R("6.1.66", True, "6.1.*", True)]), NO)

    def test_lone_first_versions(self):
        listed = [R(exact="12.4.2"), R(exact="13.0.0")]
        self.assertEqual(assess("13.0.0", listed, loose_exact=True), AFFECTED)
        self.assertEqual(assess("13.0.5", listed, loose_exact=True), CHECK)
        self.assertEqual(assess("12.0.0", listed, loose_exact=True), NO)
        self.assertEqual(assess("13.0.5", listed), NO)

    def test_fixed(self):
        rs = [R(end="3.5.3"), R("3.6.0", True, "3.11.3")]
        self.assertEqual(fixed_in("3.5.1", rs), "3.5.3")
        self.assertEqual(fixed_in("3.7.0", rs), "3.11.3")
        self.assertEqual(fixed_in("", rs), "")
        self.assertEqual(fixed_in("1.0", [R(end="2.0", end_incl=True)]), "")

    def test_expression(self):
        self.assertEqual(parse_expression(">= 3.6.0, < 3.11.3"), R("3.6.0", True, "3.11.3", False))
        self.assertEqual(parse_expression("= 1.2"), R(exact="1.2"))
        self.assertIsNone(parse_expression("1.2.3"))
        self.assertIsNone(parse_expression("< 1.2 and maybe others"))


if __name__ == "__main__":
    unittest.main()
