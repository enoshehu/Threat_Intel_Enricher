import unittest

from ioc_enricher.ioc import IOCType, classify, parse, refang, skip_reason


class RefangTests(unittest.TestCase):
    def test_common_defang_styles(self):
        self.assertEqual(refang("hxxp://evil[.]example/a"), "http://evil.example/a")
        self.assertEqual(refang("hxxps[://]evil(.)example"), "https://evil.example")
        self.assertEqual(refang("evil[dot]example"), "evil.example")
        self.assertEqual(refang("198.51.100[.]10"), "198.51.100.10")
        self.assertEqual(refang('  "203.0.113.5"  '), "203.0.113.5")


class ClassifyTests(unittest.TestCase):
    def test_types(self):
        cases = {
            "203.0.113.66": IOCType.IPV4,
            "2001:db8::1": IOCType.IPV6,
            "c2-panel.example": IOCType.DOMAIN,
            "sub.domain.co.uk": IOCType.DOMAIN,
            "https://invoice-portal.test/login.php": IOCType.URL,
            "d41d8cd98f00b204e9800998ecf8427e": IOCType.MD5,
            "a" * 40: IOCType.SHA1,
            "B" * 64: IOCType.SHA256,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertIs(classify(value), expected)

    def test_rejects_invalid_values(self):
        for value in ("999.999.999.999", "1.2.3", "-bad-.example", "g" * 32, "mailto://x", "hello"):
            with self.subTest(value=value):
                self.assertIs(classify(value), IOCType.UNKNOWN)


class ParseTests(unittest.TestCase):
    def test_comments_and_blank_lines_are_ignored(self):
        self.assertIsNone(parse("   "))
        self.assertIsNone(parse("# comment"))

    def test_normalisation(self):
        self.assertEqual(parse("C2-Panel[.]Example").value, "c2-panel.example")
        self.assertEqual(
            parse("D41D8CD98F00B204E9800998ECF8427E").value, "d41d8cd98f00b204e9800998ecf8427e"
        )
        self.assertEqual(parse("2001:DB8:0::1").value, "2001:db8::1")

    def test_keeps_original_input(self):
        self.assertEqual(parse("hxxp://a[.]example").raw, "hxxp://a[.]example")


class SkipReasonTests(unittest.TestCase):
    def test_internal_addresses_are_never_sent_out(self):
        for value in ("10.0.0.1", "192.168.1.50", "172.16.4.4", "127.0.0.1", "fe80::1", "fd00::1"):
            with self.subTest(value=value):
                self.assertIsNotNone(skip_reason(parse(value)))

    def test_public_and_documentation_addresses_are_looked_up(self):
        for value in ("8.8.8.8", "203.0.113.66", "2001:db8::bad", "c2-panel.example"):
            with self.subTest(value=value):
                self.assertIsNone(skip_reason(parse(value)))


if __name__ == "__main__":
    unittest.main()
