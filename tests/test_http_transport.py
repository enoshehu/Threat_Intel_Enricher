import io
import json
import unittest
import urllib.error
from unittest import mock

from ioc_enricher.ioc import parse
from ioc_enricher.sources import Request, SourceError, http_transport

IOC = parse("203.0.113.66")
REQ = Request("https://api.example/check", {"Key": "k"})


def http_error(code):
    return urllib.error.HTTPError(REQ.url, code, "error", {}, io.BytesIO(b""))


class HttpTransportTests(unittest.TestCase):
    def test_success_sends_headers_and_parses_json(self):
        response = mock.MagicMock()
        response.__enter__.return_value = io.BytesIO(json.dumps({"ok": 1}).encode())
        with mock.patch("urllib.request.urlopen", return_value=response) as urlopen:
            self.assertEqual(http_transport()("abuseipdb", IOC, REQ), {"ok": 1})
        sent = urlopen.call_args.args[0]
        self.assertEqual(sent.get_header("Key"), "k")
        self.assertTrue(sent.get_header("User-agent").startswith("ioc-enricher/"))

    def test_404_means_not_found(self):
        with mock.patch("urllib.request.urlopen", side_effect=http_error(404)):
            self.assertIsNone(http_transport()("virustotal", IOC, REQ))

    def test_errors_are_explained(self):
        for code, text in ((401, "API key rejected"), (429, "quota"), (500, "HTTP 500")):
            with (
                self.subTest(code=code),
                mock.patch("urllib.request.urlopen", side_effect=http_error(code)),
            ):
                with self.assertRaisesRegex(SourceError, text):
                    http_transport()("virustotal", IOC, REQ)

    def test_network_failure(self):
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
            with self.assertRaises(SourceError):
                http_transport()("otx", IOC, REQ)


if __name__ == "__main__":
    unittest.main()
