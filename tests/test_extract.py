from email.message import EmailMessage
from pathlib import Path

from threat_intel_enricher.extract import extract_file, extract_text, html_to_text
from threat_intel_enricher.ioc import IOCType

FIXTURES = Path(__file__).parent / "fixtures"


def values(extraction):
    return [(i.type, i.value) for i in extraction.iocs]


def test_alert_text():
    ex = extract_file(FIXTURES / "alert.txt")
    found = values(ex)
    assert (IOCType.URL, "https://update-check.top/gate.php?id=7") in found
    assert (IOCType.DOMAIN, "update-check.top") in found
    assert (IOCType.IPV4, "45.33.32.156") in found
    # Written as ...b00c::25de in the alert; normalised to the canonical RFC 5952 form.
    assert (IOCType.IPV6, "2a03:2880:f12f:83:face:b00c:0:25de") in found
    assert (IOCType.SHA256,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f") in found
    assert (IOCType.DOMAIN, "evil-cdn.net") in found
    assert (IOCType.DOMAIN, "invoice.zip") in found  # defanged, so the author meant it
    assert (IOCType.DOMAIN, "corp-mail.com") not in found  # email addresses aren't IOCs here

    text = " ".join(v for _, v in found)
    for noise in ["report.pdf", "notes.docx", "12345678901234567890123456789012", "999.1.1.1",
                  "1.2.3.4", "12:30:45"]:
        assert noise not in text
    assert ex.dropped_ambiguous == ["setup.zip"]
    private = [i for i in ex.iocs if i.value == "10.20.4.31"]
    assert private and not private[0].routable


def test_keep_ambiguous():
    assert (IOCType.DOMAIN, "setup.zip") in values(
        extract_file(FIXTURES / "alert.txt", keep_ambiguous=True))


def test_plain_list_is_just_text():
    ex = extract_text("# my list\nsetup.zip\n8.8.8.8\n")
    assert values(ex) == [(IOCType.DOMAIN, "setup.zip"), (IOCType.IPV4, "8.8.8.8")]


def test_dedup_keeps_first_position():
    ex = extract_text("evil.com then EVIL.com then evil[.]com")
    assert values(ex) == [(IOCType.DOMAIN, "evil.com")]


def test_html_hrefs_are_extracted():
    text = html_to_text('<p>Click <a href="http://phish-login.top/x">here</a></p>')
    assert "http://phish-login.top/x" in text


def test_eml_headers_links_and_attachment_hashes(tmp_path):
    msg = EmailMessage()
    msg["From"] = "IT Support <it@helpdesk-reset.top>"
    msg["Received"] = "from mail.helpdesk-reset.top ([45.33.32.156]) by mx.corp-mail.com"
    msg["Subject"] = "Password expiry"
    msg.set_content("Your password expires today.")
    msg.add_alternative('<a href="hxxps://helpdesk-reset[.]top/login">Keep password</a>',
                        subtype="html")
    msg.add_attachment(b"MZ fake payload", maintype="application", subtype="octet-stream",
                       filename="invoice.exe")
    path = tmp_path / "phish.eml"
    path.write_bytes(bytes(msg))

    found = values(extract_file(path))
    assert (IOCType.IPV4, "45.33.32.156") in found
    assert (IOCType.DOMAIN, "mail.helpdesk-reset.top") in found
    assert (IOCType.URL, "https://helpdesk-reset.top/login") in found
    import hashlib
    assert (IOCType.SHA256, hashlib.sha256(b"MZ fake payload").hexdigest()) in found


def _minimal_pdf(text: str) -> bytes:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
         b"/Resources << /Font << /F1 5 0 R >> >> >>"),
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = b"%PDF-1.4\n"
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
    return out


def test_pdf(tmp_path):
    path = tmp_path / "report.pdf"
    path.write_bytes(_minimal_pdf("C2 server: update-check[.]top at 45.33.32.156"))
    found = values(extract_file(path))
    assert (IOCType.DOMAIN, "update-check.top") in found
    assert (IOCType.IPV4, "45.33.32.156") in found
