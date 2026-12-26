#!/usr/bin/env python3
"""Generate the synthetic demo / test fixtures for TraceVault.

Everything produced here is invented: IP addresses come from the documentation
ranges (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), domains use
the reserved .test TLD / example.* names, and people are fictional. Output is
deterministic so hashes are stable between runs.

Usage:  python scripts/make_fixtures.py [output_dir]   (default: tests/fixtures/synthetic)
"""
import base64
import io
import os
import sqlite3
import struct
import sys
import zipfile

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "tests", "fixtures", "synthetic")
os.makedirs(OUT, exist_ok=True)
FIXED_ZIP_TIME = (2024, 3, 1, 9, 0, 0)


def write(name, data):
    path = os.path.join(OUT, name)
    mode = "wb" if isinstance(data, (bytes, bytearray)) else "w"
    with open(path, mode, **({} if mode == "wb" else {"encoding": "utf-8", "newline": "\n"})) as f:
        f.write(data)
    print(f"  {name:28s} {os.path.getsize(path):>8,d} bytes")


# ---------------------------------------------------------------- logs
def auth_log():
    lines = []
    for i in range(8):
        lines.append(f"Mar  4 03:12:{10 + i * 3:02d} web-01 sshd[2211]: Failed password for invalid user admin from 203.0.113.50 port {51000 + i} ssh2")
    lines.append("Mar  4 03:13:02 web-01 sshd[2211]: Failed password for root from 203.0.113.50 port 51010 ssh2")
    lines.append("Mar  4 03:15:40 web-01 sshd[2290]: Accepted publickey for deploy from 198.51.100.7 port 40022 ssh2: ED25519 SHA256:synthetic")
    lines.append("Mar  4 03:15:41 web-01 sshd[2290]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)")
    lines.append("Mar  4 03:20:05 web-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart app")
    lines.append("Mar  4 03:22:19 web-01 sshd[2301]: Invalid user test from 192.0.2.99 port 33333")
    return "\n".join(lines) + "\n"


def access_log():
    rows = [
        ("198.51.100.7", "GET", "/", 200, 5120),
        ("198.51.100.7", "GET", "/login", 200, 2048),
        ("203.0.113.50", "POST", "/login", 401, 312),
        ("203.0.113.50", "POST", "/login", 401, 312),
        ("203.0.113.50", "POST", "/login", 401, 312),
        ("203.0.113.50", "GET", "/wp-admin/install.php", 404, 180),
        ("203.0.113.50", "GET", "/.env", 404, 180),
        ("203.0.113.50", "GET", "/index.php?id=1%27%20OR%201=1--", 500, 90),
        ("192.0.2.20", "GET", "/static/app.js", 200, 88400),
    ]
    out = []
    for i, (ip, m, p, st, b) in enumerate(rows):
        out.append(f'{ip} - - [04/Mar/2024:03:{30 + i:02d}:00 +0000] "{m} {p} HTTP/1.1" {st} {b} "-" "Mozilla/5.0 (synthetic)"')
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- pcap
def ip_checksum(h):
    s = sum(struct.unpack("!%dH" % (len(h) // 2), h))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def ipv4(src, dst, proto, payload):
    ip = lambda a: bytes(int(x) for x in a.split("."))
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, ip(src), ip(dst))
    hdr = hdr[:10] + struct.pack("!H", ip_checksum(hdr)) + hdr[12:]
    return hdr + payload


def eth(payload):
    return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + payload


def udp(sp, dp, data):
    return struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data


def tcp(sp, dp, seq, ack, flags, data=b""):
    return struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0) + data


def dns_name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def dns_query(txid, name):
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", 1, 1)


def dns_answer(txid, name, addr):
    q = dns_name(name) + struct.pack("!HH", 1, 1)
    a = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes(int(x) for x in addr.split("."))
    return struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + q + a


def pcap():
    base = 1709522400  # 2024-03-04T03:20:00Z
    pkts = []
    t = 0.0
    def add(frame):
        nonlocal t
        pkts.append((base + int(t), int((t % 1) * 1_000_000), frame))
        t += 0.137
    client, resolver, server = "192.0.2.10", "192.0.2.53", "203.0.113.80"
    add(eth(ipv4(client, resolver, 17, udp(53001, 53, dns_query(0x1a2b, "update.malware-c2.test")))))
    add(eth(ipv4(resolver, client, 17, udp(53, 53001, dns_answer(0x1a2b, "update.malware-c2.test", server)))))
    add(eth(ipv4(client, resolver, 17, udp(53002, 53, dns_query(0x1a2c, "www.example.com")))))
    add(eth(ipv4(resolver, client, 17, udp(53, 53002, dns_answer(0x1a2c, "www.example.com", "198.51.100.25")))))
    add(eth(ipv4(client, server, 6, tcp(49152, 443, 1000, 0, 0x02))))
    add(eth(ipv4(server, client, 6, tcp(443, 49152, 5000, 1001, 0x12))))
    add(eth(ipv4(client, server, 6, tcp(49152, 443, 1001, 5001, 0x10))))
    for i in range(6):
        add(eth(ipv4(client, server, 6, tcp(49152, 443, 1001 + i * 200, 5001, 0x18, b"\x17\x03\x03" + bytes(197)))))
        add(eth(ipv4(server, client, 6, tcp(443, 49152, 5001 + i * 600, 1201 + i * 200, 0x18, b"\x17\x03\x03" + bytes(597)))))
    add(eth(ipv4(client, "198.51.100.25", 6, tcp(49160, 80, 1, 0, 0x02))))
    out = io.BytesIO()
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for sec, usec, frame in pkts:
        out.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        out.write(frame)
    return out.getvalue()


# ---------------------------------------------------------------- email
def eml():
    attachment = b"Invoice 2024-0042 (synthetic)\nAmount due: 1,250.00\n"
    return (
        "Received: from mx.example.org (mx.example.org [198.51.100.40])\r\n"
        "\tby mail.recipient.test with ESMTPS id ABC123; Mon, 4 Mar 2024 09:15:07 +0000\r\n"
        "Received: from sender-host.malware-c2.test (unknown [203.0.113.66])\r\n"
        "\tby mx.example.org with ESMTP id XYZ789; Mon, 4 Mar 2024 09:15:02 +0000\r\n"
        "Authentication-Results: mail.recipient.test; spf=fail smtp.mailfrom=billing@example-payments.test; dkim=none; dmarc=fail header.from=example-payments.test\r\n"
        'From: "Accounts Team <accounts@bank.example>" <billing@example-payments.test>\r\n'
        "Reply-To: collect@malware-c2.test\r\n"
        "To: Alex Analyst <alex@recipient.test>\r\n"
        "Subject: Overdue invoice 2024-0042 - action required\r\n"
        "Date: Mon, 4 Mar 2024 09:14:58 +0000\r\n"
        "Message-ID: <synthetic-0042@example-payments.test>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="BOUNDARY42"\r\n'
        "\r\n"
        "--BOUNDARY42\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "Dear customer,\r\n\r\nYour invoice is overdue. Pay now at hxxp://pay.malware-c2.test/inv?id=42 or\r\n"
        "http://203.0.113.80/login to avoid suspension.\r\n\r\nAccounts Team\r\n"
        "--BOUNDARY42\r\n"
        'Content-Type: application/pdf; name="invoice-0042.pdf"\r\n'
        'Content-Disposition: attachment; filename="invoice-0042.pdf.exe"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        + base64.encodebytes(attachment).decode().replace("\n", "\r\n")
        + "--BOUNDARY42--\r\n"
    )


# ---------------------------------------------------------------- docx
def docx():
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
          '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>')
    doc_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="http://pay.malware-c2.test/portal" TargetMode="External"/></Relationships>')
    paras = ["Payment instructions (synthetic test document)",
             "Transfer the outstanding balance to the account listed in the portal.",
             "Contact: collect@malware-c2.test or the server at 203.0.113.80.",
             "Reference hash: 44d88612fea8a8f36de82e1278abb02f"]
    body = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paras)
    body += '<w:p><w:hyperlink r:id="rId9"><w:r><w:t>Open portal</w:t></w:r></w:hyperlink></w:p>'
    document = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>' + body + "</w:body></w:document>")
    core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            "<dc:title>Payment instructions</dc:title><dc:creator>J. Synthetic</dc:creator>"
            '<dcterms:created xsi:type="dcterms:W3CDTF">2024-03-01T08:30:00Z</dcterms:created>'
            '<dcterms:modified xsi:type="dcterms:W3CDTF">2024-03-03T22:10:00Z</dcterms:modified>'
            "</cp:coreProperties>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in [("[Content_Types].xml", ct), ("_rels/.rels", rels), ("word/_rels/document.xml.rels", doc_rels), ("word/document.xml", document), ("docProps/core.xml", core)]:
            zi = zipfile.ZipInfo(name, FIXED_ZIP_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data)
    return buf.getvalue()


# ---------------------------------------------------------------- jpeg with EXIF
def exif_jpeg():
    # Minimal valid 1x1 baseline JPEG (grey) with an EXIF APP1 segment inserted after SOI.
    jpeg_1x1 = bytes.fromhex(
        "ffd8ffdb004300080606070605080707070909080a0c140d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c231c1c2837292c30313434341f27393d38323c2e333432"
        "ffc0000b080001000101011100ffc4001f0000010501010101010100000000000000000102030405060708090a0b"
        "ffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9fa"
        "ffda0008010100003f00fbd3ffd9")
    entries0 = [(0x010F, 2, b"SynthCam\x00"), (0x0110, 2, b"TV-1000\x00"), (0x0131, 2, b"TraceVault fixture\x00"), (0x0132, 2, b"2024:03:02 14:05:09\x00")]
    exif_entries = [(0x9003, 2, b"2024:03:02 14:05:09\x00")]

    def ifd(entries, offset, next_ifd=0, extra=None):
        # entries: (tag, type, bytes); returns bytes of IFD + data area, given absolute offset in TIFF.
        n = len(entries) + (1 if extra else 0)
        data_off = offset + 2 + n * 12 + 4
        head, data = struct.pack("<H", n), b""
        all_e = sorted(entries + ([extra] if extra else []), key=lambda e: e[0])
        for tag, typ, val in all_e:
            if typ == 4:
                head += struct.pack("<HHII", tag, 4, 1, val)
            elif len(val) <= 4:
                head += struct.pack("<HHI", tag, typ, len(val)) + val.ljust(4, b"\x00")
            else:
                head += struct.pack("<HHII", tag, typ, len(val), data_off + len(data))
                data += val + (b"\x00" if len(val) % 2 else b"")
        return head + struct.pack("<I", next_ifd) + data

    ifd0_off = 8
    tmp = ifd(entries0, ifd0_off, extra=(0x8769, 4, 0))
    exif_off = ifd0_off + len(tmp)
    ifd0 = ifd(entries0, ifd0_off, extra=(0x8769, 4, exif_off))
    exif = ifd(exif_entries, exif_off)
    tiff = b"II*\x00" + struct.pack("<I", ifd0_off) + ifd0 + exif
    app1 = b"Exif\x00\x00" + tiff
    seg = b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
    return jpeg_1x1[:2] + seg + jpeg_1x1[2:]


# ---------------------------------------------------------------- android
GETPROP = """[ro.product.manufacturer]: [SynthPhone]
[ro.product.model]: [SP-Test 7]
[ro.product.brand]: [synth]
[ro.build.version.release]: [14]
[ro.build.version.sdk]: [34]
[ro.build.version.security_patch]: [2024-02-05]
[ro.build.fingerprint]: [synth/sp7/sp7:14/UQ1A.240205.004/1:user/release-keys]
[ro.serialno]: [SYNTH0000000001]
[persist.sys.timezone]: [Etc/UTC]
"""

PACKAGES = """package:/data/app/~~synthA==/com.example.notes-1/base.apk=com.example.notes uid:10123 installer=com.android.vending
package:/data/app/~~synthB==/com.example.flashlight.pro-2/base.apk=com.example.flashlight.pro uid:10145 installer=com.example.sideloader
package:/system/app/Settings/Settings.apk=com.android.settings uid:1000
package:/system/priv-app/Phone/Phone.apk=com.android.phone uid:1001
"""

LOGCAT = """03-04 09:10:01.120  1200  1200 I ActivityManager: Start proc 4321:com.example.flashlight.pro/u0a145 for activity
03-04 09:10:02.450  4321  4340 W FlashSvc: requesting location permission
03-04 09:10:05.010  4321  4321 E AndroidRuntime: FATAL EXCEPTION: main
03-04 09:10:05.011  4321  4321 E AndroidRuntime: Process: com.example.flashlight.pro, PID: 4321
03-04 09:10:05.012  4321  4321 E AndroidRuntime: java.lang.SecurityException: synthetic test exception
03-04 09:11:00.000  1200  1250 I PackageManager: Package com.example.notes updated
"""


def sqlite_db(path):
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE contacts (id INTEGER PRIMARY KEY, name TEXT, handle TEXT);
        CREATE TABLE messages (id INTEGER PRIMARY KEY, contact_id INTEGER REFERENCES contacts(id), sent_at TEXT, direction TEXT, body TEXT, attachment BLOB);
        INSERT INTO contacts VALUES (1, 'Sam Synthetic', 'sam@example.test'), (2, 'Unknown', '+1-555-0100');
        INSERT INTO messages VALUES
          (1, 1, '2024-03-04T08:55:00Z', 'in',  'Did you get the invoice?', NULL),
          (2, 1, '2024-03-04T08:56:10Z', 'out', 'Yes, checking the portal now.', NULL),
          (3, 2, '2024-03-04T09:01:44Z', 'in',  'Pay via pay.malware-c2.test today.', X'89504E470D0A1A0A');
    """)
    con.commit()
    con.execute("PRAGMA journal_mode=DELETE")
    con.close()


# ---------------------------------------------------------------- IOC / OSINT imports
IOCS_CSV = """type,value,confidence,description,source,tags
domain,malware-c2.test,high,Synthetic C2 domain,fixture,phishing;c2
ipv4,203.0.113.50,medium,SSH brute force source (synthetic),fixture,bruteforce
ipv4,203.0.113.80,high,Payment portal host (synthetic),fixture,phishing
,44d88612fea8a8f36de82e1278abb02f,low,Hash referenced in document (synthetic),fixture,
"""

OSINT_CSV = """finding_type,value,title,description,classification,confidence,tags
domain,malware-c2.test,Phishing domain,Domain appears in the phishing email and document (synthetic).,observation,medium,phishing
ip,203.0.113.80,Portal server,Resolved from update.malware-c2.test in the capture (synthetic).,verified_fact,high,infrastructure
username,synth_collector,Handle on a forum,Same handle seen on two synthetic sites; identity NOT established.,unverified,low,handle
"""

STIX = """{
  "type": "bundle",
  "id": "bundle--6f1c2c3e-0000-4000-8000-000000000001",
  "objects": [
    {"type": "indicator", "spec_version": "2.1", "id": "indicator--6f1c2c3e-0000-4000-8000-000000000002",
     "created": "2024-03-04T00:00:00.000Z", "modified": "2024-03-04T00:00:00.000Z", "name": "Synthetic C2 resolver",
     "pattern": "[domain-name:value = 'update.malware-c2.test']", "pattern_type": "stix", "valid_from": "2024-03-04T00:00:00Z"},
    {"type": "indicator", "spec_version": "2.1", "id": "indicator--6f1c2c3e-0000-4000-8000-000000000003",
     "created": "2024-03-04T00:00:00.000Z", "modified": "2024-03-04T00:00:00.000Z", "name": "Synthetic scanner",
     "pattern": "[ipv4-addr:value = '192.0.2.99']", "pattern_type": "stix", "valid_from": "2024-03-04T00:00:00Z"}
  ]
}
"""

if __name__ == "__main__":
    print(f"Writing synthetic fixtures to {os.path.abspath(OUT)}")
    write("auth.log", auth_log())
    write("access.log", access_log())
    write("capture.pcap", pcap())
    write("phishing.eml", eml())
    write("payment-instructions.docx", docx())
    write("photo-exif.jpg", exif_jpeg())
    write("getprop.txt", GETPROP)
    write("packages.txt", PACKAGES)
    write("logcat.txt", LOGCAT)
    sqlite_db(os.path.join(OUT, "messages.db"))
    print(f"  {'messages.db':28s} {os.path.getsize(os.path.join(OUT, 'messages.db')):>8,d} bytes")
    write("iocs.csv", IOCS_CSV)
    write("osint-findings.csv", OSINT_CSV)
    write("stix-bundle.json", STIX)
    write("README.md", "# Synthetic fixtures\n\nGenerated by `scripts/make_fixtures.py`. All content is invented: documentation IP ranges (RFC 5737), `.test` / `example.*` domains, fictional names. Safe to share; contains no real investigation data.\n")
