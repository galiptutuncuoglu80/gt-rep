"""Tests for the UCMDB Jython adapter (printer_discovery/ucmdb/printer_by_ipp.py).

- CPython: probe logic parity with the Python scanner (socket transport).
- DiscoveryMain / OSH building with stand-in UCMDB modules.
- Jython: the real Java transport, when JYTHON_JAR points at a
  jython-standalone 2.7 jar and java is on PATH (skipped otherwise).
"""
import asyncio
import json
import os
import re
import shutil
import socket
import struct
import sys
import types
import unittest

from printer_discovery.scanner import scan
from printer_discovery.tests.test_ipp import FakePrinter

UCMDB_DIR = os.path.join(os.path.dirname(__file__), "..", "ucmdb")
sys.path.insert(0, UCMDB_DIR)
import printer_by_ipp  # noqa: E402

JYTHON_JAR = os.environ.get("JYTHON_JAR")
JAVA = shutil.which("java")


class SocketTransport:
    def port_open(self, ip, port):
        try:
            socket.create_connection((ip, port), 1).close()
            return True
        except OSError:
            return False

    def exchange(self, ip, port, tls, request):
        assert not tls
        s = socket.create_connection((ip, port), 2)
        s.settimeout(3)
        try:
            s.sendall(request)
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
                if printer_by_ipp.http_response_complete(data):
                    break
            return data
        finally:
            s.close()

    def udp_request(self, ip, port, payload, wait=0.5):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(wait)
        try:
            s.sendto(payload, (ip, port))
            try:
                return [s.recvfrom(65535)[0]]
            except socket.timeout:
                return []
        finally:
            s.close()


class FakeWsdDevice:
    """A DPWS printer on 127.0.0.1: WS-Discovery on UDP plus its HTTP metadata endpoint."""

    EPR = "urn:uuid:3f0e2a51-7c11-4d2e-9a6b-583879891b40"
    FAULT = ('<?xml version="1.0" encoding="UTF-8"?>'
             '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
             'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Body><s:Fault>'
             '<s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>a:DestinationUnreachable</s:Value>'
             '</s:Subcode></s:Code><s:Reason><s:Text xml:lang="en">No route can be determined</s:Text>'
             '</s:Reason></s:Fault></s:Body></s:Envelope>')

    def __init__(self, serial="E174M500123", xaddrs_in_probe=True, refuse=(), refusal="http", answer=True,
                 path="/wsd/device"):
        self.serial = serial
        self.xaddrs_in_probe = xaddrs_in_probe
        self.refuse = refuse  # which wsa:To targets the metadata endpoint refuses: "endpoint" id and/or "url"
        self.refusal = refusal  # how: "http" (HTTP 400) or "fault" (SOAP Fault sent with HTTP 200)
        self.answer = answer  # False: silent on udp (e.g. multicast discovery off), metadata still served
        self.path = path  # where the metadata service is; other paths answer 404
        self.udp_messages = []
        self.http_requests = []

    async def __aenter__(self):
        loop = asyncio.get_running_loop()
        self.http = await asyncio.start_server(self._http, "127.0.0.1", 0)
        self.http_port = self.http.sockets[0].getsockname()[1]
        self.xaddr = "http://127.0.0.1:%d%s" % (self.http_port, self.path)
        device = self

        class Udp(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                text = data.decode("utf-8")
                device.udp_messages.append(text)
                if not device.answer:
                    return
                mid = re.search(r"<wsa:MessageID>(.*?)</wsa:MessageID>", text).group(1)
                if "/discovery/Probe<" in text:
                    xaddrs = (device.xaddr + " http://[fe80::1]:%d%s" % (device.http_port, device.path)
                              if device.xaddrs_in_probe else None)
                    reply = device._match("ProbeMatches", "ProbeMatch", mid, xaddrs)
                elif "/discovery/Resolve<" in text:
                    reply = device._match("ResolveMatches", "ResolveMatch", mid, device.xaddr)
                else:
                    return
                self.transport.sendto(reply.encode("utf-8"), addr)

        self.udp, _ = await loop.create_datagram_endpoint(Udp, local_addr=("127.0.0.1", 0))
        self.udp_port = self.udp.get_extra_info("sockname")[1]
        return self

    async def __aexit__(self, *exc):
        self.udp.close()
        self.http.close()
        await self.http.wait_closed()

    def _match(self, outer, inner, mid, xaddrs):
        # Prefixes differ from ours on purpose (real devices pick their own).
        return ('<?xml version="1.0" encoding="UTF-8"?>'
                '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
                'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
                '<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/%s</a:Action>'
                '<a:RelatesTo>%s</a:RelatesTo></s:Header>'
                '<s:Body><d:%s><d:%s>'
                '<a:EndpointReference><a:Address>%s</a:Address></a:EndpointReference>'
                '<d:Types>wsdp:Device wprt:PrintDeviceType</d:Types>%s'
                '<d:MetadataVersion>1</d:MetadataVersion>'
                '</d:%s></d:%s></s:Body></s:Envelope>') % (
            outer, mid, outer, inner, self.EPR,
            "<d:XAddrs>%s</d:XAddrs>" % xaddrs if xaddrs else "", inner, outer)

    def _metadata(self):
        serial = "<wsdp:SerialNumber>%s</wsdp:SerialNumber>" % self.serial if self.serial is not None else ""
        return ('<?xml version="1.0" encoding="UTF-8"?>'
                '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
                'xmlns:wsx="http://schemas.xmlsoap.org/ws/2004/09/mex" '
                'xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"><soap:Body><wsx:Metadata>'
                '<wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">'
                '<wsdp:ThisModel><wsdp:Manufacturer xml:lang="en">RICOH</wsdp:Manufacturer>'
                '<wsdp:ManufacturerUrl>http://www.ricoh.com</wsdp:ManufacturerUrl>'
                '<wsdp:ModelName xml:lang="en">M 320F</wsdp:ModelName>'
                '<wsdp:ModelNumber>M320F</wsdp:ModelNumber></wsdp:ThisModel></wsx:MetadataSection>'
                '<wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">'
                '<wsdp:ThisDevice><wsdp:FriendlyName xml:lang="en">Lab &amp; Print</wsdp:FriendlyName>'
                '<wsdp:FirmwareVersion>V2.03</wsdp:FirmwareVersion>%s</wsdp:ThisDevice>'
                '</wsx:MetadataSection></wsx:Metadata></soap:Body></soap:Envelope>') % serial

    async def _http(self, reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        length = int(re.search(rb"Content-Length: (\d+)", head, re.I).group(1))
        body = (await reader.readexactly(length)).decode("utf-8")
        self.http_requests.append((head.decode("latin-1"), body))
        to = re.search(r"<wsa:To>(.*?)</wsa:To>", body).group(1)
        if head.split(b" ")[1].decode("ascii") != self.path:
            status, payload = "404 Not Found", b""
        elif ("url" if to == self.xaddr else "endpoint") in self.refuse:
            if self.refusal == "fault":
                status, payload = "200 OK", self.FAULT.encode("utf-8")
            else:
                status, payload = "400 Bad Request", b""
        else:
            status, payload = "200 OK", self._metadata().encode("utf-8")
        writer.write(("HTTP/1.1 %s\r\nContent-Type: application/soap+xml\r\nContent-Length: %d\r\n"
                      "Connection: close\r\n\r\n" % (status, len(payload))).encode("ascii") + payload)
        await writer.drain()
        writer.close()


class FakeRicohWeb:
    """A Ricoh Web Image Monitor on 127.0.0.1: guest status pages that need the cookie check."""

    CONFIG = "/web/guest/en/websys/status/configuration.cgi"
    COUNTER = "/web/guest/en/websys/status/getUnificationCounter.cgi"
    TOP = "/web/guest/en/websys/webArch/topPage.cgi"

    def __init__(self, mode="ok", serial="W393P800123"):
        self.mode = mode  # ok | counter (ID only on the counter page) | no_id | guest_disabled
        self.serial = serial
        self.requests = []

    async def __aenter__(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        self.server.close()
        await self.server.wait_closed()

    def _page(self, rows):
        cells = "".join('<tr><td nowrap>%s</td><td nowrap>:</td><td nowrap>%s</td></tr>' % r for r in rows)
        return ('<html><head><title>Web Image Monitor</title><script>'
                'self.document.cookie="cookieOnOffChecker=on; path=/";</script></head><body>'
                '<!-- Machine ID: 0000000000 (comments are not page text) -->'
                '<table>%s</table></body></html>' % cells)

    def _route(self, path, cookie):
        if "cookieOnOffChecker=on" not in cookie:
            return "302 Found", {"Location": "/web/guest/en/websys/webArch/message.cgi?messageId=cookieOff"}, ""
        if self.mode == "guest_disabled":
            return "302 Found", {"Location": "http://127.0.0.1:%d/web/guest/en/websys/webArch/authForm.cgi"
                                 % self.port}, ""
        if path == self.CONFIG:
            rows = [("Device Name", "RNP583879891B40"), ("System", "1.03")]
            if self.mode == "ok":
                rows.append(("Machine&nbsp;ID", self.serial))  # &nbsp; as some firmware writes it
            return "200 OK", {}, self._page(rows)
        if path == self.COUNTER and self.mode == "counter":
            return "200 OK", {}, '<html><body><p>Machine ID : %s</p><p>Total : 12345</p></body></html>' % self.serial
        if path == self.TOP:
            return "200 OK", {}, "<html><body><h2>RICOH M 320F</h2><p>Status: Ready</p></body></html>"
        return "404 Not Found", {}, ""

    async def _handle(self, reader, writer):
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
        path = head.split(" ")[1]
        headers = dict(line.split(": ", 1) for line in head.split("\r\n")[1:] if ": " in line)
        self.requests.append((path, headers))
        status, extra, body = self._route(path, headers.get("Cookie", ""))
        payload = body.encode("utf-8")
        lines = ["HTTP/1.1 %s" % status, "Content-Type: text/html; charset=UTF-8",
                 "Content-Length: %d" % len(payload), "Connection: close"]
        lines += ["%s: %s" % kv for kv in extra.items()]
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + payload)
        await writer.drain()
        writer.close()


class FakeWebSite:
    """Static pages on 127.0.0.1 (a printer's web UI), 404 for anything else; records the paths asked."""

    def __init__(self, pages):
        self.pages = pages
        self.requests = []

    async def __aenter__(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        self.server.close()
        await self.server.wait_closed()

    async def _handle(self, reader, writer):
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
        path = head.split(" ")[1]
        self.requests.append(path)
        body = self.pages.get(path)
        payload = (body or "").encode("utf-8")
        writer.write(("HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (
            "200 OK" if body is not None else "404 Not Found", len(payload))).encode("latin-1") + payload)
        await writer.drain()
        writer.close()


# A web UI like the newer small Ricoh models': a start page whose script loads the device data.
EXPLORE_SITE = {
    "/index.html": (
        '<!DOCTYPE html><html><head><title>Web Image Monitor</title>'
        '<link rel="stylesheet" href="css/main.css"><script src="js/jquery-3.5.1.min.js"></script>'
        '<script src="js/app.js"></script></head><body><img src="img/logo.png">'
        '<a href="status.html">Status</a> <a href="javascript:void(0)">x</a> '
        '<a href="http://www.ricoh.com/">Ricoh</a> <a href="/help/about.html">About</a>'
        '<form action="/cgi-bin/login.cgi" method="post"></form></body></html>'),
    "/js/app.js": ('var api={info:"/api/device/info",reboot:"/cgi-bin/reboot.cgi",'
                   'save:"/api/settings/save",jobs:"/api/jobs/list",other:"/api/xyz/abc"};'
                   'fetch("lang/en.json");'),
    "/lang/en.json": '{"machineId":"Machine ID","serialNo":"--------"}',
    "/api/device/info": '{"model":"M 320F","machineId":"3100R123456"}',
    "/status.html": "<html><body><p>Status: Ready</p></body></html>",
    "/help/about.html": "<html><body>About</body></html>",
}
EXPLORE_NEVER_ASKED = ("/cgi-bin/reboot.cgi", "/api/settings/save", "/api/jobs/list", "/cgi-bin/login.cgi",
                       "/js/jquery-3.5.1.min.js", "/img/logo.png", "/css/main.css", "/api/xyz/abc")

# The M 320F's own UI as seen in production: /index.html refreshes to index.asp, which links a
# main.asp per language; its Home page links the Status / Counter / Machine Information tabs.
M320F_SITE = {
    "/index.html": '<html><head><meta http-equiv="refresh" content="0; url=index.asp" /></head></html>',
    "/index.asp": ('<html><head><title>Index</title><link href="/css/style.css" rel="stylesheet"></head><body>'
                   '<a href="main.asp?Lang=de">Deutsch</a> <a href="main.asp?Lang=en-us">English</a> '
                   '<a href="main.asp?Lang=fr">Fran&ccedil;ais</a></body></html>'),
    "/main.asp?Lang=en-us": ('<html><head><title>Status</title></head><body>'
                             '<a href="/counter.asp?Lang=en-us">Counter</a> '
                             '<a href="/machinei.asp?Lang=en-us">Machine Information</a> '
                             '<a href="/version.asp">Version</a> <a href="/pass.asp?Lang=en-us">Password</a> '
                             '<a href="/faxRxStroeFile.asp?Lang=en-us">Fax</a></body></html>'),
    "/counter.asp?Lang=en-us": "<html><body><p>Counter: 12345</p></body></html>",
    "/machinei.asp?Lang=en-us": ('<html><body><table><tr><td>Machine ID</td><td>:</td><td>3100R123456</td></tr>'
                                 '<tr><td>Firmware Version</td><td>:</td><td>V2.03</td></tr></table></body></html>'),
}


# A Canon D1600-like web UI: printer-more-info points at /airprint.html (toner levels), the root
# page refreshes to the Remote UI login form, which the explorer reads but never sends.
CANON_SITE = {
    "/airprint.html": ('<html><head><title>AirPrint</title></head><body><h1>Canon D1600 Series</h1>'
                       '<p>Canon CRG121 Black Toner: 50%</p><a href="/">Remote UI</a></body></html>'),
    "/": '<html><head><meta http-equiv="refresh" content="0; URL=/login.html"></head></html>',
    "/login.html": ('<html><head><title>Remote UI: Login: D1600 Series</title><script src="/js/login.js"></script>'
                    '</head><body><p>Device Name: DET3PRINT</p><p>Product Name: D1600 Series</p>'
                    '<form action="/checkLogin.cgi" method="post"><input type="radio" name="i0012" value="1">'
                    'System Manager Mode <input type="radio" name="i0012" value="2">General User Mode '
                    '<input type="submit" value="Log In"></form></body></html>'),
    "/js/login.js": 'function chk(){ document.forms[0].submit(); } var next = "/portal_top.html";',
}


class FakeSlpAgent:
    """An SLPv2 service agent on 127.0.0.1 (udp) that answers SrvTypeRqst and AttrRqst."""

    TYPES = "service:printer,service:x-cpca"
    ATTRS = {"service:printer": "(printer-name=D1600 Series),(printer-make-and-model=Canon D1600 Series),"
                                "(x-serial-number=2PB012345)",
             "service:x-cpca": "(x-device-name=DET3PRINT),(x-mac-address=50:03:CF:BC:E1:0D)"}

    def __init__(self, mode="ok"):
        self.mode = mode  # ok | scope (serves scope CANON only) | silent | v1 (an SLPv1 agent)
        self.requests = []

    async def __aenter__(self):
        loop = asyncio.get_running_loop()
        agent = self

        class Udp(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                agent.requests.append(data)
                reply = agent._reply(data)
                if reply:
                    self.transport.sendto(reply, addr)

        self.udp, _ = await loop.create_datagram_endpoint(Udp, local_addr=("127.0.0.1", 0))
        self.port = self.udp.get_extra_info("sockname")[1]
        return self

    async def __aexit__(self, *exc):
        self.udp.close()

    @staticmethod
    def parse(data):
        """(function, xid, [strings of the body]) of a request; asserts the header is well formed."""
        assert data[0] == 2 and int.from_bytes(data[2:5], "big") == len(data), data
        assert data[5:10] == b"\x00" * 5, data  # no flags, no extensions
        lang_len = int.from_bytes(data[12:14], "big")
        assert data[14:14 + lang_len] == b"en"
        body, strings = data[14 + lang_len:], []
        while body:
            size = int.from_bytes(body[:2], "big")
            if size == 0xFFFF:  # naming authority: all
                strings.append(None)
                body = body[2:]
            else:
                strings.append(body[2:2 + size].decode())
                body = body[2 + size:]
        return data[1], int.from_bytes(data[10:12], "big"), strings

    def _reply(self, data):
        if self.mode == "silent":
            return None
        if self.mode == "v1":
            return b"\x01" + data[1:]
        function, xid, strings = self.parse(data)
        if function == 9:
            reply_function, scope, text = 10, strings[2], self.TYPES
        elif function == 6:
            reply_function, scope, text = 7, strings[2], self.ATTRS.get(strings[1], "")
        else:
            return None
        error = 0 if scope.upper() == ("CANON" if self.mode == "scope" else "DEFAULT") else 4
        text = "" if error else text
        payload = struct.pack(">HH", error, len(text)) + text.encode() + (b"\x00" if reply_function == 7 else b"")
        return (bytes([2, reply_function]) + (16 + len(payload)).to_bytes(3, "big") + b"\x00" * 5 +
                xid.to_bytes(2, "big") + b"\x00\x02en" + payload)


class ScriptedTransport:
    """Answers exchange() from a table {(port, tls, path): raw response or exception}; records requests."""

    def __init__(self, answers):
        self.answers = answers
        self.requests = []

    def exchange(self, ip, port, tls, request):
        path = request.split(b" ")[1].decode("ascii")
        self.requests.append((port, tls, path))
        answer = self.answers.get((port, tls, path), b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        if isinstance(answer, Exception):
            raise answer
        return answer


def _http_response(status, body="", headers=()):
    head = "HTTP/1.1 %s\r\nContent-Length: %d\r\n" % (status, len(body.encode("utf-8")))
    head += "".join("%s: %s\r\n" % kv for kv in headers)
    return (head + "\r\n").encode("latin-1") + body.encode("utf-8")


async def _start(mode):
    fp = FakePrinter(mode)
    server = await asyncio.start_server(fp.handle, "127.0.0.1", 0)
    return fp, server, server.sockets[0].getsockname()[1]


class AdapterProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_same_record_as_python_scanner(self):
        fp, server, port = await _start("ok")
        async with server:
            rec, attrs, open_ports, note = await asyncio.to_thread(
                printer_by_ipp.probe_host, "127.0.0.1", SocketTransport(), port)
            py = await scan(["127.0.0.1"], port=port, timeout=3)
        self.assertEqual(note, "")
        self.assertEqual(rec, py[0].record.to_row())
        self.assertEqual(rec["serial"], "PHBXX12345")
        self.assertEqual(fp.paths[-2:], ["/ipp/print", "/ipp"])

    async def test_auth_required(self):
        fp, server, port = await _start("auth")
        async with server:
            rec, _, open_ports, note = await asyncio.to_thread(
                printer_by_ipp.probe_host, "127.0.0.1", SocketTransport(), port)
        self.assertIsNone(rec)
        self.assertEqual(open_ports, [port])
        self.assertIn("auth required", note)


class FakeOSH:
    def __init__(self, ci_type, **attrs):
        self.ci_type = ci_type
        self.attrs = dict(attrs)

    def setStringAttribute(self, k, v):
        self.attrs[k] = v

    def setListAttribute(self, k, v):
        self.attrs[k] = list(v)


class FakeVector(list):
    def add(self, osh):
        self.append(osh)


def _install_fake_ucmdb_modules():
    vectors = types.ModuleType("appilog.common.system.types.vectors")
    vectors.ObjectStateHolderVector = FakeVector
    modeling = types.ModuleType("modeling")
    modeling.SERVICEADDRESS_TYPE_TCP = 1
    modeling.createHostOSH = lambda ip, cls: FakeOSH(cls, ip=ip)
    modeling.createIpOSH = lambda ip: FakeOSH("ip_address", name=ip)
    modeling.createLinkOSH = lambda cls, a, b: FakeOSH(cls, end1=a, end2=b)
    modeling.createInterfaceOSH = lambda mac, host: FakeOSH("interface", interface_macaddr=mac, host=host)
    modeling.createServiceAddressOsh = lambda h, ip, port, t, name: FakeOSH(
        "ip_service_endpoint", host=h, ip=ip, port=port, name=name)
    logger = types.ModuleType("logger")
    logger.messages = []
    for lvl in ("debug", "info", "warn", "error", "debugException"):
        setattr(logger, lvl, lambda msg, *a, _l=lvl: logger.messages.append((_l, msg)))
    mods = {"appilog": types.ModuleType("appilog"),
            "appilog.common": types.ModuleType("appilog.common"),
            "appilog.common.system": types.ModuleType("appilog.common.system"),
            "appilog.common.system.types": types.ModuleType("appilog.common.system.types"),
            "appilog.common.system.types.vectors": vectors,
            "modeling": modeling, "logger": logger}
    saved = {k: sys.modules.get(k) for k in mods}
    sys.modules.update(mods)
    return saved


class FakeFramework:
    def __init__(self, ip, params):
        self.ip = ip
        self.params = params
        self.warnings = []

    def getDestinationAttribute(self, name):
        assert name == "ip_address"
        return self.ip

    def getParameter(self, name):
        return self.params.get(name)

    def reportWarning(self, msg):
        self.warnings.append(msg)


class DiscoveryMainTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._saved = _install_fake_ucmdb_modules()
        # DiscoveryMain builds a JavaTransport; swap in the socket one.
        self._orig = printer_by_ipp.JavaTransport
        printer_by_ipp.JavaTransport = lambda *a: SocketTransport()
        # eSCL and SLP answer "nothing there" unless a test says otherwise; calls are recorded
        self._orig_sources = (printer_by_ipp.escl_info, printer_by_ipp.slp_info)
        self.escl_answer, self.slp_answer, self.escl_calls, self.slp_calls = None, None, [], []
        printer_by_ipp.escl_info = lambda ip, t: (self.escl_calls.append(ip), self.escl_answer or {
            "serial": "", "note": "no eSCL scanner capabilities (http:80 HTTP 404)"})[1]
        printer_by_ipp.slp_info = lambda ip, t: (self.slp_calls.append(ip), self.slp_answer or {
            "types": [], "attrs": [], "serial": "", "note": "no SLP answer on udp/427"})[1]

    def tearDown(self):
        printer_by_ipp.JavaTransport = self._orig
        printer_by_ipp.escl_info, printer_by_ipp.slp_info = self._orig_sources
        for k, v in self._saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

    async def test_reports_printer_ip_and_endpoint(self):
        _, server, port = await _start("ok")
        fw = FakeFramework("127.0.0.1", {"ippPort": str(port), "printerCiType": "netprinter"})
        async with server:
            oshv = await asyncio.to_thread(printer_by_ipp.DiscoveryMain, fw)
        types_ = [o.ci_type for o in oshv]
        self.assertEqual(types_, ["netprinter", "ip_address", "containment", "interface", "ip_service_endpoint"])
        self.assertEqual(oshv[3].attrs["interface_macaddr"], "A0B3CC010203")
        host = oshv[0]
        self.assertEqual(host.attrs["discovered_vendor"], "HP")
        self.assertEqual(host.attrs["discovered_model"], "LaserJet MFP M428fdw")
        self.assertEqual(host.attrs["serial_number"], "PHBXX12345")
        self.assertEqual(host.attrs["node_role"], ["printer"])
        self.assertIn("Location: Floor 3 - Fin.", host.attrs["description"])
        self.assertEqual(oshv[4].attrs["port"], port)
        self.assertEqual(fw.warnings, [])

    async def test_auth_required_warns_and_reports_nothing(self):
        _, server, port = await _start("auth")
        fw = FakeFramework("127.0.0.1", {"ippPort": str(port)})
        async with server:
            oshv = await asyncio.to_thread(printer_by_ipp.DiscoveryMain, fw)
        self.assertEqual(list(oshv), [])
        self.assertEqual(len(fw.warnings), 1)
        self.assertIn("auth required", fw.warnings[0])

    async def test_dump_attributes_reports_warnings_without_changing_ci(self):
        fp, server, port = await _start("ok")
        fw = FakeFramework("127.0.0.1", {"ippPort": str(port), "dumpAttributes": "true"})
        async with server:
            oshv = await asyncio.to_thread(printer_by_ipp.DiscoveryMain, fw)
        self.assertEqual(oshv[0].attrs["serial_number"], "PHBXX12345")
        self.assertTrue(fw.warnings)
        self.assertIn("IPP dump 127.0.0.1 (HP LaserJet MFP M428fdw)", fw.warnings[0])
        self.assertIn("HP uuid serial candidate=VNC3J10688, uuid MAC=A0B3CC010203", fw.warnings[0])
        self.assertIn("printer-device-id = MFG:HP", fw.warnings[0])
        self.assertIn("[part 1/", fw.warnings[0])
        self.assertEqual(fp.paths[-1], "/ipp")  # dump reuses the path that answered

    def _run_sync(self, record, params):
        orig = printer_by_ipp.probe_host
        printer_by_ipp.probe_host = lambda *a, **k: (dict(record), {}, [631], "")
        try:
            fw = FakeFramework(record["ip"], params)
            return printer_by_ipp.DiscoveryMain(fw), fw
        finally:
            printer_by_ipp.probe_host = orig

    async def _run_with_record(self, record, params):
        return self._run_sync(record, params)

    async def _run_with_wsd_device(self, record, params, device):
        # DiscoveryMain blocks, so it runs in a thread while the fake device answers.
        orig, orig_direct = printer_by_ipp.wsd_info, printer_by_ipp.WSD_DIRECT_ADDRESSES
        printer_by_ipp.wsd_info = lambda ip, transport, **kw: orig(ip, transport, device.udp_port, **kw)
        printer_by_ipp.WSD_DIRECT_ADDRESSES = (("http", device.http_port, "/wsd/mex"),)
        try:
            return await asyncio.to_thread(self._run_sync, record, params)
        finally:
            printer_by_ipp.wsd_info, printer_by_ipp.WSD_DIRECT_ADDRESSES = orig, orig_direct

    def _ricoh(self, device_id="MFG:RICOH;MDL:M 320F;CLS:PRINTER;"):
        return printer_by_ipp.build_record("127.0.0.1", 631, "ipp", "/ipp/print", "2.0", {
            "printer-make-and-model": ["RICOH M 320F"], "printer-device-id": [device_id]})

    async def test_wsd_serial_used_only_when_enabled(self):
        async with FakeWsdDevice() as dev:
            oshv, fw = await self._run_with_wsd_device(self._ricoh(), {}, dev)
            self.assertNotIn("serial_number", oshv[0].attrs)
            self.assertEqual(dev.udp_messages, [])  # off by default: not even asked
            oshv, fw = await self._run_with_wsd_device(self._ricoh(), {"useWsd": "true"}, dev)
        self.assertEqual(oshv[0].attrs["serial_number"], "E174M500123")
        self.assertEqual(fw.warnings, [])

    async def test_wsd_not_asked_when_device_id_has_serial(self):
        async with FakeWsdDevice() as dev:
            oshv, _ = await self._run_with_wsd_device(
                self._ricoh("MFG:RICOH;MDL:M 320F;SN:FROMIPP01;"), {"useWsd": "true"}, dev)
        self.assertEqual(oshv[0].attrs["serial_number"], "FROMIPP01")
        self.assertEqual(dev.udp_messages, [])

    async def test_dump_shows_wsd_without_setting_serial(self):
        async with FakeWsdDevice() as dev:
            oshv, fw = await self._run_with_wsd_device(self._ricoh(), {"dumpAttributes": "true"}, dev)
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertIn("device-id serial=-, WSD serial=E174M500123, HP uuid serial candidate=-", fw.warnings[0])
        self.assertIn("\nWSD: SerialNumber=E174M500123, Manufacturer=RICOH, ModelName=M 320F, ModelNumber=M320F, "
                      "FriendlyName=Lab & Print, FirmwareVersion=V2.03, address=%s" % dev.xaddr, fw.warnings[0])

    def _canon(self):
        return printer_by_ipp.build_record("127.0.0.1", 631, "ipp", "/ipp/print", "2.0", {
            "printer-make-and-model": ["CND1600 Series"],
            "printer-device-id": ["MFG:Canon;MDL:D1600 Series UFR II;CLS:PRINTER;"],
            "printer-uuid": ["urn:uuid:6d4ff0ce-6b11-11d8-8020-5003cfbce10d"],
            "printer-more-info": ["http://127.0.0.1:80/airprint.html"]})

    async def test_wsd_asked_directly_only_with_use_wsd_direct(self):
        # silent on udp/3702 (multicast discovery off) but serving its metadata at /wsd/mex
        async with FakeWsdDevice(answer=False, path="/wsd/mex") as dev:
            oshv, _ = await self._run_with_wsd_device(self._canon(), {"useWsd": "true"}, dev)
            self.assertNotIn("serial_number", oshv[0].attrs)
            self.assertEqual(dev.http_requests, [])  # not asked without useWsdDirect
            oshv, fw = await self._run_with_wsd_device(self._canon(), {"useWsd": "true", "useWsdDirect": "true"},
                                                       dev)
        self.assertEqual((oshv[0].attrs["serial_number"], fw.warnings), ("E174M500123", []))
        head, body = dev.http_requests[0]
        self.assertTrue(head.startswith("POST /wsd/mex HTTP/1.1\r\n"))
        self.assertIn("<wsa:To>urn:uuid:6d4ff0ce-6b11-11d8-8020-5003cfbce10d</wsa:To>", body)  # the IPP uuid

    async def test_dump_asks_wsd_directly_without_setting_serial(self):
        async with FakeWsdDevice(answer=False, path="/wsd/mex") as dev:
            oshv, fw = await self._run_with_wsd_device(self._canon(), {"useWsd": "true", "dumpAttributes": "true"},
                                                       dev)
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertIn("device-id serial=-, WSD serial=E174M500123,", fw.warnings[0])
        self.assertIn("\nWSD: SerialNumber=E174M500123, Manufacturer=RICOH, ModelName=M 320F, ModelNumber=M320F, "
                      "FriendlyName=Lab & Print, FirmwareVersion=V2.03, address=http://127.0.0.1:%d/wsd/mex, "
                      "asked directly (no WS-Discovery answer)\n" % dev.http_port, fw.warnings[0])

    async def test_escl_serial_used_only_when_enabled(self):
        self.escl_answer = {"serial": "CNB1X12345", "make_model": "Canon D1600 Series", "note": "",
                            "url": "http://127.0.0.1:80/eSCL/ScannerCapabilities"}
        oshv, _ = await self._run_with_record(self._canon(), {})
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertEqual(self.escl_calls, [])  # off by default: not even asked
        oshv, fw = await self._run_with_record(self._canon(), {"useEscl": "true"})
        self.assertEqual((oshv[0].attrs["serial_number"], fw.warnings), ("CNB1X12345", []))
        oshv, fw = await self._run_with_record(self._canon(), {"dumpAttributes": "true"})
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertIn("\nESCL: SerialNumber=CNB1X12345, MakeAndModel=Canon D1600 Series, "
                      "url=http://127.0.0.1:80/eSCL/ScannerCapabilities\n", fw.warnings[0])

    async def test_escl_not_asked_when_an_earlier_source_has_the_serial(self):
        rec = self._canon()
        rec["serial"] = "FROMIPP01"
        oshv, _ = await self._run_with_record(rec, {"useEscl": "true"})
        self.assertEqual((oshv[0].attrs["serial_number"], self.escl_calls), ("FROMIPP01", []))

    async def test_slp_only_in_the_dump_and_never_the_serial(self):
        self.slp_answer = {"types": ["service:printer"], "serial": "2PB012345", "note": "",
                           "attrs": [("service:printer", "(printer-name=D1600 Series),(x-serial-number=2PB012345)")]}
        oshv, _ = await self._run_with_record(self._canon(), {"useWsd": "true", "useEscl": "true"})
        self.assertEqual(self.slp_calls, [])
        oshv, fw = await self._run_with_record(self._canon(), {"dumpAttributes": "true", "useEscl": "true"})
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertIn("\nSLP: serial-like attribute=2PB012345, types=service:printer\nSLP service:printer "
                      "attributes: (printer-name=D1600 Series),(x-serial-number=2PB012345)", fw.warnings[-1])

    async def test_wsd_failure_never_drops_the_printer(self):
        orig = printer_by_ipp.wsd_info
        printer_by_ipp.wsd_info = lambda *a, **k: 1 / 0
        try:
            oshv, fw = await self._run_with_record(self._ricoh(), {"useWsd": "true", "dumpAttributes": "true"})
        finally:
            printer_by_ipp.wsd_info = orig
        self.assertEqual(oshv[0].ci_type, "netprinter")
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertIn("WSD: note: WSD query failed: division by zero", fw.warnings[0])

    async def test_dump_failure_never_drops_the_printer(self):
        orig_info, orig_summary = printer_by_ipp.wsd_info, printer_by_ipp.format_wsd_summary
        printer_by_ipp.wsd_info = lambda *a, **k: {"serial": "E174M500123", "note": ""}
        printer_by_ipp.format_wsd_summary = lambda *a: 1 / 0
        try:
            oshv, fw = await self._run_with_record(self._ricoh(), {"useWsd": "true", "dumpAttributes": "true"})
        finally:
            printer_by_ipp.wsd_info, printer_by_ipp.format_wsd_summary = orig_info, orig_summary
        self.assertEqual(oshv[0].ci_type, "netprinter")
        self.assertEqual(oshv[0].attrs["serial_number"], "E174M500123")  # a dump failure loses nothing
        self.assertEqual(fw.warnings, [])

    async def _run_with_sources(self, record, params, wsd_serial="", ricoh_web=None, explore=None):
        """
        DiscoveryMain with WSD, the Ricoh web reader and explorer replaced;
        returns (oshv, fw, ricoh_calls). Explorer calls go to self.explore_calls.
        """
        calls = []
        self.explore_calls = []
        transports = []  # (connect, timeout) of each JavaTransport DiscoveryMain builds

        def fake_ricoh(ip, transport):
            calls.append(ip)
            if isinstance(ricoh_web, Exception):
                raise ricoh_web
            return ricoh_web or {"serial": "W393P800123", "url": "http://x/config", "note": "", "pages": []}

        def fake_explore(ip, transport, start, bases, more_starts=()):
            self.explore_calls.append((ip, start, tuple(bases), tuple(more_starts), transports[-1]))
            if isinstance(explore, Exception):
                raise explore
            return explore or {"serial": "", "base": "https:443", "start": start, "candidates": [],
                               "note": "no serial number / Machine ID found",
                               "fetched": [(start, "HTTP 200, 10 chars")]}

        saved = (printer_by_ipp.wsd_info, printer_by_ipp.ricoh_web_info, printer_by_ipp.web_explore,
                 printer_by_ipp.JavaTransport)
        printer_by_ipp.wsd_info = lambda *a, **k: {"serial": wsd_serial, "note": "" if wsd_serial else "no answer"}
        printer_by_ipp.ricoh_web_info = fake_ricoh
        printer_by_ipp.web_explore = fake_explore
        printer_by_ipp.JavaTransport = lambda *a: (transports.append(a), SocketTransport())[1]
        try:
            oshv, fw = await self._run_with_record(record, params)
        finally:
            (printer_by_ipp.wsd_info, printer_by_ipp.ricoh_web_info, printer_by_ipp.web_explore,
             printer_by_ipp.JavaTransport) = saved
        return oshv, fw, calls

    async def test_ricoh_web_serial_used_only_when_enabled(self):
        oshv, _, calls = await self._run_with_sources(self._ricoh(), {})
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertEqual(calls, [])  # off by default: not even asked
        oshv, fw, calls = await self._run_with_sources(self._ricoh(), {"useRicohWeb": "true"})
        self.assertEqual(oshv[0].attrs["serial_number"], "W393P800123")
        self.assertEqual((calls, fw.warnings), (["127.0.0.1"], []))

    async def test_ricoh_web_only_for_ricoh_and_after_wsd(self):
        canon = printer_by_ipp.build_record("127.0.0.1", 631, "ipp", "/ipp/print", "2.0", {
            "printer-make-and-model": ["Canon D1600 Series"], "printer-device-id": ["MFG:Canon;MDL:D1600;"]})
        _, _, calls = await self._run_with_sources(canon, {"useRicohWeb": "true"})
        self.assertEqual(calls, [])
        oshv, _, calls = await self._run_with_sources(
            self._ricoh(), {"useWsd": "true", "useRicohWeb": "true"}, wsd_serial="WSD0012345")
        self.assertEqual((oshv[0].attrs["serial_number"], calls), ("WSD0012345", []))

    async def test_dump_shows_ricoh_web_without_setting_serial(self):
        oshv, fw, _ = await self._run_with_sources(self._ricoh(), {"dumpAttributes": "true"})
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertIn("\nRICOH WEB: Machine ID=W393P800123, page=http://x/config\n", fw.warnings[0])

    async def test_ricoh_web_failure_never_drops_the_printer(self):
        oshv, fw, _ = await self._run_with_sources(
            self._ricoh(), {"useRicohWeb": "true", "dumpAttributes": "true"}, ricoh_web=ZeroDivisionError("boom"))
        self.assertEqual(oshv[0].ci_type, "netprinter")
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertIn("RICOH WEB: note: Ricoh web query failed: boom", fw.warnings[0])

    NO_ID = {"serial": "", "url": "", "note": "guest pages not available (see pages)", "pages": []}

    async def test_dump_explores_the_web_ui_when_guest_pages_have_no_machine_id(self):
        rec = self._ricoh()
        rec["more_info"] = "http://127.0.0.1:80/index.html"  # the M 320F's printer-more-info
        found = {"serial": "3100R123456", "url": "https://127.0.0.1:443/api/device/info", "base": "https:443",
                 "start": "/index.html", "candidates": [("3100R123456", "/api/device/info")],
                 "fetched": [("/index.html", "HTTP 200, 99 chars, 3 refs")], "note": ""}
        oshv, fw, _ = await self._run_with_sources(rec, {"dumpAttributes": "true"}, ricoh_web=self.NO_ID,
                                                   explore=found)
        self.assertEqual(self.explore_calls, [("127.0.0.1", "/index.html", (("http", 80), ("https", 443)), ("/",),
                                               (1500, 15000))])
        self.assertNotIn("serial_number", oshv[0].attrs)  # diagnostics only, even with useRicohWeb off or on
        last = fw.warnings[-1]
        self.assertIn("[part %d/%d]\nWEB EXPLORE (https:443, start /index.html): serial / Machine ID candidates: "
                      "3100R123456 at /api/device/info\nfetched: /index.html HTTP 200" % (
                          len(fw.warnings), len(fw.warnings)), last)
        oshv, fw, _ = await self._run_with_sources(rec, {"dumpAttributes": "true", "useRicohWeb": "true"},
                                                   ricoh_web=self.NO_ID, explore=found)
        self.assertNotIn("serial_number", oshv[0].attrs)

    async def test_explorer_only_in_dump_mode_and_only_without_any_serial(self):
        await self._run_with_sources(self._ricoh(), {"useRicohWeb": "true"}, ricoh_web=self.NO_ID)
        self.assertEqual(self.explore_calls, [])
        await self._run_with_sources(self._ricoh(), {"dumpAttributes": "true"})  # guest pages had the ID
        self.assertEqual(self.explore_calls, [])
        await self._run_with_sources(self._canon(), {"dumpAttributes": "true"}, wsd_serial="WSD0012345")
        self.assertEqual(self.explore_calls, [])  # WSD had one (even with useWsd off)
        await self._run_with_sources(self._ricoh(), {"dumpAttributes": "true"}, ricoh_web=self.NO_ID)
        self.assertEqual(self.explore_calls, [("127.0.0.1", "/index.html", (("http", 80), ("https", 443)), ("/",),
                                               (1500, 15000))])  # no printer-more-info

    async def test_dump_explores_a_canon_from_its_more_info_page(self):
        oshv, fw, calls = await self._run_with_sources(self._canon(), {"dumpAttributes": "true"})
        self.assertEqual(calls, [])  # the Ricoh pages are only for Ricoh
        self.assertEqual(self.explore_calls, [("127.0.0.1", "/airprint.html", (("http", 80), ("https", 443)),
                                               ("/",), (1500, 15000))])
        self.assertNotIn("serial_number", oshv[0].attrs)
        self.assertEqual((self.escl_calls, self.slp_calls), (["127.0.0.1"], ["127.0.0.1"]))
        self.assertIn("\nWEB EXPLORE (https:443, start /airprint.html): note: no serial number / Machine ID found",
                      fw.warnings[-1])
        self.assertIn("\nSLP: note: no SLP answer on udp/427", fw.warnings[-2])
        self.assertIn("\nESCL: note: no eSCL scanner capabilities (http:80 HTTP 404)\n", fw.warnings[0])
        rec = self._canon()
        rec["more_info"] = "https://127.0.0.1:8443/airprint.html"
        await self._run_with_sources(rec, {"dumpAttributes": "true"})
        self.assertEqual(self.explore_calls[0][2], (("https", 8443), ("http", 80), ("https", 443)))

    async def test_explorer_failure_never_drops_the_printer(self):
        oshv, fw, _ = await self._run_with_sources(self._ricoh(), {"dumpAttributes": "true"},
                                                   ricoh_web=self.NO_ID, explore=ZeroDivisionError("boom"))
        self.assertEqual(oshv[0].ci_type, "netprinter")
        self.assertIn("\nWEB EXPLORE (-, start -): note: Web explore query failed: boom", fw.warnings[-1])

    async def test_hp_uuid_serial_only_used_when_enabled(self):
        rec = printer_by_ipp.build_record("10.0.0.5", 631, "ipp", "/ipp/print", "2.0", {
            "printer-make-and-model": ["HP Color LaserJet Pro M454dw"],
            "printer-device-id": ["MFG:HP;MDL:Color LaserJet Pro M454dw;"],
            "printer-uuid": ["urn:uuid:564e4238-5431-3038-3533-a0d3c1123456"],
        })
        oshv, _ = await self._run_with_record(rec, {})
        self.assertNotIn("serial_number", oshv[0].attrs)
        oshv, _ = await self._run_with_record(rec, {"useHpUuidSerial": "true"})
        self.assertEqual(oshv[0].attrs["serial_number"], "VNB8T10853")

    async def test_hp_uuid_serial_ignored_for_other_vendors(self):
        rec = printer_by_ipp.build_record("10.0.0.6", 631, "ipp", "/ipp/print", "2.0", {
            "printer-make-and-model": ["Canon iR-ADV C5535"],
            "printer-uuid": ["urn:uuid:564e4238-5431-3038-3533-a0d3c1123456"],
        })
        oshv, _ = await self._run_with_record(rec, {"useHpUuidSerial": "true"})
        self.assertNotIn("serial_number", oshv[0].attrs)

    async def test_canon_mac_reported_as_interface(self):
        rec = printer_by_ipp.build_record("10.0.0.7", 631, "ipp", "/ipp/print", "2.0", {
            "printer-make-and-model": ["Canon imageFORCE 1440 / 1440F"],
            "printer-uuid": ["urn:uuid:6d4ff0ce-6b11-11d8-8020-6cf2d8000001"],
        })
        oshv, _ = await self._run_with_record(rec, {})
        ifaces = [o for o in oshv if o.ci_type == "interface"]
        self.assertEqual([i.attrs["interface_macaddr"] for i in ifaces], ["6CF2D8000001"])
        self.assertIs(ifaces[0].attrs["host"], oshv[0])
        oshv, _ = await self._run_with_record(rec, {"reportMacFromUuid": "false"})
        self.assertEqual([o for o in oshv if o.ci_type == "interface"], [])

    async def test_interface_failure_still_reports_printer(self):
        rec = printer_by_ipp.build_record("10.0.0.8", 631, "ipp", "/ipp/print", "2.0", {
            "printer-uuid": ["urn:uuid:6d4ff0ce-6b11-11d8-8020-6cf2d8000002"],
        })
        modeling = sys.modules["modeling"]
        orig = modeling.createInterfaceOSH
        modeling.createInterfaceOSH = lambda *a: 1 / 0
        try:
            oshv, _ = await self._run_with_record(rec, {})
        finally:
            modeling.createInterfaceOSH = orig
        self.assertEqual([o.ci_type for o in oshv], ["netprinter", "ip_address", "containment", "ip_service_endpoint"])

    def test_closed_port_is_silent(self):
        fw = FakeFramework("127.0.0.1", {"ippPort": "1"})
        oshv = printer_by_ipp.DiscoveryMain(fw)
        self.assertEqual(list(oshv), [])
        self.assertEqual(fw.warnings, [])


class WsdTests(unittest.IsolatedAsyncioTestCase):
    async def _info(self, dev):
        return await asyncio.to_thread(printer_by_ipp.wsd_info, "127.0.0.1", SocketTransport(), dev.udp_port)

    async def test_serial_from_device_metadata(self):
        async with FakeWsdDevice() as dev:
            info = await self._info(dev)
        self.assertEqual(info, {
            "serial": "E174M500123", "manufacturer": "RICOH", "model": "M 320F", "model_number": "M320F",
            "friendly_name": "Lab & Print", "firmware": "V2.03", "address": dev.xaddr, "direct": False, "note": ""})
        self.assertIn("<wsd:Types>wsdp:Device</wsd:Types>", dev.udp_messages[0])
        head, body = dev.http_requests[0]
        self.assertTrue(head.startswith("POST /wsd/device HTTP/1.1\r\n"))
        self.assertIn("Content-Type: application/soap+xml; charset=utf-8", head)
        self.assertIn("<wsa:To>%s</wsa:To>" % dev.EPR, body)
        self.assertIn("<wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</wsa:Action>", body)

    async def test_resolve_when_probe_match_has_no_address(self):
        async with FakeWsdDevice(xaddrs_in_probe=False) as dev:
            info = await self._info(dev)
        self.assertEqual(info["serial"], "E174M500123")
        self.assertEqual(len(dev.udp_messages), 2)
        self.assertIn("/discovery/Resolve</wsa:Action>", dev.udp_messages[1])
        self.assertIn("<wsa:Address>%s</wsa:Address>" % dev.EPR, dev.udp_messages[1])

    async def test_url_as_target_when_endpoint_id_is_refused(self):
        for refusal in ("http", "fault"):
            async with FakeWsdDevice(refuse=("endpoint",), refusal=refusal) as dev:
                info = await self._info(dev)
            self.assertEqual((info["serial"], info["note"]), ("E174M500123", ""), refusal)
            targets = [re.search(r"<wsa:To>(.*?)</wsa:To>", body).group(1) for _, body in dev.http_requests]
            self.assertEqual(targets, [dev.EPR, dev.xaddr], refusal)

    async def test_refused_for_every_target(self):
        cases = [("http", "metadata request answered HTTP 400"),
                 ("fault", "metadata request answered a SOAP fault: No route can be determined")]
        for refusal, note in cases:
            async with FakeWsdDevice(refuse=("endpoint", "url"), refusal=refusal) as dev:
                info = await self._info(dev)
            self.assertEqual((info["serial"], info["manufacturer"], info["note"]), ("", "", note))
            self.assertEqual(len(dev.http_requests), 2)

    async def test_no_answer(self):
        async with FakeWsdDevice(answer=False) as dev:
            info = await self._info(dev)
        self.assertEqual((info["serial"], info["note"]), ("", "no WS-Discovery answer on udp/%d" % dev.udp_port))
        self.assertEqual(dev.http_requests, [])

    UUID = "urn:uuid:6d4ff0ce-6b11-11d8-8020-5003cfbce10d"

    async def _direct(self, dev, direct, endpoints=(UUID,)):
        return await asyncio.to_thread(printer_by_ipp.wsd_info, "127.0.0.1", SocketTransport(), dev.udp_port,
                                       direct=direct, endpoints=endpoints)

    async def test_asked_directly_when_nothing_answers_on_udp(self):
        async with FakeWsdDevice(answer=False, path="/wsd/mex") as dev:
            info = await self._direct(dev, [("http", dev.http_port, "/wsd/mex")])
        self.assertEqual((info["serial"], info["address"], info["direct"], info["note"]),
                         ("E174M500123", dev.xaddr, True, ""))
        self.assertEqual(len(dev.udp_messages), 1)  # the probe went out first
        targets = [re.search(r"<wsa:To>(.*?)</wsa:To>", body).group(1) for _, body in dev.http_requests]
        self.assertEqual(targets, [self.UUID])
        self.assertIn("asked directly (no WS-Discovery answer)", printer_by_ipp.format_wsd_summary(info))

    async def test_asked_directly_with_the_url_when_the_endpoint_id_is_refused(self):
        async with FakeWsdDevice(answer=False, path="/wsd/mex", refuse=("endpoint",), refusal="fault") as dev:
            info = await self._direct(dev, [("http", dev.http_port, "/wsd/mex")])
        self.assertEqual((info["serial"], info["direct"]), ("E174M500123", True))
        targets = [re.search(r"<wsa:To>(.*?)</wsa:To>", body).group(1) for _, body in dev.http_requests]
        self.assertEqual(targets, [self.UUID, dev.xaddr])

    async def test_asked_directly_but_nothing_there(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
        s.close()
        async with FakeWsdDevice(answer=False, path="/wsd/device") as dev:
            info = await self._direct(dev, [("http", dev.http_port, "/wsd/mex"), ("http", closed_port, "/wsd/mex")],
                                      endpoints=())
        self.assertEqual((info["serial"], info["direct"], info["address"]), ("", False, ""))
        self.assertTrue(info["note"].startswith(
            "no WS-Discovery answer on udp/%d; asked directly: http://127.0.0.1:%d/wsd/mex metadata request "
            "answered HTTP 404; http://127.0.0.1:%d/wsd/mex no answer: " % (dev.udp_port, dev.http_port,
                                                                            closed_port)), info["note"])
        self.assertEqual(len(dev.http_requests), 1)  # only the URL as target, once

    async def test_direct_addresses_unused_when_the_probe_is_answered(self):
        async with FakeWsdDevice() as dev:
            info = await self._direct(dev, [("http", dev.http_port, "/wsd/mex")])
        self.assertEqual((info["serial"], info["address"], info["direct"]), ("E174M500123", dev.xaddr, False))
        self.assertEqual([h.split(" ")[1] for h, _ in dev.http_requests], ["/wsd/device"])

    async def test_missing_or_placeholder_serial(self):
        cases = [(None, "device metadata has no serial number"),
                 ("000000000", 'placeholder serial "000000000" ignored'),
                 ("N/A", 'placeholder serial "N/A" ignored')]
        for serial, note in cases:
            async with FakeWsdDevice(serial=serial) as dev:
                info = await self._info(dev)
            self.assertEqual((info["serial"], info["note"], info["manufacturer"]), ("", note, "RICOH"))


class WsdParsingTests(unittest.TestCase):
    def test_answers_to_other_requests_are_ignored(self):
        xml = FakeWsdDevice()._match("ProbeMatches", "ProbeMatch", "urn:uuid:theirs", "http://10.0.0.9/wsd")
        self.assertEqual(printer_by_ipp.parse_wsd_matches(xml, "urn:uuid:mine"), [])
        expected = [{"epr": FakeWsdDevice.EPR, "xaddrs": ["http://10.0.0.9/wsd"],
                     "types": ["wsdp:Device", "wprt:PrintDeviceType"]}]
        self.assertEqual(printer_by_ipp.parse_wsd_matches(xml, "urn:uuid:theirs"), expected)
        self.assertEqual(printer_by_ipp.parse_wsd_matches(xml, "URN:UUID:THEIRS"), expected)

    def test_soap_fault(self):
        self.assertEqual(printer_by_ipp.soap_fault(FakeWsdDevice.FAULT), "No route can be determined")
        self.assertEqual(printer_by_ipp.soap_fault("<s:Envelope><s:Body><s:Fault/></s:Body></s:Envelope>"), "")
        self.assertIsNone(printer_by_ipp.soap_fault(FakeWsdDevice()._metadata()))

    def test_choose_xaddr_prefers_the_triggered_ip(self):
        xaddrs = ["http://[fe80::1]:80/wsd", "http://printer.local:5357/dev", "https://10.0.0.5/wsd/x?y=1"]
        self.assertEqual(printer_by_ipp.choose_xaddr(xaddrs, "10.0.0.5"),
                         ("https://10.0.0.5/wsd/x?y=1", "https", 443, "/wsd/x?y=1"))
        self.assertEqual(printer_by_ipp.choose_xaddr(xaddrs, "10.0.0.6"),
                         ("http://printer.local:5357/dev", "http", 5357, "/dev"))
        self.assertEqual(printer_by_ipp.choose_xaddr(xaddrs[:1], "10.0.0.6"),
                         ("http://[fe80::1]:80/wsd", "http", 80, "/wsd"))
        self.assertIsNone(printer_by_ipp.choose_xaddr(["soap.udp://10.0.0.5:3702"], "10.0.0.5"))

    def test_usable_serial(self):
        for bad in ("", "  ", "0000", "N/A", "unknown", "XXXXXXXX", "-", "x" * 65):
            self.assertEqual(printer_by_ipp.usable_serial(bad), "", bad)
        self.assertEqual(printer_by_ipp.usable_serial(" 3920M800123 "), "3920M800123")

    def test_get_request_escapes_the_target(self):
        xml = printer_by_ipp.build_wsd_get("urn:uuid:1", "http://10.0.0.5/wsd?a=1&b=<2>")
        self.assertIn("<wsa:To>http://10.0.0.5/wsd?a=1&amp;b=&lt;2&gt;</wsa:To>", xml)

    def test_self_closing_and_entity_values(self):
        meta = printer_by_ipp.parse_wsd_metadata(
            '<wsdp:ThisDevice><wsdp:SerialNumber/><wsdp:FriendlyName>R&#228;um &#x41;</wsdp:FriendlyName>'
            '</wsdp:ThisDevice>')
        self.assertEqual((meta["serial"], meta["friendly_name"]), ("", "R\u00e4um A"))


class RicohWebTests(unittest.IsolatedAsyncioTestCase):
    async def _info(self, web):
        return await asyncio.to_thread(printer_by_ipp.ricoh_web_info, "127.0.0.1", SocketTransport(),
                                       bases=[("http", web.port)])

    async def test_machine_id_from_device_info_page(self):
        async with FakeRicohWeb() as web:
            info = await self._info(web)
        self.assertEqual((info["serial"], info["note"]), ("W393P800123", ""))
        self.assertEqual(info["url"], "http://127.0.0.1:%d%s" % (web.port, FakeRicohWeb.CONFIG))
        self.assertEqual([p for p, _ in web.requests], [FakeRicohWeb.CONFIG])  # stops at the first ID
        path, headers = web.requests[0]
        self.assertEqual(headers["Cookie"], "cookieOnOffChecker=on")
        self.assertEqual(headers["Host"], "127.0.0.1:%d" % web.port)

    async def test_counter_page_when_device_info_has_none(self):
        async with FakeRicohWeb(mode="counter") as web:
            info = await self._info(web)
        self.assertEqual(info["serial"], "W393P800123")
        self.assertTrue(info["url"].endswith(FakeRicohWeb.COUNTER))
        self.assertTrue(info["pages"][0][1].startswith("HTTP 200, no Machine ID; page text: "), info["pages"])

    async def test_guest_access_disabled(self):
        async with FakeRicohWeb(mode="guest_disabled") as web:
            info = await self._info(web)
        self.assertEqual((info["serial"], info["note"]), ("", "guest pages not available (see pages)"))
        self.assertEqual(len(info["pages"]), 4)
        self.assertTrue(info["pages"][0][1].startswith("HTTP 302 -> http://127.0.0.1:"), info["pages"])
        self.assertIn("authForm.cgi", printer_by_ipp.format_ricoh_summary(info))

    async def test_no_machine_id_anywhere(self):
        async with FakeRicohWeb(mode="no_id") as web:
            info = await self._info(web)
        self.assertEqual((info["serial"], info["note"]), ("", "no Machine ID on the guest pages"))
        self.assertIn("Device Name | : | RNP583879891B40", info["pages"][0][1])  # page text for the dump
        self.assertEqual([o.split(",")[0] for _, o in info["pages"]], ["HTTP 200", "HTTP 404", "HTTP 200", "HTTP 404"])


class RicohWebParsingTests(unittest.TestCase):
    HTML = '<table><tr><td>Machine ID</td><td>:</td><td>W393P800123</td></tr></table>'

    def test_https_when_http_redirects(self):
        config = FakeRicohWeb.CONFIG
        t = ScriptedTransport({
            (80, False, config): _http_response("302 Found", headers=[("Location", "https://10.0.0.7" + config)]),
            (443, True, config): _http_response("200 OK", self.HTML)})
        info = printer_by_ipp.ricoh_web_info("10.0.0.7", t)
        self.assertEqual((info["serial"], info["url"]), ("W393P800123", "https://10.0.0.7:443" + config))
        self.assertEqual(t.requests, [(80, False, config), (443, True, config)])
        self.assertEqual(info["pages"][0][1], "redirects to HTTPS")

    def test_https_when_port_80_is_closed(self):
        config, counter = FakeRicohWeb.CONFIG, FakeRicohWeb.COUNTER
        t = ScriptedTransport({
            (80, False, config): ConnectionRefusedError("refused"),
            (443, True, config): _http_response("200 OK", "<p>no id here</p>"),
            (443, True, counter): _http_response("200 OK", self.HTML)})
        info = printer_by_ipp.ricoh_web_info("10.0.0.7", t)
        self.assertEqual(info["serial"], "W393P800123")
        # port 80 is asked once, not again for the next page
        self.assertEqual(t.requests, [(80, False, config), (443, True, config), (443, True, counter)])

    def test_web_server_not_reachable(self):
        t = ScriptedTransport({(80, False, FakeRicohWeb.CONFIG): OSError("timed out"),
                               (443, True, FakeRicohWeb.CONFIG): OSError("timed out")})
        info = printer_by_ipp.ricoh_web_info("10.0.0.7", t)
        self.assertEqual((info["serial"], info["note"]), ("", "web server not reachable"))
        self.assertEqual(len(t.requests), 2)

    def test_placeholder_id_is_ignored(self):
        t = ScriptedTransport({(80, False, FakeRicohWeb.CONFIG): _http_response(
            "200 OK", self.HTML.replace("W393P800123", "0000000000"))})
        info = printer_by_ipp.ricoh_web_info("10.0.0.7", t)
        self.assertEqual(info["serial"], "")
        self.assertTrue(info["pages"][0][1].startswith('HTTP 200, placeholder ID "0000000000" ignored'))

    def test_labeled_value(self):
        tokens = printer_by_ipp.html_text_tokens
        label = printer_by_ipp._RICOH_ID_LABELS
        self.assertEqual(printer_by_ipp.labeled_value(tokens("<p>Machine ID: W393P800123</p>"), label),
                         "W393P800123")
        self.assertEqual(printer_by_ipp.labeled_value(tokens("<p>Serial No.</p><p>E174M500123</p>"), label),
                         "E174M500123")
        # a label without a value must not take the next row's label as the value
        self.assertEqual(printer_by_ipp.labeled_value(
            tokens("<td>Machine ID</td><td>:</td><td></td></tr><tr><td>Total Memory</td>"), label), "")
        self.assertEqual(printer_by_ipp.labeled_value(tokens(
            "<script>var a='Machine ID: X1234567';</script><p>Machine ID</p><p>Y7654321</p>"), label), "Y7654321")
        # serial numbers have digits: a one-word label in the next row is not the value
        self.assertEqual(printer_by_ipp.labeled_value(
            tokens("<td>Machine ID</td><td>:</td><td></td></tr><tr><td>Firmware</td>"), label), "")

    def test_m320f_machine_information_page(self):
        machinei = "/machinei.asp?Lang=en-us"
        config, counter, top = FakeRicohWeb.CONFIG, FakeRicohWeb.COUNTER, FakeRicohWeb.TOP
        t = ScriptedTransport({
            (80, False, config): _http_response("302 Found", headers=[("Location", "https://10.0.0.7" + config)]),
            (443, True, machinei): _http_response("200 OK", M320F_SITE[machinei])})
        info = printer_by_ipp.ricoh_web_info("10.0.0.7", t)
        self.assertEqual((info["serial"], info["url"]), ("3100R123456", "https://10.0.0.7:443" + machinei))
        self.assertEqual([p for _port, _tls, p in t.requests], [config, config, counter, top, machinei])
        self.assertEqual([o for _u, o in info["pages"]][1:4], ["HTTP 404"] * 3)

    def test_machine_id_written_by_a_script_and_label_html_in_the_dump(self):
        page = ('<script>var machineID = "3100R654321";</script><table><tr><td>Machine ID</td><td>:</td>'
                '<td><script>document.write(machineID);</script></td></tr><tr><td>Firmware</td><td>V2.03</td>'
                '</tr></table>')
        t = ScriptedTransport({(80, False, FakeRicohWeb.CONFIG): _http_response("200 OK", page)})
        self.assertEqual(printer_by_ipp.ricoh_web_info("10.0.0.7", t)["serial"], "3100R654321")
        page = "<table><tr><td>Machine ID</td><td>:</td><td>-------</td></tr></table>"
        t = ScriptedTransport({(80, False, FakeRicohWeb.CONFIG): _http_response("200 OK", page)})
        outcome = printer_by_ipp.ricoh_web_info("10.0.0.7", t)["pages"][0][1]
        self.assertTrue(outcome.startswith("HTTP 200, no Machine ID; page text: "), outcome)
        self.assertTrue(outcome.endswith("; HTML around the label: <table><tr><td>Machine ID</td><td>:</td>"
                                         "<td>-------</td></tr></table>"), outcome)

    def test_machine_id_wins_and_script_pages_show_their_html(self):
        page = "<p>Serial Number</p><p>HDD0012345</p><p>Machine ID</p><p>W393P800123</p>"
        t = ScriptedTransport({(80, False, FakeRicohWeb.CONFIG): _http_response("200 OK", page)})
        self.assertEqual(printer_by_ipp.ricoh_web_info("10.0.0.7", t)["serial"], "W393P800123")
        script_only = "<html><script>location.href='/web/guest/en/websys/webArch/mainFrame.cgi';</script></html>"
        t = ScriptedTransport({(80, False, FakeRicohWeb.CONFIG): _http_response("200 OK", script_only)})
        outcome = printer_by_ipp.ricoh_web_info("10.0.0.7", t)["pages"][0][1]
        self.assertTrue(outcome.startswith("HTTP 200, no Machine ID; page text: none; HTML: <html><script>"), outcome)

    def test_build_http_get(self):
        req = printer_by_ipp.build_http_get("10.0.0.7", 80, "/a.cgi", [("Cookie", "c=1")])
        self.assertEqual(req, b"GET /a.cgi HTTP/1.1\r\nHost: 10.0.0.7\r\nCookie: c=1\r\nConnection: close\r\n\r\n")
        self.assertIn(b"Host: 10.0.0.7:8080\r\n", printer_by_ipp.build_http_get("10.0.0.7", 8080, "/"))


class WebExploreTests(unittest.TestCase):
    IP = "10.0.0.7"

    def _transport(self, site=EXPLORE_SITE, port=443, tls=True, http_redirect=True):
        answers = {(port, tls, p): _http_response("200 OK", body) for p, body in site.items()}
        if http_redirect:
            answers[(80, False, "/index.html")] = _http_response(
                "301 Moved Permanently", headers=[("Location", "https://%s/index.html" % self.IP)])
        return ScriptedTransport(answers)

    def test_finds_machine_id_in_data_a_script_loads(self):
        t = self._transport()
        info = printer_by_ipp.web_explore(self.IP, t)
        self.assertEqual((info["serial"], info["url"], info["base"], info["note"]),
                         ("3100R123456", "https://10.0.0.7:443/api/device/info", "https:443", ""))
        asked = [p for _port, _tls, p in t.requests]
        self.assertEqual(t.requests[:2], [(80, False, "/index.html"), (443, True, "/index.html")])
        # likely device-info names first; script paths resolve against the page that loads the script
        self.assertEqual(asked[2:], ["/status.html", "/js/app.js", "/help/about.html", "/api/device/info",
                                     "/lang/en.json"])
        for path in EXPLORE_NEVER_ASKED:
            self.assertNotIn(path, asked)
        skipped = dict(info["skipped"])
        self.assertEqual((skipped["/cgi-bin/reboot.cgi"], skipped["/api/settings/save"],
                          skipped["/cgi-bin/login.cgi"], skipped["/js/jquery-3.5.1.min.js"],
                          skipped["/api/xyz/abc"]),
                         ("unsafe name", "unsafe name", "form target", "library", "not a read name"))
        self.assertNotIn("/img/logo.png", skipped)  # images and styles aren't even listed
        self.assertIn(("/lang/en.json", '{"machineId":"Machine ID","serialNo":"--------"}'), info["hits"])
        summary = printer_by_ipp.format_explore_summary(info)
        self.assertTrue(summary.startswith(
            "WEB EXPLORE (https:443, start /index.html): serial / Machine ID candidates: 3100R123456 at "
            "/api/device/info\n"
            "label hits: "), summary)
        self.assertIn('fetched: http:80/index.html redirects to https://10.0.0.7/index.html; /index.html HTTP 200, ',
                      summary)
        self.assertIn('title "Web Image Monitor", text: Web Image Monitor Status x Ricoh About, 9 refs', summary)
        self.assertIn('/api/device/info HTTP 200, 44 chars, content: {"model":"M 320F","machineId":"3100R123456"}',
                      summary)
        self.assertIn("\nstart page HTML: <!DOCTYPE html><html><head><title>", summary)
        self.assertIn("\nnot fetched: /js/jquery-3.5.1.min.js (library); ", summary)

    def test_m320f_style_ui_refresh_and_language_variants(self):
        t = self._transport(site=M320F_SITE)
        info = printer_by_ipp.web_explore(self.IP, t)
        self.assertEqual((info["serial"], info["url"]),
                         ("3100R123456", "https://10.0.0.7:443/machinei.asp?Lang=en-us"))
        # the refresh doesn't use up a level; one language of main.asp; the Machine Information tab first
        self.assertEqual([p for _port, _tls, p in t.requests],
                         ["/index.html", "/index.html", "/index.asp", "/main.asp?Lang=en-us",
                          "/machinei.asp?Lang=en-us", "/counter.asp?Lang=en-us", "/version.asp"])
        skipped = dict(info["skipped"])
        self.assertEqual((skipped["/pass.asp?Lang=en-us"], skipped["/faxRxStroeFile.asp?Lang=en-us"]),
                         ("not a read name", "unsafe name"))
        self.assertNotIn("/main.asp?Lang=de", skipped)

    def test_request_budget_and_depth(self):
        t = self._transport()
        info = printer_by_ipp.web_explore(self.IP, t, max_fetches=2)
        self.assertEqual([p for _port, _tls, p in t.requests], ["/index.html", "/index.html", "/status.html"])
        self.assertEqual(dict(info["skipped"])["/js/app.js"], "budget")
        self.assertEqual((info["serial"], info["note"]), ("", "no serial number / Machine ID found"))
        t = self._transport()
        info = printer_by_ipp.web_explore(self.IP, t, max_depth=1)
        self.assertEqual(dict(info["skipped"])["/api/device/info"], "depth")
        self.assertNotIn("/api/device/info", [p for _port, _tls, p in t.requests])

    def test_root_when_there_is_no_start_page_and_machine_id_in_html(self):
        page = "<html><body><table><tr><td>Machine ID</td><td>:</td><td>3100R654321</td></tr></table></body></html>"
        t = ScriptedTransport({(80, False, "/"): _http_response("200 OK", page)})
        info = printer_by_ipp.web_explore(self.IP, t, bases=[("http", 80)])
        self.assertEqual((info["serial"], info["url"]), ("3100R654321", "http://10.0.0.7:80/"))
        self.assertEqual(info["fetched"][0], ("/index.html", "HTTP 404"))

    def test_redirect_to_a_login_form_is_read_but_a_login_cgi_is_not(self):
        login = "/login.html?next=/index.html"
        t = ScriptedTransport({
            (80, False, "/index.html"): _http_response("302 Found", headers=[("Location", "http://10.0.0.7" + login)]),
            (80, False, login): _http_response("200 OK", '<form action="/login.cgi" method="post">'
                                                         '<input name="user"><input type="submit"></form>')})
        info = printer_by_ipp.web_explore(self.IP, t, bases=[("http", 80)])
        self.assertEqual(t.requests, [(80, False, "/index.html"), (80, False, login)])
        self.assertEqual(info["skipped"], [("/login.cgi", "form target")])  # the form is never sent
        self.assertEqual(info["note"], "no serial number / Machine ID found")
        t = ScriptedTransport({(80, False, "/index.html"): _http_response(
            "302 Found", headers=[("Location", "/cgi-bin/login.cgi?next=/")])})
        info = printer_by_ipp.web_explore(self.IP, t, bases=[("http", 80)])
        self.assertEqual(t.requests, [(80, False, "/index.html")])
        self.assertEqual(info["skipped"], [("/cgi-bin/login.cgi?next=/", "unsafe name")])
        self.assertEqual(info["note"], "no page answered (see fetched)")

    def test_canon_remote_ui_from_the_airprint_page_and_the_root(self):
        answers = {(80, False, p): _http_response("200 OK", body) for p, body in CANON_SITE.items()}
        answers[(80, False, "/portal_top.html")] = _http_response("302 Found", headers=[("Location", "/login.html")])
        t = ScriptedTransport(answers)
        info = printer_by_ipp.web_explore(self.IP, t, "/airprint.html", bases=[("http", 80), ("https", 443)],
                                          more_starts=("/",))
        asked = [p for _port, _tls, p in t.requests]
        # the root refreshes to the login form: read, never sent; the portal sends a guest back to it
        self.assertEqual(asked, ["/airprint.html", "/", "/login.html", "/js/login.js", "/portal_top.html"])
        self.assertEqual(dict(info["skipped"])["/checkLogin.cgi"], "form target")
        self.assertEqual((info["serial"], info["base"], info["note"]),
                         ("", "http:80", "no serial number / Machine ID found"))
        summary = printer_by_ipp.format_explore_summary(info)
        self.assertIn('/login.html HTTP 200, %d chars, title "Remote UI: Login: D1600 Series", text: Remote UI: '
                      'Login: D1600 Series Device Name: DET3PRINT Product Name: D1600 Series System Manager Mode'
                      % len(CANON_SITE["/login.html"]), summary)
        self.assertIn("/portal_top.html HTTP 302 -> /login.html", summary)
        self.assertIn("\nstart page HTML: <html><head><title>AirPrint</title>", summary)

    def test_a_serial_number_a_page_shows(self):
        page = "<table><tr><td>Serial Number</td><td>2PB012345</td></tr></table>"
        t = ScriptedTransport({(80, False, "/airprint.html"): _http_response("200 OK", "<p>Toner 50%</p>"),
                               (80, False, "/"): _http_response("200 OK", page)})
        info = printer_by_ipp.web_explore(self.IP, t, "/airprint.html", bases=[("http", 80)], more_starts=("/",))
        self.assertEqual((info["serial"], info["url"]), ("2PB012345", "http://10.0.0.7:80/"))

    def test_web_server_not_reachable(self):
        t = ScriptedTransport({(80, False, "/index.html"): OSError("refused"),
                               (443, True, "/index.html"): OSError("timed out")})
        info = printer_by_ipp.web_explore(self.IP, t)
        self.assertEqual((info["base"], info["note"]), ("", "web server not reachable"))
        self.assertIn("note: web server not reachable", printer_by_ipp.format_explore_summary(info))

    def test_resolve_ref(self):
        r = printer_by_ipp.resolve_ref
        self.assertEqual(r("js/app.js", "/web/", self.IP), "/web/js/app.js")
        self.assertEqual(r("../a/./b.cgi?x=1&amp;y=2#top", "/web/guest/", self.IP), "/web/a/b.cgi?x=1&y=2")
        self.assertEqual(r("https://10.0.0.7:443/index.html", "/", self.IP), "/index.html")
        self.assertEqual(r("//10.0.0.7/x/", "/", self.IP), "/x/")
        self.assertEqual(r("\\/api\\/info", "/", self.IP), "/api/info")
        for other in ("http://www.ricoh.com/", "https://DETLABRICOH.local/faxlog", "javascript:void(0)", "#top",
                      "mailto:a@b.c", "ftp://10.0.0.7/x", ""):
            self.assertIsNone(r(other, "/", self.IP), other)

    def test_unsafe_ref(self):
        for path in ("/cgi-bin/reboot.cgi", "/api/settings/save", "/jobs/list", "/printList.cgi", "/testprint",
                     "/status.cgi?mode=set", "/doReset", "/login.html", "/web/admin/index.html", "/setTime.cgi",
                     "/web/guest/en/websys/webArch/authForm.cgi"):
            self.assertTrue(printer_by_ipp.unsafe_ref(path), path)
        for path in ("/printerStatus.html", "/machineInformation.html", "/assets/index-4f2a.js", "/address.html",
                     "/model.json", "/api/device/info", "/web/guest/en/websys/status/configuration.cgi"):
            self.assertFalse(printer_by_ipp.unsafe_ref(path), path)
        # reading a login form (or its script) logs nobody in; anything else stays unsafe
        for path in ("/login.html", "/login.html?next=/index.html", "/js/login.js", "/Logon.htm"):
            self.assertFalse(printer_by_ipp.unsafe_ref(path, login_page_ok=True), path)
        for path in ("/checkLogin.cgi", "/login.cgi?user=guest", "/logout.html", "/login/settings.html",
                     "/admin/login.html"):
            self.assertTrue(printer_by_ipp.unsafe_ref(path, login_page_ok=True), path)
        # a plain link to the login form is read; one with a query string isn't
        self.assertEqual(printer_by_ipp._fetch_policy("/login.html"), "fetch")
        self.assertEqual(printer_by_ipp._fetch_policy("/login.html?user=guest"), "unsafe name")

    def test_more_info_path_and_split_text(self):
        self.assertEqual(printer_by_ipp.more_info_path("http://170.191.7.220:80/index.html"), "/index.html")
        self.assertEqual(printer_by_ipp.more_info_path("https://printer.local"), "/")
        self.assertEqual(printer_by_ipp.more_info_path(""), "/index.html")
        bases = printer_by_ipp.more_info_bases
        self.assertEqual(bases("http://170.191.7.239:80/airprint.html"), (("http", 80), ("https", 443)))
        self.assertEqual(bases("https://printer.local/x"), (("https", 443), ("http", 80)))
        self.assertEqual(bases("http://10.0.0.7:8080/"), (("http", 8080), ("http", 80), ("https", 443)))
        self.assertEqual(bases(""), (("http", 80), ("https", 443)))
        self.assertEqual(printer_by_ipp.split_text("a" * 5 + "\n" + "b" * 5, size=8), ["aaaaa", "bbbbb"])
        self.assertEqual(printer_by_ipp.split_text("c" * 10, size=4), ["cccc", "cccc", "cc"])
        self.assertEqual(printer_by_ipp.split_text(""), [])


ESCL_CAPS = ('<?xml version="1.0" encoding="UTF-8"?>'
             '<scan:ScannerCapabilities xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03" '
             'xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm"><pwg:Version>2.63</pwg:Version>'
             '<pwg:MakeAndModel>Canon MF743C/745C</pwg:MakeAndModel><pwg:SerialNumber>%s</pwg:SerialNumber>'
             '<scan:UUID>00000000-0000-1000-8000-5003cfbce10d</scan:UUID>'
             '<scan:AdminURI>http://10.0.0.7/</scan:AdminURI><scan:Platen/></scan:ScannerCapabilities>')


class EsclTests(unittest.TestCase):
    IP = "10.0.0.7"
    PATH = "/eSCL/ScannerCapabilities"

    def test_serial_from_scanner_capabilities(self):
        t = ScriptedTransport({(80, False, self.PATH): _http_response("200 OK", ESCL_CAPS % "2PB012345")})
        info = printer_by_ipp.escl_info(self.IP, t)
        self.assertEqual(info, {"serial": "2PB012345", "make_model": "Canon MF743C/745C",
                                "uuid": "00000000-0000-1000-8000-5003cfbce10d", "admin_uri": "http://10.0.0.7/",
                                "version": "2.63", "url": "http://10.0.0.7:80/eSCL/ScannerCapabilities", "note": ""})
        self.assertEqual(t.requests, [(80, False, self.PATH)])
        self.assertEqual(printer_by_ipp.format_escl_summary(info),
                         "ESCL: SerialNumber=2PB012345, MakeAndModel=Canon MF743C/745C, "
                         "UUID=00000000-0000-1000-8000-5003cfbce10d, AdminURI=http://10.0.0.7/, Version=2.63, "
                         "url=http://10.0.0.7:80/eSCL/ScannerCapabilities")

    def test_https_when_http_redirects_or_does_not_answer(self):
        for answer in (_http_response("301 Moved", headers=[("Location", "https://10.0.0.7/eSCL/ScannerCapabilities")]),
                       ConnectionRefusedError("refused")):
            t = ScriptedTransport({(80, False, self.PATH): answer,
                                   (443, True, self.PATH): _http_response("200 OK", ESCL_CAPS % "2PB012345")})
            info = printer_by_ipp.escl_info(self.IP, t)
            self.assertEqual((info["serial"], info["url"]), ("2PB012345", "https://10.0.0.7:443" + self.PATH))

    def test_no_escl(self):
        t = ScriptedTransport({})
        info = printer_by_ipp.escl_info(self.IP, t)
        self.assertEqual((info["serial"], info["note"]), ("", "no eSCL scanner capabilities (http:80 HTTP 404)"))
        self.assertEqual(t.requests, [(80, False, self.PATH)])  # HTTPS would answer the same
        t = ScriptedTransport({(80, False, self.PATH): OSError("refused"),
                               (443, True, self.PATH): OSError("timed out")})
        self.assertEqual(printer_by_ipp.escl_info(self.IP, t)["note"],
                         "no eSCL scanner capabilities (http:80 no answer: refused; https:443 no answer: timed out)")
        t = ScriptedTransport({(80, False, self.PATH): _http_response("200 OK", "<html><body>Login</body></html>")})
        self.assertEqual(printer_by_ipp.escl_info(self.IP, t)["note"], "no eSCL scanner capabilities (http:80 HTTP "
                         "200 without scanner capabilities: <html><body>Login</body></html>)")

    def test_missing_or_placeholder_serial(self):
        for caps, note in ((ESCL_CAPS.replace("<pwg:SerialNumber>%s</pwg:SerialNumber>", ""),
                            "scanner capabilities have no serial number"),
                           (ESCL_CAPS % "000000000", 'placeholder serial "000000000" ignored')):
            t = ScriptedTransport({(80, False, self.PATH): _http_response("200 OK", caps)})
            info = printer_by_ipp.escl_info(self.IP, t)
            self.assertEqual((info["serial"], info["make_model"], info["note"]), ("", "Canon MF743C/745C", note))


class SlpTests(unittest.IsolatedAsyncioTestCase):
    async def _info(self, agent, **kw):
        return await asyncio.to_thread(printer_by_ipp.slp_info, "127.0.0.1", SocketTransport(), agent.port, **kw)

    async def test_service_types_and_their_attributes(self):
        async with FakeSlpAgent() as agent:
            info = await self._info(agent)
        self.assertEqual(info, {
            "types": ["service:printer", "service:x-cpca"], "serial": "2PB012345", "note": "",
            "attrs": [("service:printer", FakeSlpAgent.ATTRS["service:printer"]),
                      ("service:x-cpca", FakeSlpAgent.ATTRS["service:x-cpca"])]})
        requests = [FakeSlpAgent.parse(r) for r in agent.requests]
        self.assertEqual([(f, s) for f, _xid, s in requests], [
            (9, ["", None, "DEFAULT"]),  # all naming authorities, scope DEFAULT
            (6, ["", "service:printer", "DEFAULT", "", ""]),
            (6, ["", "service:x-cpca", "DEFAULT", "", ""])])
        self.assertEqual(len({xid for _f, xid, _s in requests}), 3)
        self.assertEqual(printer_by_ipp.format_slp_summary(info).split("\n"), [
            "SLP: serial-like attribute=2PB012345, types=service:printer, service:x-cpca",
            "SLP service:printer attributes: " + FakeSlpAgent.ATTRS["service:printer"],
            "SLP service:x-cpca attributes: " + FakeSlpAgent.ATTRS["service:x-cpca"]])

    async def test_no_answer(self):
        async with FakeSlpAgent(mode="silent") as agent:
            info = await self._info(agent)
        self.assertEqual(info, {"types": [], "attrs": [], "serial": "", "note": "no SLP answer on udp/%d" % agent.port})
        self.assertEqual(printer_by_ipp.format_slp_summary(info), "SLP: note: no SLP answer on udp/%d" % agent.port)

    async def test_other_scope_and_slpv1(self):
        async with FakeSlpAgent(mode="scope") as agent:
            info = await self._info(agent)
        self.assertEqual(info["note"], "SLP error 4 (scope not supported) for the service types in scope DEFAULT")
        self.assertEqual(info["attrs"], [("service:printer", "SLP error 4 (scope not supported)")])
        async with FakeSlpAgent(mode="scope") as agent:
            info = await self._info(agent, scope="CANON")
        self.assertEqual(info["serial"], "2PB012345")
        async with FakeSlpAgent(mode="v1") as agent:
            info = await self._info(agent)
        self.assertEqual(info["note"], "SLP error 9 (version not supported) for the service types in scope DEFAULT")

    def test_replies_to_other_requests_are_ignored(self):
        reply = (bytes([2, 10]) + (20).to_bytes(3, "big") + b"\x00" * 5 + (7).to_bytes(2, "big") + b"\x00\x02en" +
                 struct.pack(">HH", 0, 0))
        self.assertEqual(printer_by_ipp.parse_slp_reply(reply, 7, 10), (0, ""))
        self.assertIsNone(printer_by_ipp.parse_slp_reply(reply, 8, 10))  # another XID
        self.assertIsNone(printer_by_ipp.parse_slp_reply(reply, 7, 7))  # not the reply asked for
        self.assertIsNone(printer_by_ipp.parse_slp_reply(b"\x02\x0a", 7, 10))
        request = printer_by_ipp.build_slp_attr_request(513, "service:printer")
        self.assertEqual(FakeSlpAgent.parse(request), (6, 513, ["", "service:printer", "DEFAULT", "", ""]))


@unittest.skipUnless(JYTHON_JAR and JAVA, "set JYTHON_JAR to a jython-standalone 2.7 jar")
class JythonTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_ricoh_web_over_java_http(self):
        async with FakeRicohWeb() as web:
            proc = await asyncio.create_subprocess_exec(
                JAVA, "-jar", JYTHON_JAR, os.path.join(UCMDB_DIR, "jython_probe.py"),
                "127.0.0.1", "--ricoh-web", str(web.port),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), 180)
        self.assertEqual(proc.returncode, 0, err.decode())
        got = json.loads(out.decode().strip().splitlines()[-1])
        self.assertEqual((got["serial"], got["note"]), ("W393P800123", ""))

    async def test_web_explore_over_java_http_with_a_large_script(self):
        site = dict(EXPLORE_SITE)
        site["/js/app.js"] = "var pad='%s';\n%s" % ("x" * 400000, site["/js/app.js"])  # SPA bundles are big
        async with FakeWebSite(site) as web:
            proc = await asyncio.create_subprocess_exec(
                JAVA, "-jar", JYTHON_JAR, os.path.join(UCMDB_DIR, "jython_probe.py"),
                "127.0.0.1", "--web-explore", str(web.port),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), 180)
        self.assertEqual(proc.returncode, 0, err.decode())
        got = json.loads(out.decode().strip().splitlines()[-1])
        self.assertEqual((got["serial"], got["base"]), ("3100R123456", "http:%d" % web.port))
        self.assertIn(["/js/app.js", "HTTP 200, %d chars, 6 refs" % len(site["/js/app.js"])], got["fetched"])
        for path in EXPLORE_NEVER_ASKED:
            self.assertNotIn(path, web.requests)

    async def test_wsd_over_java_udp_and_http(self):
        async with FakeWsdDevice() as dev:
            proc = await asyncio.create_subprocess_exec(
                JAVA, "-jar", JYTHON_JAR, os.path.join(UCMDB_DIR, "jython_probe.py"),
                "127.0.0.1", "--wsd", str(dev.udp_port),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), 180)
        self.assertEqual(proc.returncode, 0, err.decode())
        got = json.loads(out.decode().strip().splitlines()[-1])
        self.assertEqual((got["serial"], got["address"], got["friendly_name"], got["note"]),
                         ("E174M500123", dev.xaddr, "Lab & Print", ""))

    async def _jython(self, *args):
        proc = await asyncio.create_subprocess_exec(
            JAVA, "-jar", JYTHON_JAR, os.path.join(UCMDB_DIR, "jython_probe.py"), *args,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), 180)
        self.assertEqual(proc.returncode, 0, err.decode())
        return json.loads(out.decode().strip().splitlines()[-1])

    async def test_wsd_asked_directly_over_java(self):
        async with FakeWsdDevice(answer=False, path="/wsd/mex") as dev:
            got = await self._jython("127.0.0.1", "--wsd", str(dev.udp_port), "--direct", str(dev.http_port))
        self.assertEqual((got["serial"], got["address"], got["direct"], got["note"]),
                         ("E174M500123", dev.xaddr, True, ""))

    async def test_escl_over_java_http(self):
        async with FakeWebSite({"/eSCL/ScannerCapabilities": ESCL_CAPS % "2PB012345"}) as web:
            got = await self._jython("127.0.0.1", "--escl", str(web.port))
        self.assertEqual((got["serial"], got["make_model"], got["note"]), ("2PB012345", "Canon MF743C/745C", ""))

    async def test_slp_over_java_udp(self):
        async with FakeSlpAgent() as agent:
            got = await self._jython("127.0.0.1", "--slp", str(agent.port))
        self.assertEqual((got["types"], got["serial"], got["note"]),
                         (["service:printer", "service:x-cpca"], "2PB012345", ""))
        self.assertEqual(got["attrs"][0], ["service:printer", FakeSlpAgent.ATTRS["service:printer"]])
        async with FakeSlpAgent(mode="silent") as agent:
            got = await self._jython("127.0.0.1", "--slp", str(agent.port))
        self.assertEqual(got["note"], "no SLP answer on udp/%d" % agent.port)

    async def test_canon_web_ui_over_java_http(self):
        async with FakeWebSite(CANON_SITE) as web:
            got = await self._jython("127.0.0.1", "--web-explore", str(web.port), "--path", "/airprint.html")
        self.assertEqual([p for p, _o in got["fetched"]],
                         ["/airprint.html", "/", "/login.html", "/js/login.js", "/portal_top.html"])
        self.assertEqual(web.requests, ["/airprint.html", "/", "/login.html", "/js/login.js", "/portal_top.html"])
        self.assertEqual(got["note"], "no serial number / Machine ID found")

    async def test_java_transport_matches_python_scanner(self):
        fp, server, port = await _start("ok")
        async with server:
            proc = await asyncio.create_subprocess_exec(
                JAVA, "-jar", JYTHON_JAR, os.path.join(UCMDB_DIR, "jython_probe.py"), "127.0.0.1", str(port),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), 180)
            py = await scan(["127.0.0.1"], port=port, timeout=3)
        self.assertEqual(proc.returncode, 0, err.decode())
        got = json.loads(out.decode().strip().splitlines()[-1])
        self.assertEqual(got["record"], py[0].record.to_row())

    async def test_closed_port_is_not_a_script_failure(self):
        # Regression: under Jython 'except Exception' does not catch Java's
        # ConnectException/SocketTimeoutException, so every IP without tcp/631
        # open failed the job with "Failed executing script".
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
        s.close()
        proc = await asyncio.create_subprocess_exec(
            JAVA, "-jar", JYTHON_JAR, os.path.join(UCMDB_DIR, "jython_probe.py"), "127.0.0.1", str(closed_port),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), 180)
        self.assertEqual(proc.returncode, 0, err.decode())
        got = json.loads(out.decode().strip().splitlines()[-1])
        self.assertEqual(got, {"record": None, "open_ports": [], "note": "no IPP port open"})


class RecordTests(unittest.TestCase):
    def test_missing_color_is_blank_not_no(self):
        # Regression: an `x and a or b` idiom turned a missing value into "no".
        rec = printer_by_ipp.build_record("1.2.3.4", 631, "ipp", "/ipp", "2.0", {})
        self.assertEqual(rec["color"], "")
        self.assertEqual(rec["state"], "")

    def test_request_with_zero_bytes_roundtrips(self):
        # Regression: zero bytes were mangled when converted for Java.
        req = printer_by_ipp.build_get_printer_attributes("ipp://1.2.3.4:631/ipp", request_id=1)
        self.assertIn(b"\x00", req)
        _, _, attrs = printer_by_ipp.parse_response(req)
        self.assertEqual(attrs["printer-uri"], ["ipp://1.2.3.4:631/ipp"])


class SerialHelperTests(unittest.TestCase):
    def test_hp_uuid_decodes_to_serial(self):
        self.assertEqual(printer_by_ipp.serial_from_hp_uuid(
            "urn:uuid:564e4333-4a31-3036-3838-a0b3cc010203"), "VNC3J10688")
        self.assertEqual(printer_by_ipp.serial_from_hp_uuid(
            "564E4238-5431-3038-3533-A0D3C1123456"), "VNB8T10853")

    def test_random_uuids_are_rejected(self):
        for u in ("urn:uuid:c355b72b-4ac5-3dd8-6d53-b3d267d44d7b",  # CUPS-style random
                  "urn:uuid:31323334-3536-3738-3930-a0b3cc010203",  # "1234567890": no letters
                  "urn:uuid:00000000-0000-0000-0000-000000000000",
                  "not-a-uuid", "", None):
            self.assertEqual(printer_by_ipp.serial_from_hp_uuid(u), "", u)

    def test_dump_skips_capabilities_and_puts_serial_hints_first(self):
        attrs = {
            "printer-name": ["Finance"],
            "media-supported": ["iso_a4_210x297mm"] * 50,
            "printer-resolution-supported": ["600x600dpi"],
            "printer-device-id": ["MFG:Canon;MDL:iR-ADV;"],
            "com.canon-serial-number": ["XYZ12345"],
            "printer-location": ["x" * 500],
        }
        chunks = printer_by_ipp.format_attribute_dump(attrs, max_value_len=50)
        self.assertEqual(len(chunks), 1)
        lines = chunks[0].splitlines()
        self.assertEqual(lines[0], "com.canon-serial-number = XYZ12345")
        self.assertIn("printer-device-id = MFG:Canon;MDL:iR-ADV;", lines[:2])
        self.assertNotIn("media-supported", chunks[0])
        self.assertIn("printer-location = " + "x" * 50 + "...", lines)
        self.assertEqual(lines[-1], "(2 capability/media attributes not shown)")

    def test_dump_splits_into_chunks(self):
        attrs = {"attr-%03d" % i: ["v" * 100] for i in range(100)}
        chunks = printer_by_ipp.format_attribute_dump(attrs, chunk_len=1000)
        self.assertGreater(len(chunks), 5)
        self.assertTrue(all(len(c) <= 1000 for c in chunks))
        self.assertEqual(sum(len(c.splitlines()) for c in chunks), 100)


class MacFromUuidTests(unittest.TestCase):
    CANON = {"manufacturer": "", "make_model": "Canon imageFORCE 4145"}
    RICOH = {"manufacturer": "", "make_model": "RICOH IM 430 PS3"}
    HP = {"manufacturer": "", "make_model": "HP LaserJet 200 color M251nw"}

    def test_canon_time_based_uuid_gives_mac(self):
        self.assertEqual(printer_by_ipp.mac_from_uuid(
            "urn:uuid:6d4ff0ce-6b11-11d8-8020-6cf2d8000001", self.CANON), "6CF2D8000001")
        self.assertEqual(printer_by_ipp.mac_from_uuid(
            "urn:uuid:6d4ff0ce-6b11-11d8-8020-80030d000001", self.CANON), "80030D000001")

    def test_ricoh_random_node_is_rejected(self):
        # Version 1, but the node is locally administered (first octet 0xe2).
        self.assertEqual(printer_by_ipp.mac_from_uuid(
            "urn:uuid:aa8ba0d2-eda5-11ee-8290-e21eed000001", self.RICOH), "")

    def test_name_based_and_random_uuids_are_rejected(self):
        for u in ("urn:uuid:e078a538-605f-3a8b-7777-35cafc000001",   # version 3
                  "urn:uuid:f14c069f-bf5c-4d98-80ca-8bba66000001",   # version 4
                  "urn:uuid:6d4ff0ce-6b11-11d8-8020-010000000001",   # multicast bit
                  "urn:uuid:6d4ff0ce-6b11-11d8-8020-000000000000",
                  "garbage", "", None):
            self.assertEqual(printer_by_ipp.mac_from_uuid(u, self.CANON), "", u)

    def test_hp_serial_uuid_gives_mac_only_for_hp(self):
        u = "urn:uuid:564e4233-4234-3130-3237-1458d0000001"
        self.assertEqual(printer_by_ipp.mac_from_uuid(u, self.HP), "1458D0000001")
        self.assertEqual(printer_by_ipp.mac_from_uuid(u, self.CANON), "")
