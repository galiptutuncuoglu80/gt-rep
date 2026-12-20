"""Tests for the UCMDB Jython adapter (printer_discovery/ucmdb/printer_by_ipp.py).

- CPython: probe logic parity with the Python scanner (socket transport).
- DiscoveryMain / OSH building with stand-in UCMDB modules.
- Jython: the real Java transport, when JYTHON_JAR points at a
  jython-standalone 2.7 jar and java is on PATH (skipped otherwise).
"""
import asyncio
import json
import os
import shutil
import socket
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

    def tearDown(self):
        printer_by_ipp.JavaTransport = self._orig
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

    async def _run_with_record(self, record, params):
        orig = printer_by_ipp.probe_host
        printer_by_ipp.probe_host = lambda *a, **k: (dict(record), {}, [631], "")
        try:
            fw = FakeFramework(record["ip"], params)
            return printer_by_ipp.DiscoveryMain(fw), fw
        finally:
            printer_by_ipp.probe_host = orig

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


@unittest.skipUnless(JYTHON_JAR and JAVA, "set JYTHON_JAR to a jython-standalone 2.7 jar")
class JythonTransportTests(unittest.IsolatedAsyncioTestCase):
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
