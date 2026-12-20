# coding=utf-8
"""
UCMDB discovery adapter script: credential-free printer discovery via IPP.

Runs on the Data Flow Probe (Jython 2.7). Triggered per IP address. Sends an
anonymous IPP Get-Printer-Attributes request to tcp/631 (optionally ipps on
631/443) and reports a printer Node with vendor, model, serial number,
location, the IP address and the IPP service endpoint.

Read-only: nothing is printed or changed on the device and no credentials
are used.

Same probe logic as the Python (printer_discovery/scanner.py) and PowerShell
(printer_discovery/powershell/) versions. The IPP code below is plain
Python 2/3 so it can be unit-tested outside UCMDB; only the transport
(Java sockets) and DiscoveryMain depend on the probe runtime.

Adapter parameters (all optional):
  ippPort            default 631
  useTls             'true' to also try ipps:// on ippPort and 443 (default false)
  extraPaths         comma-separated extra IPP paths, e.g. /printers/Finance
  connectTimeoutMs   default 1500
  timeoutMs          default 5000
  printerCiType      CI type for the printer node (default netprinter)
  reportServiceEndpoint  'false' to skip the tcp/631 service endpoint CI
  dumpAttributes     'true' to also ask the printer for ALL its IPP attributes
                     and show them as job warnings (diagnostics, for finding
                     where a vendor exposes its serial number), together with
                     what WSD, eSCL, SLP (and for Ricoh the web pages) answer,
                     and, when none of them gave a serial number, what the
                     printer's web UI shows without a login (see web_explore);
                     never changes the serial number reported; default false
  reportMacFromUuid  'false' to skip reporting an Interface CI with the MAC
                     address embedded in printer-uuid (see mac_from_uuid);
                     default true
  useHpUuidSerial    'true' to take the serial number from an HP printer-uuid
                     when the device ID has none (see serial_from_hp_uuid);
                     default false until verified against device labels
  useWsd             'true' to ask the printer's own WSD metadata (a directed
                     WS-Discovery probe to udp/3702, then a WS-Transfer Get
                     over HTTP) for its serial number when the device ID has
                     none (see wsd_info); default false. With dumpAttributes
                     on, the WSD answer is also shown in the dump.
  useWsdDirect       with useWsd, 'true' to also send that Get straight to
                     the metadata address Canon devices use
                     (WSD_DIRECT_ADDRESSES) when nothing answers the
                     WS-Discovery probe, and use the serial number found
                     there; default false. The dump always shows that answer.
  useRicohWeb        'true' to read a Ricoh printer's Machine ID (its serial
                     number) from the Web Image Monitor pages it shows to
                     guests, when the device ID and WSD have none (see
                     ricoh_web_info); default false. With dumpAttributes on,
                     the outcome is also shown in the dump.
  useEscl            'true' to read the serial number from an MFP's eSCL
                     (AirScan) scanner capabilities when the sources above
                     have none (see escl_info); default false. With
                     dumpAttributes on, the answer is also shown in the dump.
"""
import re
import struct

try:
    # On the probe (Jython 2.7) Java exceptions such as
    # java.net.SocketTimeoutException or ConnectException are NOT caught by
    # 'except Exception' (nor BaseException), so every handler below uses
    # CATCHABLE. Without it, each IP with tcp/631 closed failed the whole job
    # run with "Failed executing script".
    from java.lang import Throwable as _JavaThrowable
    CATCHABLE = (Exception, _JavaThrowable)
except ImportError:  # CPython (unit tests)
    CATCHABLE = (Exception,)

DEFAULT_PATHS =['/ipp/print', '/ipp', '/', '/ipp/printer', '/printer']

# Attributes useful for inventory. Printers silently ignore ones they lack.
DEFAULT_ATTRIBUTES = [
    'printer-make-and-model', 'printer-device-id', 'printer-name', 'printer-info',
    'printer-location', 'printer-geo-location', 'printer-organization',
    'printer-organizational-unit', 'printer-uuid', 'printer-dns-sd-name', 'printer-more-info',
    'printer-uri-supported', 'printer-firmware-name', 'printer-firmware-string-version',
    'printer-state', 'printer-state-reasons', 'printer-is-accepting-jobs', 'printer-up-time',
    'color-supported', 'marker-names', 'marker-levels', 'marker-colors', 'marker-types',
    'ipp-versions-supported', 'uri-security-supported', 'uri-authentication-supported',
]

PRINTER_STATES = {3: 'idle', 4: 'processing', 5: 'stopped'}

_STRING_TAGS = (0x41, 0x42, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49)
_NOT_FOUND_STATUSES = (0x0400, 0x0406)  # bad-request, not-found
_MAX_RESPONSE = 1024 * 1024


class IppError(Exception):
    pass


class HttpStatusError(Exception):
    def __init__(self, status, location=''):
        Exception.__init__(self, 'HTTP %d' % status)
        self.status = status
        self.location = location  # Location header of a redirect


# ---------------------------------------------------------------------------
# IPP encoding / decoding (pure Python 2/3)
# ---------------------------------------------------------------------------

def _to_bytes(s):
    if isinstance(s, bytes):
        return s
    return s.encode('utf-8')


def _attr(tag, name, value):
    n = _to_bytes(name)
    v = _to_bytes(value)
    return struct.pack('>BH', tag, len(n)) + n + struct.pack('>H', len(v)) + v


def build_get_printer_attributes(printer_uri, request_id=1, attributes=None):
    attributes = attributes or DEFAULT_ATTRIBUTES
    out = bytearray(struct.pack('>BBHI', 2, 0, 0x000B, request_id))
    out.extend(b'\x01')
    out.extend(_attr(0x47, 'attributes-charset', 'utf-8'))
    out.extend(_attr(0x48, 'attributes-natural-language', 'en'))
    out.extend(_attr(0x45, 'printer-uri', printer_uri))
    out.extend(_attr(0x42, 'requesting-user-name', 'discovery'))
    for i, a in enumerate(attributes):
        # Additional values of a 1setOf carry an empty name.
        if i == 0:
            out.extend(_attr(0x44, 'requested-attributes', a))
        else:
            out.extend(_attr(0x44, '', a))
    out.extend(b'\x03')
    return bytes(out)


def _u16(data, pos):
    if pos + 2 > len(data):
        raise IppError('malformed IPP response: truncated')
    return struct.unpack('>H', bytes(data[pos:pos + 2]))[0]


def _i32(data, pos):
    if pos + 4 > len(data):
        raise IppError('malformed IPP response: truncated')
    return struct.unpack('>i', bytes(data[pos:pos + 4]))[0]


def _decode_value(tag, raw):
    if tag in (0x21, 0x23) and len(raw) == 4:
        return _i32(raw, 0)
    if tag == 0x22 and len(raw) == 1:
        return raw[0] != 0
    if tag in _STRING_TAGS or tag == 0x30:
        return bytes(raw).decode('utf-8', 'replace')
    if tag in (0x35, 0x36) and len(raw) >= 4:
        llen = _u16(raw, 0)
        tlen = _u16(raw, 2 + llen)
        return bytes(raw[4 + llen:4 + llen + tlen]).decode('utf-8', 'replace')
    if tag == 0x32 and len(raw) == 9:
        unit = 'dpi' if raw[8] == 3 else 'dpcm'
        return '%dx%d%s' % (_i32(raw, 0), _i32(raw, 4), unit)
    if tag == 0x33 and len(raw) == 8:
        return '%d-%d' % (_i32(raw, 0), _i32(raw, 4))
    return ''.join('%02x' % b for b in raw)


def parse_response(data):
    """Returns (version, status_code, {name: [values]}). Collections are skipped."""
    data = bytearray(data)
    if len(data) < 8:
        raise IppError('IPP response too short (%d bytes)' % len(data))
    version = '%d.%d' % (data[0], data[1])
    status = _u16(data, 2)
    attrs = {}
    pos = 8
    current = None
    depth = 0  # >0 while inside a collection, whose members we skip
    while pos < len(data):
        tag = data[pos]
        pos += 1
        if tag == 0x03:
            break
        if tag < 0x10:  # group delimiter
            current = None
            continue
        nlen = _u16(data, pos)
        pos += 2
        if pos + nlen > len(data):
            raise IppError('malformed IPP response: truncated name')
        name = bytes(data[pos:pos + nlen]).decode('utf-8', 'replace')
        pos += nlen
        vlen = _u16(data, pos)
        pos += 2
        if pos + vlen > len(data):
            raise IppError('malformed IPP response: truncated value')
        raw = data[pos:pos + vlen]
        pos += vlen
        if tag == 0x34:
            depth += 1
            if depth == 1 and name:
                current = name
            continue
        if tag == 0x37:
            depth = max(0, depth - 1)
            continue
        if depth:
            continue
        if name:
            current = name
        if current is None:
            continue
        attrs.setdefault(current, []).append(_decode_value(tag, raw))
    return version, status, attrs


def parse_device_id(device_id):
    """IEEE 1284 device ID ("MFG:HP;MDL:LaserJet;SN:ABC;") -> dict."""
    out = {}
    for part in (device_id or '').split(';'):
        if ':' in part:
            k, v = part.split(':', 1)
            out[k.strip().upper()] = v.strip()
    return out


def _join(vals):
    return ', '.join(['%s' % v for v in vals if v not in ('', None)])


def build_record(ip, port, scheme, path, version, attrs):
    """Same fields and values as the Python/PowerShell CSV output."""
    def first(n, default=''):
        vals = attrs.get(n)
        if vals:
            return vals[0]
        return default

    dev_id = first('printer-device-id')
    did = parse_device_id(dev_id)

    def pick(*keys):
        for k in keys:
            if did.get(k):
                return did[k]
        return ''

    fw_names = attrs.get('printer-firmware-name', [])
    fw_vers = attrs.get('printer-firmware-string-version', [])
    fw = []
    for i in range(max(len(fw_names), len(fw_vers))):
        n = '%s' % fw_names[i] if i < len(fw_names) else ''
        v = '%s' % fw_vers[i] if i < len(fw_vers) else ''
        fw.append(('%s %s' % (n, v)).strip())

    supplies = []
    for n, lvl in zip(attrs.get('marker-names', []), attrs.get('marker-levels', [])):
        if isinstance(lvl, int) and not isinstance(lvl, bool) and lvl >= 0:
            supplies.append('%s=%d%%' % (n, lvl))
        else:
            supplies.append('%s=?' % n)

    state = first('printer-state', None)
    color = first('color-supported', None)
    return {
        'ip': ip,
        'port': port,
        'scheme': scheme,
        'path': path,
        'ipp_version': version,
        'make_model': first('printer-make-and-model'),
        'manufacturer': pick('MFG', 'MANUFACTURER'),
        'model': pick('MDL', 'MODEL'),
        'serial': pick('SN', 'SERN', 'SERIALNUMBER'),
        'name': first('printer-name'),
        'info': first('printer-info'),
        'location': first('printer-location'),
        'geo_location': first('printer-geo-location'),
        'organization': _join(attrs.get('printer-organization', []) + attrs.get('printer-organizational-unit', [])),
        'uuid': first('printer-uuid'),
        'dns_sd_name': first('printer-dns-sd-name'),
        'more_info': first('printer-more-info'),
        'firmware': _join(fw),
        'state': PRINTER_STATES.get(state, '' if state is None else '%s' % state),
        'state_reasons': _join(attrs.get('printer-state-reasons', [])),
        'color': '' if color is None else ('yes' if color else 'no'),
        'supplies': _join(supplies),
        'auth_supported': _join(attrs.get('uri-authentication-supported', [])),
        'device_id': dev_id,
    }


# ---------------------------------------------------------------------------
# HTTP framing (pure Python 2/3)
# ---------------------------------------------------------------------------

def build_http_request(ip, port, path, payload, content_type='application/ipp'):
    head = ('POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: %s\r\n'
            'Content-Length: %d\r\nConnection: close\r\n\r\n') % (path, ip, port, content_type, len(payload))
    return head.encode('ascii') + payload


def build_http_get(ip, port, path, headers=()):
    host = ip if port in (80, 443) else '%s:%d' % (ip, port)
    head = 'GET %s HTTP/1.1\r\nHost: %s\r\n' % (path, host)
    for name, value in headers:
        head += '%s: %s\r\n' % (name, value)
    return (head + 'Connection: close\r\n\r\n').encode('ascii')


def _split_head(data):
    i = data.find(b'\r\n\r\n')
    if i < 0:
        return None, None
    head = bytes(data[:i]).decode('latin-1')
    headers = {}
    for line in head.split('\r\n')[1:]:
        k, _, v = line.partition(':')
        headers[k.strip().lower()] = v.strip()
    return head, (i + 4, headers)


def http_response_complete(data):
    """True once a full response is buffered (for servers ignoring Connection: close)."""
    head, rest = _split_head(data)
    if head is None:
        return False
    start, headers = rest
    if 'content-length' in headers:
        return len(data) - start >= int(headers['content-length'])
    if headers.get('transfer-encoding', '').lower() == 'chunked':
        return data.endswith(b'0\r\n\r\n')
    return False


def parse_http_response(data):
    """Returns the body of a 200 response; raises HttpStatusError / IppError otherwise."""
    data = bytes(data)
    head, rest = _split_head(data)
    if head is None or not head.startswith('HTTP/'):
        raise IppError('not an HTTP response')
    parts = head.split('\r\n', 1)[0].split(' ', 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        raise IppError('not an HTTP response')
    start, headers = rest
    if status != 200:
        raise HttpStatusError(status, headers.get('location', ''))
    body = data[start:]
    if headers.get('transfer-encoding', '').lower() == 'chunked':
        out = bytearray()
        pos = 0
        while pos < len(body):
            eol = body.find(b'\r\n', pos)
            if eol < 0:
                break
            size_text = bytes(body[pos:eol]).decode('latin-1').split(';')[0].strip()
            size = int(size_text, 16) if size_text else 0
            if size == 0:
                break
            pos = eol + 2
            if pos + size > len(body):
                raise IppError('truncated HTTP chunk')
            out.extend(body[pos:pos + size])
            pos += size + 2
        return bytes(out)
    if 'content-length' in headers:
        body = body[:int(headers['content-length'])]
    return body


# ---------------------------------------------------------------------------
# Probe logic (transport injected so it can be tested outside UCMDB)
# ---------------------------------------------------------------------------

def probe_host(ip, transport, port=631, use_tls=False, paths=None):
    """
    transport must provide port_open(ip, port) -> bool and
    exchange(ip, port, tls, request_bytes) -> raw HTTP response bytes.

    Returns (record_or_None, raw_attrs_or_None, open_ports, note).
    """
    paths = paths or DEFAULT_PATHS
    attempts = [(port, False)]
    if use_tls:
        attempts += [(port, True), (443, True)]
    checked = {}
    open_ports = []
    notes = []
    saw_ipp_not_found = False
    for p, tls in attempts:
        if p not in checked:
            checked[p] = transport.port_open(ip, p)
            if checked[p]:
                open_ports.append(p)
        if not checked[p]:
            continue
        scheme = 'ipps' if tls else 'ipp'
        for path in paths:
            uri = '%s://%s:%d%s' % (scheme, ip, p, path)
            req = build_http_request(ip, p, path, build_get_printer_attributes(uri))
            try:
                body = parse_http_response(transport.exchange(ip, p, tls, req))
                version, status, attrs = parse_response(body)
            except HttpStatusError as e:
                if e.status in (401, 403):
                    notes.append('%s:%d auth required' % (scheme, p))
                    break
                if e.status == 426:
                    notes.append('%s:%d TLS required' % (scheme, p))
                    break
                continue  # 404/400 etc.: try next path
            except CATCHABLE:
                notes.append('%s:%d not IPP' % (scheme, p))
                break  # this port/scheme doesn't speak IPP; don't hammer it
            if status < 0x0100:
                return build_record(ip, p, scheme, path, version, attrs), attrs, open_ports, ''
            if status in _NOT_FOUND_STATUSES:
                saw_ipp_not_found = True
                continue
            notes.append('%s:%d IPP status 0x%04x' % (scheme, p, status))
            break
    if saw_ipp_not_found:
        notes.append('IPP server without printer at common paths (likely print server)')
    uniq = []
    for n in notes:
        if n not in uniq:
            uniq.append(n)
    note = '; '.join(uniq)
    if not note:
        note = 'no IPP path answered' if open_ports else 'no IPP port open'
    return None, None, open_ports, note


# ---------------------------------------------------------------------------
# Serial number helpers and diagnostics (pure Python 2/3)
# ---------------------------------------------------------------------------

def serial_from_hp_uuid(uuid):
    """
    HP printers commonly build printer-uuid from the serial number as ASCII
    hex followed by the MAC address, e.g.
    urn:uuid:564e4333-4a31-3036-3838-a0b3cc010203 -> 'VNC3J10688'.
    Returns '' unless the first 10 bytes decode to a plausible serial.
    """
    hexpart = (uuid or '').lower().replace('urn:uuid:', '').replace('-', '')
    if len(hexpart) != 32:
        return ''
    try:
        raw = bytearray([int(hexpart[i:i + 2], 16) for i in range(0, 20, 2)])
    except ValueError:
        return ''
    text = bytes(raw).decode('latin-1')
    allowed = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    if not all(c in allowed for c in text):
        return ''
    if not any(c.isdigit() for c in text) or not any(c.isalpha() for c in text):
        return ''
    return text


def mac_from_uuid(uuid, record):
    """
    MAC address embedded in printer-uuid, as 12 uppercase hex digits, or ''.

    - Time-based (version 1) UUIDs end with the device's MAC as their node
      field; Canon uses a fixed time part plus the MAC.
    - HP UUIDs that encode the serial number (serial_from_hp_uuid) end
      with the MAC as well.
    The node must be a real, globally assigned unicast MAC: locally
    administered or multicast values (as Ricoh's random nodes are) are
    rejected, as are all-zero/all-ones values.
    """
    hexpart = (uuid or '').lower().replace('urn:uuid:', '').replace('-', '')
    if len(hexpart) != 32:
        return ''
    try:
        int(hexpart, 16)
    except ValueError:
        return ''
    node = hexpart[20:]
    version = hexpart[12]
    if version != '1' and not (is_hp(record) and serial_from_hp_uuid(uuid)):
        return ''
    first_octet = int(node[:2], 16)
    if first_octet & 0x03:  # multicast or locally administered
        return ''
    if node in ('000000000000', 'ffffffffffff'):
        return ''
    return node.upper()


def is_hp(record):
    text = ('%s %s' % (record.get('manufacturer', ''), record.get('make_model', ''))).upper()
    return text.startswith('HP') or ' HP ' in text or 'HEWLETT' in text


def fetch_all_attributes(ip, transport, port, scheme, path):
    """Second request asking for every attribute ('all'). Returns {name: [values]}."""
    uri = '%s://%s:%d%s' % (scheme, ip, port, path)
    req = build_http_request(ip, port, path, build_get_printer_attributes(uri, 2, ['all']))
    body = parse_http_response(transport.exchange(ip, port, scheme == 'ipps', req))
    return parse_response(body)[2]


# Capability lists ('-supported', media tables...) are long and never hold a
# serial number, so the dump leaves them out.
_DUMP_SKIP_SUFFIXES = ('-supported', '-default', '-ready', '-database', '-col', '-icons')
_DUMP_SKIP_PREFIXES = ('media', 'operations', 'document-format', 'job-', 'attributes-')
_SERIAL_HINTS = ('serial', 'sn', 'device-id', 'uuid', 'identif')


def format_attribute_dump(attrs, max_value_len=200, chunk_len=3000):
    """
    Turns {name: [values]} into a few text chunks small enough for job warnings.
    Attributes whose name hints at a serial number come first.
    """
    names = [n for n in sorted(attrs)
             if not n.endswith(_DUMP_SKIP_SUFFIXES) and not n.startswith(_DUMP_SKIP_PREFIXES)]
    hinted = [n for n in names if any(h in n.lower() for h in _SERIAL_HINTS)]
    rest = [n for n in names if n not in hinted]
    lines = []
    for n in hinted + rest:
        text = ', '.join(['%s' % v for v in attrs[n]])
        if len(text) > max_value_len:
            text = text[:max_value_len] + '...'
        lines.append('%s = %s' % (n, text))
    skipped = len(attrs) - len(names)
    if skipped:
        lines.append('(%d capability/media attributes not shown)' % skipped)
    chunks = []
    current = ''
    for line in lines:
        if current and len(current) + len(line) + 1 > chunk_len:
            chunks.append(current)
            current = ''
        current = current + '\n' + line if current else line
    if current:
        chunks.append(current)
    return chunks


# ---------------------------------------------------------------------------
# WSD (Web Services on Devices): serial number from the device's own
# metadata (pure Python 2/3; transport injected)
# ---------------------------------------------------------------------------

WSD_PORT = 3702
_SOAP12 = 'http://www.w3.org/2003/05/soap-envelope'
_WSA = 'http://schemas.xmlsoap.org/ws/2004/08/addressing'
_WSDISCO = 'http://schemas.xmlsoap.org/ws/2005/04/discovery'
_DEVPROF = 'http://schemas.xmlsoap.org/ws/2006/02/devprof'
_WSX_GET = 'http://schemas.xmlsoap.org/ws/2004/09/transfer/Get'
_SOAP_CONTENT_TYPE = 'application/soap+xml; charset=utf-8'

try:
    _unichr = unichr  # Python 2 / Jython
except NameError:
    _unichr = chr

_ENTITY_RE = re.compile(r'&(#[xX][0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);')
_NAMED_ENTITIES = {'lt': '<', 'gt': '>', 'amp': '&', 'quot': '"', 'apos': "'"}
_URL_RE = re.compile(r'^(https?)://(\[[^\]]*\]|[^/:?#]+)(?::(\d+))?([^#]*)$', re.I)
_SERIAL_PLACEHOLDERS = ('n/a', 'na', 'none', 'null', 'unknown', 'not available', '-',
                        'serial number', 'serialnumber', 'default')


def _new_message_id():
    try:
        from java.util import UUID
        return 'urn:uuid:%s' % UUID.randomUUID()
    except ImportError:
        import uuid
        return 'urn:uuid:%s' % uuid.uuid4()


def _xml_escape(s):
    return ('%s' % s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _xml_unescape(s):
    def repl(m):
        e = m.group(1)
        if e[0] != '#':
            return _NAMED_ENTITIES[e]
        try:
            return _unichr(int(e[2:], 16) if e[1] in 'xX' else int(e[1:]))
        except ValueError:
            return m.group(0)
    return _ENTITY_RE.sub(repl, s)


def _xml_texts(xml, local_name):
    """Texts of all <prefix:local_name ...>text</prefix:local_name> elements, any namespace prefix."""
    pattern = r'<(?:[\w.-]+:)?%s(?:\s[^>]*?)?(?<!/)>(.*?)</(?:[\w.-]+:)?%s\s*>' % (local_name, local_name)
    return [_xml_unescape(t.strip()) for t in re.findall(pattern, xml, re.S)]


def _decode_text(data):
    data = bytes(data)
    try:
        text = data.decode('utf-8')
    except UnicodeError:
        text = data.decode('latin-1')
    return text.lstrip(u'\ufeff')


def build_wsd_probe(message_id):
    """Directed WS-Discovery Probe for DPWS devices (what Windows sends)."""
    return ('<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:soap="%s" xmlns:wsa="%s" xmlns:wsd="%s" xmlns:wsdp="%s">'
            '<soap:Header>'
            '<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
            '<wsa:Action>%s/Probe</wsa:Action>'
            '<wsa:MessageID>%s</wsa:MessageID>'
            '</soap:Header>'
            '<soap:Body><wsd:Probe><wsd:Types>wsdp:Device</wsd:Types></wsd:Probe></soap:Body>'
            '</soap:Envelope>') % (_SOAP12, _WSA, _WSDISCO, _DEVPROF, _WSDISCO, message_id)


def build_wsd_resolve(message_id, endpoint):
    """WS-Discovery Resolve, for devices whose ProbeMatch has no XAddrs."""
    return ('<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:soap="%s" xmlns:wsa="%s" xmlns:wsd="%s">'
            '<soap:Header>'
            '<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
            '<wsa:Action>%s/Resolve</wsa:Action>'
            '<wsa:MessageID>%s</wsa:MessageID>'
            '</soap:Header>'
            '<soap:Body><wsd:Resolve><wsa:EndpointReference><wsa:Address>%s</wsa:Address>'
            '</wsa:EndpointReference></wsd:Resolve></soap:Body>'
            '</soap:Envelope>') % (_SOAP12, _WSA, _WSDISCO, _WSDISCO, message_id, _xml_escape(endpoint))


def build_wsd_get(message_id, to):
    """WS-Transfer Get: asks a DPWS device for its metadata (ThisModel, ThisDevice)."""
    return ('<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:soap="%s" xmlns:wsa="%s">'
            '<soap:Header>'
            '<wsa:To>%s</wsa:To>'
            '<wsa:Action>%s</wsa:Action>'
            '<wsa:MessageID>%s</wsa:MessageID>'
            '<wsa:ReplyTo><wsa:Address>%s/role/anonymous</wsa:Address></wsa:ReplyTo>'
            '</soap:Header>'
            '<soap:Body/>'
            '</soap:Envelope>') % (_SOAP12, _WSA, _xml_escape(to), _WSX_GET, message_id, _WSA)


def parse_wsd_matches(xml, message_id=None):
    """ProbeMatch/ResolveMatch entries -> [{'epr', 'xaddrs', 'types'}]; ignores replies to other requests."""
    if message_id:
        relates = [r.lower() for r in _xml_texts(xml, 'RelatesTo')]
        if relates and message_id.lower() not in relates:
            return []
    out = []
    pattern = r'<(?:[\w.-]+:)?(ProbeMatch|ResolveMatch)(?:\s[^>]*?)?(?<!/)>(.*?)</(?:[\w.-]+:)?\1\s*>'
    for _kind, block in re.findall(pattern, xml, re.S):
        addresses = _xml_texts(block, 'Address')
        xaddrs = []
        for x in _xml_texts(block, 'XAddrs'):
            xaddrs.extend(x.split())
        out.append({'epr': addresses[0] if addresses else '', 'xaddrs': xaddrs,
                    'types': ' '.join(_xml_texts(block, 'Types')).split()})
    return out


def choose_xaddr(xaddrs, ip):
    """
    Picks the device's HTTP metadata address: the one on the triggered IP if
    listed, else the first IPv4/hostname one, else the first one.
    Returns (url, scheme, port, path) or None. The probe always connects to
    the triggered IP; only scheme, port and path are taken from the URL.
    """
    parsed = []
    for x in xaddrs:
        m = _URL_RE.match(x.strip())
        if not m:
            continue
        scheme = m.group(1).lower()
        port = int(m.group(3)) if m.group(3) else (443 if scheme == 'https' else 80)
        path = m.group(4) or '/'
        if not path.startswith('/'):
            path = '/' + path
        parsed.append((m.group(2) == ip, m.group(2).startswith('['), (x.strip(), scheme, port, path)))
    for on_ip, _ipv6, choice in parsed:
        if on_ip:
            return choice
    for _on_ip, ipv6, choice in parsed:
        if not ipv6:
            return choice
    return parsed[0][2] if parsed else None


def parse_wsd_metadata(xml):
    """DPWS ThisModel/ThisDevice fields from a WS-Transfer GetResponse."""
    fields = (('serial', 'SerialNumber'), ('manufacturer', 'Manufacturer'), ('model', 'ModelName'),
              ('model_number', 'ModelNumber'), ('friendly_name', 'FriendlyName'),
              ('firmware', 'FirmwareVersion'))
    out = {}
    for key, name in fields:
        values = [v for v in _xml_texts(xml, name) if v]
        out[key] = values[0] if values else ''
    return out


def soap_fault(xml):
    """None when xml is no SOAP Fault, else its reason text ('' if it gives none)."""
    if not re.search(r'<(?:[\w.-]+:)?Fault[\s/>]', xml):
        return None
    texts = _xml_texts(xml, 'Text') or _xml_texts(xml, 'faultstring') or _xml_texts(xml, 'Value')
    return texts[0][:120] if texts else ''


def usable_serial(value):
    """The serial number, or '' for empty values and placeholders such as 'N/A' or '000000'."""
    s = (value or '').strip()
    if not s or len(s) > 64 or s.lower() in _SERIAL_PLACEHOLDERS:
        return ''
    if not s.strip('0') or not s.strip('xX*'):
        return ''
    return s


# Where a device serves its WSD metadata even when it answers no WS-Discovery
# probe (e.g. a Canon with multicast discovery turned off): Canon devices
# named http://<ip>:80/wsd/mex as their metadata address.
WSD_DIRECT_ADDRESSES = (('http', 80, '/wsd/mex'),)


def _wsd_metadata(ip, transport, scheme, http_port, path, targets):
    """
    WS-Transfer Get of the device metadata at one address, trying each wsa:To
    target in turn. Returns (metadata dict, '') or (None, why there is none).
    """
    note = ''
    for to in targets:
        payload = build_wsd_get(_new_message_id(), to).encode('utf-8')
        request = build_http_request(ip, http_port, path, payload, _SOAP_CONTENT_TYPE)
        try:
            body = parse_http_response(transport.exchange(ip, http_port, scheme == 'https', request))
        except HttpStatusError as e:
            note = 'metadata request answered HTTP %d' % e.status
            continue
        text = _decode_text(body)
        meta = parse_wsd_metadata(text)
        if any(meta.values()):
            return meta, ''
        fault = soap_fault(text)  # e.g. a SOAP Fault sent with HTTP 200: try the next target
        if fault is None:
            note = 'metadata response holds no device metadata'
        else:
            note = 'metadata request answered a SOAP fault' + (': %s' % fault if fault else '')
    return None, note


def _with_metadata(info, meta):
    info.update(meta)
    info['serial'] = usable_serial(meta['serial'])
    if not meta['serial']:
        info['note'] = 'device metadata has no serial number'
    elif not info['serial']:
        info['note'] = 'placeholder serial "%s" ignored' % meta['serial']
    else:
        info['note'] = ''
    return info


def _wsd_targets(*candidates):
    targets = []
    for t in candidates:
        if t and t not in targets:
            targets.append(t)
    return targets


def wsd_info(ip, transport, port=WSD_PORT, direct=(), endpoints=()):
    """
    Asks the device itself over WSD, read-only and without credentials:
    a directed WS-Discovery Probe to udp/3702 (Resolve if the answer has no
    address), then a WS-Transfer Get of its metadata over HTTP.

    When nothing answers on udp, the Get is sent straight to each of the
    direct (scheme, port, path) addresses (see WSD_DIRECT_ADDRESSES), with
    the likely endpoint ids (e.g. the IPP printer-uuid), then the URL, as
    wsa:To. Metadata found that way has 'direct' set.

    transport must provide udp_request(ip, port, payload) -> [reply bytes]
    and exchange(ip, port, tls, request_bytes) -> raw HTTP response bytes.
    Returns a dict: serial, manufacturer, model, model_number, friendly_name,
    firmware, address (metadata URL), direct and note (why no serial was found).
    """
    info = {'serial': '', 'manufacturer': '', 'model': '', 'model_number': '',
            'friendly_name': '', 'firmware': '', 'address': '', 'direct': False, 'note': ''}
    probe_id = _new_message_id()
    matches = []
    for reply in transport.udp_request(ip, port, build_wsd_probe(probe_id).encode('utf-8')):
        matches.extend(parse_wsd_matches(_decode_text(reply), probe_id))
    if not matches:
        info['note'] = 'no WS-Discovery answer on udp/%d' % port
        tried = []
        for scheme, http_port, path in direct:
            url = '%s://%s:%d%s' % (scheme, ip, http_port, path)
            try:
                meta, why = _wsd_metadata(ip, transport, scheme, http_port, path,
                                          _wsd_targets(*(list(endpoints) + [url])))
            except CATCHABLE as e:
                meta, why = None, 'no answer: %s' % _error_text(e)[:80]
            if meta:
                info.update(address=url, direct=True)
                return _with_metadata(info, meta)
            tried.append('%s %s' % (url, why))
        if tried:
            info['note'] += '; asked directly: %s' % '; '.join(tried)
        return info
    match = matches[0]
    xaddrs = list(match['xaddrs'])
    if not xaddrs and match['epr']:
        resolve_id = _new_message_id()
        for reply in transport.udp_request(ip, port, build_wsd_resolve(resolve_id, match['epr']).encode('utf-8')):
            for m in parse_wsd_matches(_decode_text(reply), resolve_id):
                xaddrs.extend(m['xaddrs'])
    chosen = choose_xaddr(xaddrs, ip)
    if chosen is None:
        info['note'] = 'WS-Discovery answer without a metadata address'
        return info
    url, scheme, http_port, path = chosen
    info['address'] = url
    # DPWS wants the endpoint id; a few devices want the URL
    meta, info['note'] = _wsd_metadata(ip, transport, scheme, http_port, path, _wsd_targets(match['epr'], url))
    return _with_metadata(info, meta) if meta else info


def format_wsd_summary(wsd):
    """One line for the attribute dump."""
    if not wsd:
        return 'WSD: not queried'
    labels = (('serial', 'SerialNumber'), ('manufacturer', 'Manufacturer'), ('model', 'ModelName'),
              ('model_number', 'ModelNumber'), ('friendly_name', 'FriendlyName'),
              ('firmware', 'FirmwareVersion'), ('address', 'address'))
    parts = ['%s=%s' % (label, wsd[key]) for key, label in labels if wsd.get(key)]
    if wsd.get('direct'):
        parts.append('asked directly (no WS-Discovery answer)')
    if wsd.get('note'):
        parts.append('note: %s' % wsd['note'])
    return 'WSD: %s' % (', '.join(parts) if parts else 'no data')


# ---------------------------------------------------------------------------
# Ricoh Web Image Monitor: serial number ("Machine ID") from the guest
# status pages (pure Python 2/3; transport injected)
# ---------------------------------------------------------------------------

RICOH_WEB_PATHS = (
    '/web/guest/en/websys/status/configuration.cgi',         # Status/Information > Device Info
    '/web/guest/en/websys/status/getUnificationCounter.cgi',  # Counter page, also shows the Machine ID
    '/web/guest/en/websys/webArch/topPage.cgi',               # top page ("Machine Information" on some models)
    '/machinei.asp?Lang=en-us',  # small models' own UI (M 320F...): Home > Machine Information tab
)
RICOH_WEB_BASES = (('http', 80), ('https', 443))
_RICOH_ID_LABELS = ('machine id', 'serial number', 'serial no.', 'serial no', 'machine serial number',
                    'serial number of machine')
_RICOH_HEADERS = (('Cookie', 'cookieOnOffChecker=on'),  # Web Image Monitor checks that cookies work
                  ('User-Agent', 'Mozilla/5.0 (compatible; printer-discovery)'),
                  ('Accept', 'text/html'))
_REDIRECTS = (301, 302, 303, 307, 308)
_ID_VALUE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{4,31}$')
_HTML_DROP_RE = re.compile(r'(?is)<(script|style)\b.*?</\1\s*>|<!--.*?-->')
_TAG_RE = re.compile(r'<[^>]*>')


def is_ricoh(record):
    return 'RICOH' in ('%s %s' % (record.get('manufacturer', ''), record.get('make_model', ''))).upper()


def html_text_tokens(html):
    """The visible text pieces of an HTML page, in order (tags, scripts and comments dropped)."""
    tokens = []
    for piece in _TAG_RE.split(_HTML_DROP_RE.sub(' ', html)):
        text = ' '.join(_xml_unescape(piece.replace('&nbsp;', ' ')).split())
        if text:
            tokens.append(text)
    return tokens


def labeled_value(tokens, labels):
    """
    The ID printed next to one of the labels, e.g. 'Machine ID' ':' 'E174M500123'
    in separate table cells or 'Machine ID: E174M500123' in one; '' when the
    label is missing or what follows it doesn't look like an ID (serial
    numbers have digits, so the next row's label, say 'Firmware', is no ID).
    """
    for i, token in enumerate(tokens):
        name, _sep, rest = token.partition(':')
        if name.strip().lower() not in labels:
            continue
        candidates = [rest.strip()] + [t.strip(' :') for t in tokens[i + 1:i + 3]]
        for value in candidates:
            if value:
                return value if _ID_VALUE_RE.match(value) and re.search(r'\d', value) else ''
    return ''


def _page_hint(tokens, limit=300):
    """Short text of a page without an ID, for the dump: what follows 'serial'/'machine', else the start."""
    hints = []
    for i, token in enumerate(tokens):
        if 'serial' in token.lower() or 'machine' in token.lower():
            hints.append(' '.join(tokens[i:i + 3]))
            if len(hints) == 5:
                break
    return (' | '.join(hints or tokens))[:limit]


def _http_get_text(ip, transport, scheme, port, path):
    """(status, redirect location, decoded body); body is '' unless status is 200."""
    request = build_http_get(ip, port, path, _RICOH_HEADERS)
    try:
        body = parse_http_response(transport.exchange(ip, port, scheme == 'https', request))
    except HttpStatusError as e:
        return e.status, e.location, ''
    return 200, '', _decode_text(body)


def ricoh_web_info(ip, transport, paths=RICOH_WEB_PATHS, bases=RICOH_WEB_BASES):
    """
    Reads the Machine ID (the serial number) from the Web Image Monitor pages
    a Ricoh printer shows to guests, read-only and without logging in.
    Tries HTTP first, then HTTPS when port 80 doesn't answer or redirects.

    Returns a dict: serial, url (page it came from), note (why there is
    none) and pages ([(url, outcome)], for the dump).
    """
    info = {'serial': '', 'url': '', 'note': '', 'pages': []}
    skip = set()
    for path in paths:
        for scheme, port in bases:
            if (scheme, port) in skip:
                continue
            url = '%s://%s:%d%s' % (scheme, ip, port, path)
            try:
                status, location, text = _http_get_text(ip, transport, scheme, port, path)
            except CATCHABLE as e:
                skip.add((scheme, port))  # not answering: don't ask it again for the next pages
                info['pages'].append((url, 'no answer: %s' % _error_text(e)[:100]))
                continue
            if status in _REDIRECTS and scheme == 'http' and location.lower().startswith('https:'):
                skip.add((scheme, port))
                info['pages'].append((url, 'redirects to HTTPS'))
                continue
            if status != 200:
                info['pages'].append((url, 'HTTP %d%s' % (status, ' -> %s' % location[:120] if location else '')))
                break  # the same page over HTTPS would answer the same
            tokens = html_text_tokens(text)
            # 'Machine ID' wins over other serial labels (an option's serial number, say)
            value = labeled_value(tokens, _RICOH_ID_LABELS[:1]) or labeled_value(tokens, _RICOH_ID_LABELS)
            serial = usable_serial(value)
            if not value:
                # some firmware writes the value with a script: var machineID = "..."
                serial = (_id_candidates(text, 'data') or [''])[0]
            if serial:
                info.update(serial=serial, url=url)
                info['pages'].append((url, 'Machine ID %s' % serial))
                return info
            hint = _page_hint(tokens) or 'none; HTML: %s' % ' '.join(text.split())[:200]  # e.g. a script redirect
            outcome = 'HTTP 200, %s; page text: %s' % (
                'placeholder ID "%s" ignored' % value if value else 'no Machine ID', hint)
            around = _label_hits(text, 1)
            if around:
                outcome += '; HTML around the label: %s' % around[0]
            info['pages'].append((url, outcome))
            break
    if any(outcome.startswith('HTTP 200') for _url, outcome in info['pages']):
        info['note'] = 'no Machine ID on the guest pages'
    elif any(outcome.startswith('HTTP') for _url, outcome in info['pages']):
        info['note'] = 'guest pages not available (see pages)'
    else:
        info['note'] = 'web server not reachable'
    return info


def format_ricoh_summary(info, limit=1500):
    """One line for the attribute dump."""
    if not info:
        return 'RICOH WEB: not queried'
    if info.get('serial'):
        return 'RICOH WEB: Machine ID=%s, page=%s' % (info['serial'], info.get('url', ''))
    pages = '; '.join('%s: %s' % (url, outcome) for url, outcome in info.get('pages', []))
    return ('RICOH WEB: note: %s%s' % (info.get('note', ''), ' [%s]' % pages if pages else ''))[:limit]


# ---------------------------------------------------------------------------
# Web UI explorer: diagnostics only (runs with dumpAttributes), for printers
# no other source gave a serial number, e.g. a Ricoh M 320F, whose web UI is
# not the classic Web Image Monitor, or a Canon D1600. It reads the page IPP
# printer-more-info points at (/index.html, /airprint.html...) and the root
# page, then, breadth first, the pages, scripts and status/info data they
# reference, to show where (and whether, without logging in) the serial
# number is shown. GET only, same device only, never a name that suggests a
# change (reset, save, login, print...); a login form is only read when the
# device itself sends the browser there, and is never sent.
# ---------------------------------------------------------------------------

_EXPLORE_HEADERS = (('Cookie', 'cookieOnOffChecker=on'),
                    ('User-Agent', 'Mozilla/5.0 (compatible; printer-discovery)'),
                    ('Accept', '*/*'))
_EXPLORE_MAX_FETCHES = 14
_EXPLORE_MAX_DEPTH = 2
_REF_ATTR_RE = re.compile(r'''\b(src|href|action)\s*=\s*["']([^"'<>\s]{1,200})["']''', re.I)
_REF_REFRESH_RE = re.compile(r'''<meta[^>]+http-equiv\s*=\s*["']?refresh[^>]*?url\s*=\s*([^"'>\s;]+)''', re.I)
_REF_LITERAL_RE = re.compile(
    r'''["']((?:\.{0,2}/)?[A-Za-z0-9_.~/-]{1,160}\.(?:html?|js|cgi|json|xml|txt|php|aspx?|lua|fcgi)'''
    r'''(?:\?[^"'<>\s]{0,80})?)["']''', re.I)
_REF_ABS_RE = re.compile(r'''["'](/[A-Za-z_][A-Za-z0-9_.~-]{2,}(?:/[A-Za-z0-9_.~-]+)*/?(?:\?[^"'<>\s]{0,80})?)["']''')
_SKIP_EXT_RE = re.compile(
    r'\.(?:png|gif|jpe?g|ico|svg|bmp|webp|css|woff2?|ttf|eot|otf|map|pdf|zip|gz|bin|cab|exe|mp3|mp4|wav)$', re.I)
_STATIC_EXT_RE = re.compile(r'\.(?:html?|js)$', re.I)
_LIBRARY_RE = re.compile(r'jquery|bootstrap|angular|react|vue|polyfill|vendor|lodash|moment|chart|^d3\.|'
                         r'underscore|backbone|require|knockout|prototype|mootools|modernizr', re.I)
_READ_WORD_RE = re.compile(r'status|info|machine|device|system|counter|version|inquiry|about|summary|serial|'
                           r'general|product|model|home|top|main|menu|frame|index|lang|msg|message|string|'
                           r'resource|common|config', re.I)
_UNSAFE_SUBSTRINGS = ('reboot', 'reset', 'restart', 'shutdown', 'factory', 'delete', 'erase', 'logout', 'logoff',
                      'signout', 'upgrade', 'firmware', 'upload', 'passw', 'apply', 'submit', 'cancel', 'clear')
_UNSAFE_WORDS = ('set', 'setup', 'settings', 'save', 'write', 'update', 'remove', 'del', 'add', 'edit', 'change',
                 'modify', 'put', 'post', 'do', 'exec', 'cmd', 'command', 'action', 'init', 'initialize', 'format',
                 'test', 'job', 'jobs', 'scan', 'fax', 'mail', 'send', 'cert', 'admin', 'auth', 'login', 'logon',
                 'signin', 'power', 'sleep', 'wizard', 'import', 'export', 'backup', 'restore', 'install')
_LOGIN_WORDS = ('login', 'logon', 'signin')
_WORD_RE = re.compile(r'[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+')
_LABEL_RE = re.compile(r'machine[\s_-]*id|serial[\s_-]*(?:no\b|num)', re.I)
_ID_KEYS = (r'machine[\s_-]*id', r'serial[\s_-]*(?:no|num(?:ber)?)')  # Machine ID first
_KV_TEMPLATE = r'''(?:%s)["']?\s*[:=]\s*["']([A-Za-z0-9][A-Za-z0-9-]{4,31})["']'''
_XML_TEMPLATE = r'''<(?:[\w.-]+:)?(?:%s)(?:\s[^>]*)?>\s*([A-Za-z0-9][A-Za-z0-9-]{4,31})\s*<'''
_ID_PAGE_RE = re.compile(r'machine|serial', re.I)
_PRIORITY_RE = re.compile(r'info|device|status|system|counter', re.I)
_ENGLISH_RE = re.compile(r'[?&](?:lang|language|locale)=en', re.I)


def _doc_dir(path):
    return path.split('?', 1)[0].rsplit('/', 1)[0] + '/'


def resolve_ref(ref, doc_dir, ip):
    """The path on this device a page reference points to ('/a/b.cgi?x=1'), or None (other host, '#', js...)."""
    ref = _xml_unescape(ref.strip()).replace('\\/', '/')
    if not ref or ref.lower().startswith(('#', 'javascript:', 'mailto:', 'data:', 'tel:', 'about:', 'blob:')):
        return None
    m = re.match(r'(?i)^(?:https?:)?//([^/:?#]+)(?::\d+)?(/[^#]*)?', ref)
    if m:
        if m.group(1).lower() != ip.lower():
            return None
        ref = m.group(2) or '/'
    elif re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', ref):
        return None
    path, sep, query = ref.split('#', 1)[0].partition('?')
    if not path.startswith('/'):
        path = doc_dir + path
    parts = []
    for seg in path.split('/'):
        if seg == '..':
            if parts:
                parts.pop()
        elif seg and seg != '.':
            parts.append(seg)
    norm = '/' + '/'.join(parts) + ('/' if path.endswith('/') and parts else '')
    return norm + (sep + query if sep else '')


def unsafe_ref(ref, login_page_ok=False):
    """
    True when a path's name suggests that requesting it could change
    something (reset, save, login, print...). With login_page_ok, a static
    page or script (.html, .htm, .js) is not unsafe just for being named
    login: reading the form logs nobody in (sending it would, and the
    explorer never does).
    """
    low = ref.lower()
    if any(s in low for s in _UNSAFE_SUBSTRINGS):
        return True
    login_page = login_page_ok and _STATIC_EXT_RE.search(ref.split('?', 1)[0])
    for word in _WORD_RE.findall(ref):
        w = word.lower()
        if login_page and w in _LOGIN_WORDS:
            continue
        if w in _UNSAFE_WORDS or (w.startswith(('print', 'test', 'setting')) and w not in ('printer', 'printers')):
            return True
    return False


def _fetch_policy(path):
    """'fetch', or why the explorer leaves a referenced path alone ('skip' ones aren't even listed)."""
    name = path.split('?', 1)[0]
    if _SKIP_EXT_RE.search(name):
        return 'skip'  # images, styles, fonts
    if unsafe_ref(path, login_page_ok='?' not in path):  # a plain link to the login form is read too
        return 'unsafe name'
    if _LIBRARY_RE.search(name.rsplit('/', 1)[-1]):
        return 'library'
    if _STATIC_EXT_RE.search(name) or _READ_WORD_RE.search(name):
        return 'fetch'
    return 'not a read name'


def _content_kind(path, text):
    name = path.split('?', 1)[0].lower()
    if name.endswith('.js'):
        return 'js'
    head = text[:2000].lower()
    if name.endswith(('.html', '.htm', '/')) or any(t in head for t in ('<html', '<!doctype html', '<frameset',
                                                                         '<body', '<head')):
        return 'html'
    return 'data'


def _page_refs(text, kind):
    """Unique [(reference, 'link' | 'form')] in the order they appear, links from markup first."""
    found = []
    if kind == 'html':
        # a refresh is where the page sends the browser at once: followed like an HTTP redirect
        found.extend((value, 'redirect') for value in _REF_REFRESH_RE.findall(text))
        for attr, value in _REF_ATTR_RE.findall(text):
            found.append((value, 'form' if attr.lower() == 'action' else 'link'))
    found.extend((value, 'link') for value in _REF_LITERAL_RE.findall(text))
    found.extend((value, 'link') for value in _REF_ABS_RE.findall(text))
    refs, seen = [], set()
    for value, how in found:
        if value not in seen:
            seen.add(value)
            refs.append((value, how))
    return refs


def _id_candidates(text, kind):
    """Machine ID / serial number values a page or data file shows (Machine ID first)."""
    found = []
    if kind == 'html':
        tokens = html_text_tokens(text)
        found.append(labeled_value(tokens, _RICOH_ID_LABELS[:1]) or labeled_value(tokens, _RICOH_ID_LABELS))
    for key in _ID_KEYS:
        for template in (_KV_TEMPLATE, _XML_TEMPLATE):
            found.extend(re.findall(template % key, text, re.I))
    out = []
    for value in found:
        value = usable_serial(value)
        if value and re.search(r'\d', value) and value not in out:  # labels like "machineId" have no digit
            out.append(value)
    return out


def _label_hits(text, limit=2):
    """Text around the first Machine ID / serial labels (or keys) in a page or script."""
    hits = []
    for m in _LABEL_RE.finditer(text):
        context = ' '.join(text[max(0, m.start() - 60):m.end() + 120].split())
        if context not in hits:
            hits.append(context)
            if len(hits) >= limit:
                break
    return hits


def _http_get_any(ip, transport, scheme, port, path):
    """(status, redirect location, decoded body) for any content type; body is '' unless status is 200."""
    request = build_http_get(ip, port, path, _EXPLORE_HEADERS)
    try:
        body = parse_http_response(transport.exchange(ip, port, scheme == 'https', request))
    except HttpStatusError as e:
        return e.status, e.location, ''
    return 200, '', _decode_text(body)


def more_info_path(more_info):
    """Path of the IPP printer-more-info URL (the device's own web page), else /index.html."""
    m = re.match(r'(?i)^https?://[^/?#]+(/[^#]*)?', (more_info or '').strip())
    return (m.group(1) or '/') if m else '/index.html'


def more_info_bases(more_info, defaults=RICOH_WEB_BASES):
    """The web server bases to try, the one IPP printer-more-info names first."""
    m = _URL_RE.match((more_info or '').strip())
    if not m:
        return tuple(defaults)
    scheme = m.group(1).lower()
    first = (scheme, int(m.group(3)) if m.group(3) else (443 if scheme == 'https' else 80))
    return (first,) + tuple(b for b in defaults if b != first)


def web_explore(ip, transport, start='/index.html', bases=RICOH_WEB_BASES,
                max_fetches=_EXPLORE_MAX_FETCHES, max_depth=_EXPLORE_MAX_DEPTH, more_starts=()):
    """
    Diagnostics for printer web UIs: reads the start page (and the
    more_starts pages, e.g. '/'), then breadth first the pages, scripts and
    status/info data they reference (up to max_fetches requests, max_depth
    links away), and collects serial number / Machine ID candidates and
    where the label appears. Uses the first of bases that answers (HTTP on
    port 80 by default, or HTTPS when port 80 redirects there or doesn't
    answer). Only GET, only this device, never a name unsafe_ref flags,
    never a form target, images, styles or script libraries.

    Returns a dict: serial and url (the first candidate), base, start,
    candidates [(value, path)], fetched [(path, outcome)], hits [(path, text
    around the label)], skipped [(path, why)], head (start of the first
    page's HTML) and note.
    """
    info = {'serial': '', 'url': '', 'base': '', 'start': start, 'candidates': [], 'fetched': [],
            'hits': [], 'skipped': [], 'head': '', 'note': ''}
    first = None
    path = start
    for scheme, port in bases:
        try:
            first = _http_get_any(ip, transport, scheme, port, path)
        except CATCHABLE as e:
            info['fetched'].append(('%s:%d%s' % (scheme, port, path), 'no answer: %s' % _error_text(e)[:80]))
            continue
        status, location = first[0], first[1]
        if status in _REDIRECTS and scheme == 'http' and location.lower().startswith('https:'):
            info['fetched'].append(('%s:%d%s' % (scheme, port, path), 'redirects to %s' % location[:100]))
            path = resolve_ref(location, _doc_dir(path), ip) or path
            first = None
            continue
        info['base'] = '%s:%d' % (scheme, port)
        break
    if first is None:
        info['note'] = 'web server not reachable'
        return info

    queue = [(path, 0, _doc_dir(path), first)]
    seen = set([path])
    pages = set([path.split('?', 1)[0]])  # paths without their query, to skip ?Lang=... variants
    for extra in more_starts:
        if extra not in seen:
            seen.add(extra)
            pages.add(extra.split('?', 1)[0])
            queue.append((extra, 0, _doc_dir(extra), None))
    fetches = 1
    while queue:
        path, depth, doc_dir, result = queue.pop(0)
        if result is None:
            if fetches >= max_fetches:
                info['skipped'].append((path, 'budget'))
                continue
            fetches += 1
            try:
                result = _http_get_any(ip, transport, scheme, port, path)
            except CATCHABLE as e:
                info['fetched'].append((path, 'no answer: %s' % _error_text(e)[:80]))
                continue
        status, location, text = result
        if status != 200:
            info['fetched'].append((path, 'HTTP %d%s' % (status, ' -> %s' % location[:100] if location else '')))
            if status in _REDIRECTS and location:
                refs = [(location, 'redirect')]
            elif depth == 0 and '/' not in seen:
                refs = [('/', 'root')]  # no start page: try the root
            else:
                refs = []
        else:
            kind = _content_kind(path, text)
            if kind == 'html':
                doc_dir = _doc_dir(path)  # scripts resolve their paths against the page that loads them
            refs = _page_refs(text, kind)
            for value in _id_candidates(text, kind):
                if len(info['candidates']) < 5:
                    info['candidates'].append((value, path))
                    if not info['serial']:
                        info.update(serial=value, url='%s://%s:%d%s' % (scheme, ip, port, path))
            for context in _label_hits(text):
                if len(info['hits']) < 8:
                    info['hits'].append((path, context))
            outcome = 'HTTP 200, %d chars' % len(text)
            if kind == 'html':
                titles = _xml_texts(text, 'title')
                if titles and titles[0]:
                    outcome += ', title "%s"' % ' '.join(titles[0].split())[:60]
                outcome += ', text: %s' % (' '.join(html_text_tokens(text))[:100] or '-')
                if not info['head']:
                    info['head'] = ' '.join(text.split())[:400]
            elif kind == 'data':
                outcome += ', content: %s' % ' '.join(text.split())[:150]
            info['fetched'].append((path, outcome + ', %d refs' % len(refs)))
        targets = []
        # English first: of a page's ?Lang=... variants only the first is read
        for ref, how in sorted(refs, key=lambda r: 0 if _ENGLISH_RE.search(r[0]) else 1):
            target = resolve_ref(ref, doc_dir, ip)
            if not target or target in seen:
                continue
            seen.add(target)
            follow = how in ('redirect', 'root')  # where the device itself sends a browser: same depth
            if how == 'form':
                policy = 'form target'
            elif follow:
                policy = 'unsafe name' if unsafe_ref(target, login_page_ok=True) else 'fetch'
            else:
                policy = _fetch_policy(target)
            if policy == 'skip':
                continue
            if policy != 'fetch':
                info['skipped'].append((target, policy))
                continue
            page = target.split('?', 1)[0]
            if page in pages and not follow:
                continue  # the same page in another language
            target_depth = depth if follow else depth + 1
            if target_depth > max_depth:
                info['skipped'].append((target, 'depth'))
                continue
            pages.add(page)
            targets.append((target, target_depth))
        # likely Machine ID pages first, then other device-info names, so the request budget goes to them
        targets.sort(key=lambda t: 0 if _ID_PAGE_RE.search(t[0]) else 1 if _PRIORITY_RE.search(t[0]) else 2)
        queue.extend((t, d, doc_dir, None) for t, d in targets)
    if not info['serial']:
        info['note'] = ('no serial number / Machine ID found' if any(o.startswith('HTTP 200')
                                                                     for _p, o in info['fetched'])
                        else 'no page answered (see fetched)')
    return info


def format_explore_summary(info, limit=6000):
    """A few lines for the attribute dump, most useful first (split into parts by split_text)."""
    if not info:
        return 'WEB EXPLORE: not run'
    found = ', '.join('%s at %s' % c for c in info.get('candidates', []))
    lines = ['WEB EXPLORE (%s, start %s): %s' % (
        info.get('base') or '-', info.get('start', '-'),
        'serial / Machine ID candidates: %s' % found if found else 'note: %s' % info.get('note', ''))]
    if info.get('hits'):
        lines.append('label hits: ' + ' || '.join('%s: %s' % h for h in info['hits']))
    if info.get('fetched'):
        lines.append('fetched: ' + '; '.join('%s %s' % f for f in info['fetched']))
    if info.get('head'):
        lines.append('start page HTML: ' + info['head'])
    if info.get('skipped'):
        lines.append('not fetched: ' + '; '.join('%s (%s)' % s for s in info['skipped'][:80]))
    return '\n'.join(lines)[:limit]


def split_text(text, size=3000):
    """Pieces of at most size characters, cut at line ends where possible."""
    parts = []
    while len(text) > size:
        cut = text.rfind('\n', 0, size)
        if cut <= 0:
            cut = size
        parts.append(text[:cut])
        text = text[cut:].lstrip('\n')
    return parts + [text] if text else parts


# ---------------------------------------------------------------------------
# eSCL (AirScan): the scanner capabilities an MFP gives to any scan client
# (macOS, Android, sane-airscan) with one GET, no login. Many list the
# device's serial number (pwg:SerialNumber). Pure Python 2/3.
# ---------------------------------------------------------------------------

ESCL_PATH = '/eSCL/ScannerCapabilities'
ESCL_BASES = (('http', 80), ('https', 443))


def escl_info(ip, transport, bases=ESCL_BASES, path=ESCL_PATH):
    """
    Reads an MFP's eSCL scanner capabilities, read-only and without
    credentials: HTTP on port 80, HTTPS on 443 when port 80 doesn't answer
    or redirects there.

    Returns a dict: serial, make_model, uuid, admin_uri, version, url (where
    the capabilities came from) and note (why there is no serial number).
    """
    info = {'serial': '', 'make_model': '', 'uuid': '', 'admin_uri': '', 'version': '', 'url': '', 'note': ''}
    tried = []
    for scheme, port in bases:
        try:
            status, location, text = _http_get_any(ip, transport, scheme, port, path)
        except CATCHABLE as e:
            tried.append('%s:%d no answer: %s' % (scheme, port, _error_text(e)[:60]))
            continue
        if status != 200:
            tried.append('%s:%d HTTP %d%s' % (scheme, port, status, ' -> %s' % location[:80] if location else ''))
            if status in _REDIRECTS and location.lower().startswith('https:'):
                continue
            break  # the same request over HTTPS would answer the same
        if not re.search(r'<(?:[\w.-]+:)?ScannerCapabilities[\s>]', text):
            tried.append('%s:%d HTTP 200 without scanner capabilities: %s' % (
                scheme, port, ' '.join(text.split())[:80]))
            break
        for key, name in (('make_model', 'MakeAndModel'), ('uuid', 'UUID'), ('admin_uri', 'AdminURI'),
                          ('version', 'Version')):
            values = [v for v in _xml_texts(text, name) if v]
            info[key] = values[0] if values else ''
        raw = ([v for v in _xml_texts(text, 'SerialNumber') if v] or [''])[0]
        info.update(serial=usable_serial(raw), url='%s://%s:%d%s' % (scheme, ip, port, path))
        if not raw:
            info['note'] = 'scanner capabilities have no serial number'
        elif not info['serial']:
            info['note'] = 'placeholder serial "%s" ignored' % raw
        return info
    info['note'] = 'no eSCL scanner capabilities (%s)' % '; '.join(tried)
    return info


def format_escl_summary(info):
    """One line for the attribute dump."""
    if not info:
        return 'ESCL: not queried'
    labels = (('serial', 'SerialNumber'), ('make_model', 'MakeAndModel'), ('uuid', 'UUID'),
              ('admin_uri', 'AdminURI'), ('version', 'Version'), ('url', 'url'))
    parts = ['%s=%s' % (label, info[key]) for key, label in labels if info.get(key)]
    if info.get('note'):
        parts.append('note: %s' % info['note'])
    return 'ESCL: %s' % (', '.join(parts) if parts else 'no data')


# ---------------------------------------------------------------------------
# SLP (Service Location Protocol v2, RFC 2608) on udp/427: the service types
# a device announces and their attributes (Canon's "Multicast Discovery"
# answers SLP). Diagnostics only (dumpAttributes): shows whether a device
# lists its serial number there. Unicast requests, read-only, no
# credentials. Pure Python 2/3.
# ---------------------------------------------------------------------------

SLP_PORT = 427
SLP_SCOPE = 'DEFAULT'
_SLP_SRVTYPE_RQST, _SLP_SRVTYPE_RPLY, _SLP_ATTR_RQST, _SLP_ATTR_RPLY = 9, 10, 6, 7
_SLP_ERRORS = {1: 'language not supported', 2: 'parse error', 4: 'scope not supported',
               5: 'authentication unknown', 9: 'version not supported', 10: 'internal error',
               14: 'message not supported'}
_SLP_SERIAL_RE = re.compile(r'\(([^=()]*serial[^=()]*)=([^()]*)\)', re.I)


def _slp_string(s):
    s = _to_bytes(s)
    return struct.pack('>H', len(s)) + s


def build_slp_request(function, xid, body, lang='en'):
    """An SLPv2 message: header (version 2, no flags, no extensions) and body."""
    lang = _to_bytes(lang)
    length = 14 + len(lang) + len(body)
    return (struct.pack('>BB', 2, function) + struct.pack('>I', length)[1:] + struct.pack('>H', 0) +
            b'\x00\x00\x00' + struct.pack('>HH', xid, len(lang)) + lang + body)


def build_slp_srvtype_request(xid, scope=SLP_SCOPE):
    """SrvTypeRqst for the service types of every naming authority."""
    return build_slp_request(_SLP_SRVTYPE_RQST, xid,
                             _slp_string('') + struct.pack('>H', 0xFFFF) + _slp_string(scope))


def build_slp_attr_request(xid, url, scope=SLP_SCOPE):
    """AttrRqst for all attributes of a service URL or of every service of a type."""
    return build_slp_request(_SLP_ATTR_RQST, xid, _slp_string('') + _slp_string(url) + _slp_string(scope) +
                             _slp_string('') + _slp_string(''))


def parse_slp_reply(data, xid, function):
    """(error code, text) of an SLPv2 SrvTypeRply / AttrRply answering xid; None for anything else."""
    data = bytearray(data)
    if len(data) < 18 or data[0] != 2 or data[1] != function or (data[10] << 8 | data[11]) != xid:
        return None
    pos = 14 + (data[12] << 8 | data[13])
    if len(data) < pos + 2:
        return None
    error = data[pos] << 8 | data[pos + 1]
    if len(data) < pos + 4:
        return error, u''
    size = data[pos + 2] << 8 | data[pos + 3]
    return error, bytes(data[pos + 4:pos + 4 + size]).decode('utf-8', 'replace')


def _slp_ask(ip, transport, port, request, xid, function):
    """(error code, text), or None when nothing (or nothing valid) answered."""
    for reply in transport.udp_request(ip, port, request):
        answer = parse_slp_reply(reply, xid, function)
        if answer is not None:
            return answer
        if bytearray(reply)[:1] == bytearray(b'\x01'):
            return 9, u''  # an SLPv1 agent
    return None


def _slp_error(error):
    return 'SLP error %d (%s)' % (error, _SLP_ERRORS.get(error, 'see RFC 2608'))


def slp_info(ip, transport, port=SLP_PORT, scope=SLP_SCOPE, max_types=4):
    """
    Asks the device's SLP agent for its service types, then for the
    attributes of each type (at most max_types).

    transport must provide udp_request(ip, port, payload) -> [reply bytes].
    Returns a dict: types, attrs [(type, attribute list or error)], serial
    (the value of an attribute named like a serial number, if any) and note.
    """
    import random
    info = {'types': [], 'attrs': [], 'serial': '', 'note': ''}
    xid = random.randint(1, 0xFFF0)
    answer = _slp_ask(ip, transport, port, build_slp_srvtype_request(xid, scope), xid, _SLP_SRVTYPE_RPLY)
    if answer is None:
        info['note'] = 'no SLP answer on udp/%d' % port
        return info
    error, text = answer
    if error:
        info['note'] = '%s for the service types in scope %s' % (_slp_error(error), scope)
    info['types'] = [t.strip() for t in text.split(',') if t.strip()]
    for service_type in (info['types'] or ['service:printer'])[:max_types]:
        xid = (xid + 1) & 0xFFFF or 1
        answer = _slp_ask(ip, transport, port, build_slp_attr_request(xid, service_type, scope), xid,
                          _SLP_ATTR_RPLY)
        if answer is None:
            info['attrs'].append((service_type, 'no answer'))
            continue
        error, attrs = answer
        info['attrs'].append((service_type, _slp_error(error) if error else attrs or '(no attributes)'))
        for name, value in _SLP_SERIAL_RE.findall(attrs if not error else ''):
            if not info['serial']:
                info['serial'] = usable_serial(value)
    return info


def format_slp_summary(info, limit=3000):
    """A few lines for the attribute dump (split into parts by split_text)."""
    if not info:
        return 'SLP: not queried'
    parts = []
    if info.get('serial'):
        parts.append('serial-like attribute=%s' % info['serial'])
    if info.get('types'):
        parts.append('types=%s' % ', '.join(info['types']))
    if info.get('note'):
        parts.append('note: %s' % info['note'])
    lines = ['SLP: %s' % (', '.join(parts) if parts else 'no data')]
    lines.extend('SLP %s attributes: %s' % a for a in info.get('attrs', []))
    return '\n'.join(lines)[:limit]


class JavaTransport:
    """Java socket transport used on the probe (Jython)."""

    def __init__(self, connect_timeout_ms=1500, timeout_ms=5000):
        self.connect_timeout_ms = connect_timeout_ms
        self.timeout_ms = timeout_ms

    def _connect(self, ip, port):
        from java.net import Socket, InetSocketAddress
        s = Socket()
        s.connect(InetSocketAddress(ip, port), self.connect_timeout_ms)
        s.setSoTimeout(self.timeout_ms)
        return s

    def port_open(self, ip, port):
        try:
            s = self._connect(ip, port)
        except CATCHABLE:
            return False
        try:
            s.close()
        except CATCHABLE:
            pass
        return True

    def udp_request(self, ip, port, payload, attempts=2):
        """Sends one datagram (once more if unanswered); returns the first reply as [bytes], or []."""
        import jarray
        from java.net import DatagramSocket, DatagramPacket, InetAddress, SocketTimeoutException
        data = jarray.array([b if b < 128 else b - 256 for b in bytearray(payload)], 'b')
        sock = DatagramSocket()
        try:
            sock.setSoTimeout(self.connect_timeout_ms)
            target = InetAddress.getByName(ip)
            buf = jarray.zeros(65535, 'b')
            for _ in range(attempts):
                sock.send(DatagramPacket(data, len(data), target, port))
                packet = DatagramPacket(buf, len(buf))
                try:
                    sock.receive(packet)
                except SocketTimeoutException:
                    continue
                return [bytes(bytearray([b & 0xff for b in buf[:packet.getLength()]]))]
            return []
        finally:
            sock.close()

    def exchange(self, ip, port, tls, request):
        import jarray
        from java.lang import System
        sock = self._connect(ip, port)
        try:
            if tls:
                sock = _trust_all_socket_factory().createSocket(sock, ip, port, True)
                sock.setSoTimeout(self.timeout_ms)
                sock.startHandshake()
            out = sock.getOutputStream()
            out.write(jarray.array([b if b < 128 else b - 256 for b in bytearray(request)], 'b'))
            out.flush()
            inp = sock.getInputStream()
            buf = jarray.zeros(65536, 'b')
            deadline = System.currentTimeMillis() + self.timeout_ms
            data = bytearray()
            while True:
                n = inp.read(buf)
                if n < 0:
                    break
                # only the new bytes are converted, so large pages (web UI scripts) stay fast
                data.extend(bytearray([b & 0xff for b in buf[:n]]))
                if len(data) > _MAX_RESPONSE:
                    raise IppError('response too large')
                if http_response_complete(bytes(data)):
                    break
                if System.currentTimeMillis() > deadline:
                    raise IppError('timeout')
            return bytes(data)
        finally:
            try:
                sock.close()
            except CATCHABLE:
                pass


_SSL_FACTORY = []


def _trust_all_socket_factory():
    # Printers almost always present self-signed certificates and we only read
    # public attributes, so certificate validation is skipped for ipps://.
    if not _SSL_FACTORY:
        from javax.net.ssl import SSLContext, X509TrustManager

        class TrustAll(X509TrustManager):
            def checkClientTrusted(self, chain, auth_type):
                pass

            def checkServerTrusted(self, chain, auth_type):
                pass

            def getAcceptedIssuers(self):
                return None

        ctx = SSLContext.getInstance('TLS')
        ctx.init(None, [TrustAll()], None)
        _SSL_FACTORY.append(ctx.getSocketFactory())
    return _SSL_FACTORY[0]


# ---------------------------------------------------------------------------
# UCMDB entry point
# ---------------------------------------------------------------------------

def _param(Framework, name, default):
    try:
        v = Framework.getParameter(name)
    except CATCHABLE:
        v = None
    if v is None or ('%s' % v).strip() == '':
        return default
    return ('%s' % v).strip()


def _error_text(e):
    """Text of an exception (Jython: Java ones too) that never fails on odd encodings."""
    for fmt in (u'%s', '%s'):
        try:
            return fmt % (e,)
        except CATCHABLE:
            pass
    return e.__class__.__name__


def _query_or_note(what, query, summary, ip, transport, logger):
    """query(ip, transport) that never raises: a failure comes back as the note."""
    try:
        result = query(ip, transport)
    except CATCHABLE as e:
        logger.debugException('%s query failed for %s' % (what, ip))
        return {'serial': '', 'note': '%s query failed: %s' % (what, _error_text(e))}
    try:
        logger.debug('%s for %s: %s' % (what, ip, summary(result)))
    except CATCHABLE:
        pass
    return result


def _report_dump(Framework, logger, ip, transport, record, ipp_serial, wsd, hp_uuid_serial, ricoh=None,
                 explore=None, escl=None, slp=None):
    """dumpAttributes: every IPP attribute plus what the other sources answered, as job warnings."""
    header = 'IPP dump %s (%s) device-id serial=%s, WSD serial=%s, HP uuid serial candidate=%s, uuid MAC=%s' % (
        ip, record['make_model'] or '?', ipp_serial or '-', (wsd or {}).get('serial') or '-',
        hp_uuid_serial or '-', mac_from_uuid(record['uuid'], record) or '-')
    try:
        all_attrs = fetch_all_attributes(ip, transport, record['port'], record['scheme'], record['path'])
        chunks = format_attribute_dump(all_attrs)
    except CATCHABLE as e:
        logger.debugException('IPP attribute dump failed for %s' % ip)
        chunks = ['request for all attributes failed: %s' % _error_text(e)]
    summary = format_wsd_summary(wsd)
    if ricoh is not None:
        summary += '\n' + format_ricoh_summary(ricoh)
    if escl is not None:
        summary += '\n' + format_escl_summary(escl)
    chunks = [summary + ('\n' + chunks[0] if chunks else '')] + chunks[1:]
    for extra, fmt in ((slp, format_slp_summary), (explore, format_explore_summary)):
        if extra is not None:
            chunks.extend(split_text(fmt(extra)))  # parts of their own: they can be long
    for i, chunk in enumerate(chunks):
        Framework.reportWarning('%s [part %d/%d]\n%s' % (header, i + 1, len(chunks), chunk))


def build_oshv(record, ci_type, report_endpoint, report_mac=True):
    from appilog.common.system.types.vectors import ObjectStateHolderVector
    import modeling

    oshv = ObjectStateHolderVector()
    ip = record['ip']
    host = modeling.createHostOSH(ip, ci_type)
    vendor = record['manufacturer']
    model = record['model'] or record['make_model']
    if vendor:
        host.setStringAttribute('discovered_vendor', vendor)
    if model:
        host.setStringAttribute('discovered_model', model)
    if record['serial']:
        host.setStringAttribute('serial_number', record['serial'])
    if record['firmware']:
        host.setStringAttribute('discovered_os_version', record['firmware'])
    desc = []
    if record['make_model']:
        desc.append(record['make_model'])
    if record['name']:
        desc.append('IPP name: %s' % record['name'])
    if record['location']:
        desc.append('Location: %s' % record['location'])
    if record['uuid']:
        desc.append(record['uuid'])
    if desc:
        host.setStringAttribute('description', ' | '.join(desc))
    try:
        host.setListAttribute('node_role', ['printer'])
    except CATCHABLE:
        pass
    oshv.add(host)

    ip_osh = modeling.createIpOSH(ip)
    oshv.add(ip_osh)
    oshv.add(modeling.createLinkOSH('containment', host, ip_osh))
    mac = mac_from_uuid(record['uuid'], record) if report_mac else ''
    if mac:
        # The MAC lets UCMDB match this printer with CIs other sources (e.g.
        # NetBrain) reported. A failure here must not drop the printer itself.
        try:
            iface = modeling.createInterfaceOSH(mac, host)
            if iface is not None:
                oshv.add(iface)
        except CATCHABLE:
            import logger
            logger.debugException('Could not report interface %s for %s' % (mac, ip))
    if report_endpoint:
        oshv.add(modeling.createServiceAddressOsh(host, ip, record['port'],
                                                  modeling.SERVICEADDRESS_TYPE_TCP, record['scheme']))
    return oshv


def DiscoveryMain(Framework):
    from appilog.common.system.types.vectors import ObjectStateHolderVector
    import logger

    ip = Framework.getDestinationAttribute('ip_address')
    port = int(_param(Framework, 'ippPort', '631'))
    use_tls = _param(Framework, 'useTls', 'false').lower() == 'true'
    extra = [p.strip() for p in _param(Framework, 'extraPaths', '').split(',') if p.strip()]
    connect_ms = int(_param(Framework, 'connectTimeoutMs', '1500'))
    timeout_ms = int(_param(Framework, 'timeoutMs', '5000'))
    transport = JavaTransport(connect_ms, timeout_ms)
    ci_type = _param(Framework, 'printerCiType', 'netprinter')
    report_endpoint = _param(Framework, 'reportServiceEndpoint', 'true').lower() != 'false'
    report_mac = _param(Framework, 'reportMacFromUuid', 'true').lower() != 'false'
    dump = _param(Framework, 'dumpAttributes', 'false').lower() == 'true'
    use_hp_uuid_serial = _param(Framework, 'useHpUuidSerial', 'false').lower() == 'true'
    use_wsd = _param(Framework, 'useWsd', 'false').lower() == 'true'
    use_wsd_direct = _param(Framework, 'useWsdDirect', 'false').lower() == 'true'
    use_ricoh_web = _param(Framework, 'useRicohWeb', 'false').lower() == 'true'
    use_escl = _param(Framework, 'useEscl', 'false').lower() == 'true'

    try:
        record, _attrs, open_ports, note = probe_host(ip, transport, port, use_tls, DEFAULT_PATHS + extra)
    except CATCHABLE as e:
        logger.debugException('IPP probe failed for %s' % ip)
        Framework.reportWarning('IPP probe failed: %s' % e)
        return ObjectStateHolderVector()

    if record is None:
        logger.debug('No IPP printer at %s: %s' % (ip, note))
        # Closed port is the normal case; only surface what an operator can act on.
        if open_ports and ('auth required' in note or 'TLS required' in note or 'print server' in note):
            Framework.reportWarning('%s: %s' % (ip, note))
        return ObjectStateHolderVector()

    # Serial number sources, in order: IPP device ID, the device's WSD
    # metadata (useWsd; with useWsdDirect also when nothing answers the
    # WS-Discovery probe), a Ricoh's web pages (useRicohWeb), eSCL scanner
    # capabilities (useEscl), the HP printer-uuid (useHpUuidSerial).
    # dumpAttributes asks all of them and shows the answers, plus SLP and,
    # when none gave a serial number, the printer's web UI.
    ipp_serial = record['serial']
    wsd = None
    if dump or (use_wsd and not record['serial']):
        direct = WSD_DIRECT_ADDRESSES if (dump or use_wsd_direct) else ()
        endpoints = [record['uuid']] if record.get('uuid') else []

        def ask_wsd(i, t):
            return wsd_info(i, t, direct=direct, endpoints=endpoints)
        wsd = _query_or_note('WSD', ask_wsd, format_wsd_summary, ip, transport, logger)
        if (use_wsd and wsd.get('serial') and not record['serial']
                and (use_wsd_direct or not wsd.get('direct'))):
            record['serial'] = wsd['serial']

    ricoh = None
    if is_ricoh(record) and (dump or (use_ricoh_web and not record['serial'])):
        ricoh = _query_or_note('Ricoh web', ricoh_web_info, format_ricoh_summary, ip, transport, logger)
        if use_ricoh_web and ricoh.get('serial') and not record['serial']:
            record['serial'] = ricoh['serial']

    escl = None
    if dump or (use_escl and not record['serial']):
        escl = _query_or_note('eSCL', escl_info, format_escl_summary, ip, transport, logger)
        if use_escl and escl.get('serial') and not record['serial']:
            record['serial'] = escl['serial']

    hp_uuid_serial = ''
    if is_hp(record):
        hp_uuid_serial = serial_from_hp_uuid(record['uuid'])
        if hp_uuid_serial and not record['serial'] and use_hp_uuid_serial:
            record['serial'] = hp_uuid_serial

    slp = explore = None
    if dump:
        # Diagnostics only (they never set the serial number): does the device
        # list it over SLP, or show it in its web UI without a login?
        slp = _query_or_note('SLP', slp_info, format_slp_summary, ip, transport, logger)
        found = [s.get('serial') for s in (wsd, ricoh, escl, slp) if s] + [record['serial'], hp_uuid_serial]
        if not any(found):
            more_info = record.get('more_info', '')

            # Scripts can be large, so its requests get more time than IPP ones.
            def explore_web_ui(i, _t):
                return web_explore(i, JavaTransport(connect_ms, max(timeout_ms, 15000)), more_info_path(more_info),
                                   more_info_bases(more_info), more_starts=('/',))
            explore = _query_or_note('Web explore', explore_web_ui, format_explore_summary, ip, transport, logger)

        # Shown as job warnings so they can be read from the UI.
        # A failure here never affects the printer CI that is reported.
        try:
            _report_dump(Framework, logger, ip, transport, record, ipp_serial, wsd, hp_uuid_serial, ricoh, explore,
                         escl, slp)
        except CATCHABLE:
            logger.debugException('IPP attribute dump failed for %s' % ip)

    logger.info('IPP printer at %s: %s (sn=%s, location=%s)'
                % (ip, record['make_model'], record['serial'] or '-', record['location']))
    return build_oshv(record, ci_type, report_endpoint, report_mac)
