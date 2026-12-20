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
                     where a vendor exposes its serial number); default false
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
  useRicohWeb        'true' to read a Ricoh printer's Machine ID (its serial
                     number) from the Web Image Monitor pages it shows to
                     guests, when the device ID and WSD have none (see
                     ricoh_web_info); default false. With dumpAttributes on,
                     the outcome is also shown in the dump.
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


def wsd_info(ip, transport, port=WSD_PORT):
    """
    Asks the device itself over WSD, read-only and without credentials:
    a directed WS-Discovery Probe to udp/3702 (Resolve if the answer has no
    address), then a WS-Transfer Get of its metadata over HTTP.

    transport must provide udp_request(ip, port, payload) -> [reply bytes]
    and exchange(ip, port, tls, request_bytes) -> raw HTTP response bytes.
    Returns a dict: serial, manufacturer, model, model_number, friendly_name,
    firmware, address (metadata URL) and note (why no serial was found).
    """
    info = {'serial': '', 'manufacturer': '', 'model': '', 'model_number': '',
            'friendly_name': '', 'firmware': '', 'address': '', 'note': ''}
    probe_id = _new_message_id()
    matches = []
    for reply in transport.udp_request(ip, port, build_wsd_probe(probe_id).encode('utf-8')):
        matches.extend(parse_wsd_matches(_decode_text(reply), probe_id))
    if not matches:
        info['note'] = 'no WS-Discovery answer on udp/%d' % port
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
    targets = []
    for t in (match['epr'], url):  # DPWS wants the endpoint id; a few devices want the URL
        if t and t not in targets:
            targets.append(t)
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
        if not any(meta.values()):  # e.g. a SOAP Fault sent with HTTP 200: try the next target
            fault = soap_fault(text)
            if fault is None:
                note = 'metadata response holds no device metadata'
            else:
                note = 'metadata request answered a SOAP fault' + (': %s' % fault if fault else '')
            continue
        info.update(meta)
        info['serial'] = usable_serial(meta['serial'])
        if not meta['serial']:
            info['note'] = 'device metadata has no serial number'
        elif not info['serial']:
            info['note'] = 'placeholder serial "%s" ignored' % meta['serial']
        return info
    info['note'] = note
    return info


def format_wsd_summary(wsd):
    """One line for the attribute dump."""
    if not wsd:
        return 'WSD: not queried'
    labels = (('serial', 'SerialNumber'), ('manufacturer', 'Manufacturer'), ('model', 'ModelName'),
              ('model_number', 'ModelNumber'), ('friendly_name', 'FriendlyName'),
              ('firmware', 'FirmwareVersion'), ('address', 'address'))
    parts = ['%s=%s' % (label, wsd[key]) for key, label in labels if wsd.get(key)]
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
    label is missing or what follows it doesn't look like an ID.
    """
    for i, token in enumerate(tokens):
        name, _sep, rest = token.partition(':')
        if name.strip().lower() not in labels:
            continue
        candidates = [rest.strip()] + [t.strip(' :') for t in tokens[i + 1:i + 3]]
        for value in candidates:
            if value:
                return value if _ID_VALUE_RE.match(value) else ''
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
            if serial:
                info.update(serial=serial, url=url)
                info['pages'].append((url, 'Machine ID %s' % serial))
                return info
            hint = _page_hint(tokens) or 'none; HTML: %s' % ' '.join(text.split())[:200]  # e.g. a script redirect
            info['pages'].append((url, 'HTTP 200, %s; page text: %s' % (
                'placeholder ID "%s" ignored' % value if value else 'no Machine ID', hint)))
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
        from java.io import ByteArrayOutputStream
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
            bos = ByteArrayOutputStream()
            deadline = System.currentTimeMillis() + self.timeout_ms
            data = bytearray()
            while True:
                n = inp.read(buf)
                if n < 0:
                    break
                bos.write(buf, 0, n)
                if bos.size() > _MAX_RESPONSE:
                    raise IppError('response too large')
                data = bytearray([b & 0xff for b in bos.toByteArray()])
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


def _report_dump(Framework, logger, ip, transport, record, ipp_serial, wsd, hp_uuid_serial, ricoh=None):
    """dumpAttributes: every IPP attribute plus the WSD (and Ricoh web) answers, as job warnings."""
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
    chunks = [summary + ('\n' + chunks[0] if chunks else '')] + chunks[1:]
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
    transport = JavaTransport(int(_param(Framework, 'connectTimeoutMs', '1500')),
                              int(_param(Framework, 'timeoutMs', '5000')))
    ci_type = _param(Framework, 'printerCiType', 'netprinter')
    report_endpoint = _param(Framework, 'reportServiceEndpoint', 'true').lower() != 'false'
    report_mac = _param(Framework, 'reportMacFromUuid', 'true').lower() != 'false'
    dump = _param(Framework, 'dumpAttributes', 'false').lower() == 'true'
    use_hp_uuid_serial = _param(Framework, 'useHpUuidSerial', 'false').lower() == 'true'
    use_wsd = _param(Framework, 'useWsd', 'false').lower() == 'true'
    use_ricoh_web = _param(Framework, 'useRicohWeb', 'false').lower() == 'true'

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
    # metadata (useWsd), a Ricoh's web pages (useRicohWeb), the HP
    # printer-uuid (useHpUuidSerial).
    ipp_serial = record['serial']
    wsd = None
    if dump or (use_wsd and not record['serial']):
        wsd = _query_or_note('WSD', wsd_info, format_wsd_summary, ip, transport, logger)
        if use_wsd and wsd.get('serial') and not record['serial']:
            record['serial'] = wsd['serial']

    ricoh = None
    if is_ricoh(record) and (dump or (use_ricoh_web and not record['serial'])):
        ricoh = _query_or_note('Ricoh web', ricoh_web_info, format_ricoh_summary, ip, transport, logger)
        if use_ricoh_web and ricoh.get('serial') and not record['serial']:
            record['serial'] = ricoh['serial']

    hp_uuid_serial = ''
    if is_hp(record):
        hp_uuid_serial = serial_from_hp_uuid(record['uuid'])
        if hp_uuid_serial and not record['serial'] and use_hp_uuid_serial:
            record['serial'] = hp_uuid_serial

    if dump:
        # Diagnostics only: shown as job warnings so they can be read from the UI.
        # A failure here never affects the printer CI that is reported.
        try:
            _report_dump(Framework, logger, ip, transport, record, ipp_serial, wsd, hp_uuid_serial, ricoh)
        except CATCHABLE:
            logger.debugException('IPP attribute dump failed for %s' % ip)

    logger.info('IPP printer at %s: %s (sn=%s, location=%s)'
                % (ip, record['make_model'], record['serial'] or '-', record['location']))
    return build_oshv(record, ci_type, report_endpoint, report_mac)
