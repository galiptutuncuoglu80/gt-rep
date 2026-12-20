"""Run the UCMDB adapter's probe logic under plain Jython (outside UCMDB).

Useful to test the Java transport from any machine with Java:
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> [port] [--tls] [--path /extra]
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> --wsd [udp-port]
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> --ricoh-web [http-port]
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> --ricoh-explore [http-port] [--path /index.html]
The second form only asks the device's WSD metadata (default udp/3702), the
third only reads a Ricoh's Machine ID from its web pages (default HTTP 80,
then HTTPS 443; with a port given, plain HTTP on that port only), the fourth
explores the web UI from a start page (default /index.html) like the dump does.
Prints the result as JSON.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[0])))
import printer_by_ipp  # noqa: E402

args = sys.argv[1:]
use_tls = '--tls' in args
use_wsd = '--wsd' in args
use_ricoh_web = '--ricoh-web' in args
use_ricoh_explore = '--ricoh-explore' in args
extra = []
positional = []
i = 0
while i < len(args):
    if args[i] in ('--tls', '--wsd', '--ricoh-web', '--ricoh-explore'):
        pass
    elif args[i] == '--path':
        i += 1
        extra.append(args[i])
    else:
        positional.append(args[i])
    i += 1
ip = positional[0]
transport = printer_by_ipp.JavaTransport(1500, 5000)

if use_wsd:
    wsd_port = int(positional[1]) if len(positional) > 1 else printer_by_ipp.WSD_PORT
    print(json.dumps(printer_by_ipp.wsd_info(ip, transport, wsd_port)))
elif use_ricoh_web or use_ricoh_explore:
    bases = [('http', int(positional[1]))] if len(positional) > 1 else printer_by_ipp.RICOH_WEB_BASES
    if use_ricoh_web:
        print(json.dumps(printer_by_ipp.ricoh_web_info(ip, transport, bases=bases)))
    else:
        print(json.dumps(printer_by_ipp.ricoh_web_explore(
            ip, printer_by_ipp.JavaTransport(1500, 15000), extra[0] if extra else '/index.html', bases=bases)))
else:
    port = int(positional[1]) if len(positional) > 1 else 631
    record, attrs, open_ports, note = printer_by_ipp.probe_host(
        ip, transport, port, use_tls, printer_by_ipp.DEFAULT_PATHS + extra)
    print(json.dumps({'record': record, 'open_ports': open_ports, 'note': note}))
