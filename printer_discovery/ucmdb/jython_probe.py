"""Run the UCMDB adapter's probe logic under plain Jython (outside UCMDB).

Useful to test the Java transport from any machine with Java:
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> [port] [--tls] [--path /extra]
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> --wsd [udp-port] [--direct http-port]
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> --ricoh-web [http-port]
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> --web-explore [http-port] [--path /index.html]
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> --escl [http-port]
    java -jar jython-standalone-2.7.x.jar jython_probe.py <ip> --slp [udp-port]
--wsd only asks the device's WSD metadata (default udp/3702; with --direct,
also http://<ip>:<http-port>/wsd/mex when nothing answers there), --ricoh-web
only reads a Ricoh's Machine ID from its web pages (default HTTP 80, then
HTTPS 443; with a port given, plain HTTP on that port only), --web-explore
explores the web UI from a start page (default /index.html) and the root
page like the dump does, --escl reads the eSCL scanner capabilities and
--slp asks the SLP agent (default udp/427). Prints the result as JSON.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[0])))
import printer_by_ipp  # noqa: E402

MODES = ('--wsd', '--ricoh-web', '--web-explore', '--escl', '--slp')
args = sys.argv[1:]
use_tls = '--tls' in args
mode = ([a for a in args if a in MODES] or [''])[0]
extra = []
direct = []
positional = []
i = 0
while i < len(args):
    if args[i] == '--tls' or args[i] in MODES:
        pass
    elif args[i] == '--path':
        i += 1
        extra.append(args[i])
    elif args[i] == '--direct':
        i += 1
        direct.append(('http', int(args[i]), '/wsd/mex'))
    else:
        positional.append(args[i])
    i += 1
ip = positional[0]
transport = printer_by_ipp.JavaTransport(1500, 5000)
web_bases = [('http', int(positional[1]))] if len(positional) > 1 else None

if mode == '--wsd':
    wsd_port = int(positional[1]) if len(positional) > 1 else printer_by_ipp.WSD_PORT
    print(json.dumps(printer_by_ipp.wsd_info(ip, transport, wsd_port, direct=direct)))
elif mode == '--ricoh-web':
    print(json.dumps(printer_by_ipp.ricoh_web_info(ip, transport, bases=web_bases or printer_by_ipp.RICOH_WEB_BASES)))
elif mode == '--web-explore':
    print(json.dumps(printer_by_ipp.web_explore(
        ip, printer_by_ipp.JavaTransport(1500, 15000), extra[0] if extra else '/index.html',
        bases=web_bases or printer_by_ipp.RICOH_WEB_BASES, more_starts=('/',))))
elif mode == '--escl':
    print(json.dumps(printer_by_ipp.escl_info(ip, transport, bases=web_bases or printer_by_ipp.ESCL_BASES)))
elif mode == '--slp':
    slp_port = int(positional[1]) if len(positional) > 1 else printer_by_ipp.SLP_PORT
    print(json.dumps(printer_by_ipp.slp_info(ip, transport, slp_port)))
else:
    port = int(positional[1]) if len(positional) > 1 else 631
    record, attrs, open_ports, note = printer_by_ipp.probe_host(
        ip, transport, port, use_tls, printer_by_ipp.DEFAULT_PATHS + extra)
    print(json.dumps({'record': record, 'open_ports': open_ports, 'note': note}))
