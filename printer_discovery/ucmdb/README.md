# UCMDB adapter: Printer by IPP (UI-only deployment)

A native UCMDB discovery adapter for credential-free printer discovery. You
deploy it entirely from the **UCMDB UI**, with no login to the probe
server. The probe already ships Jython and Java, so nothing gets installed.

| File | Purpose |
|---|---|
| `printer_by_ipp.py` | the adapter script you paste into UCMDB |
| `jython_probe.py` | optional: run the same probe logic with plain Jython outside UCMDB |

**What it does:** for each triggered IP address, the probe connects to TCP 631
and sends an anonymous IPP *Get-Printer-Attributes* request. If the device
answers as a printer, the job reports:

| CI | Attributes |
|---|---|
| printer Node (CI type from `printerCiType`, default `netprinter`) | `discovered_vendor`, `discovered_model`, `serial_number`, `discovered_os_version` (firmware), `description` (make/model, IPP name, location, UUID), `node_role = printer` |
| IpAddress, linked to the Node by *containment* | |
| IpServiceEndpoint tcp/631 (`ipp` or `ipps`) | can be turned off with `reportServiceEndpoint=false` |
| Interface with the MAC address, when `printer-uuid` contains one | helps UCMDB match the printer with CIs from other sources such as NetBrain; can be turned off with `reportMacFromUuid=false` |

It never prints, changes anything or uses credentials. Hosts with nothing on 631
finish silently. Only things an operator can act on appear as job warnings
(*auth required*, *TLS required*, *likely print server*).

**Tested against:** a real CUPS 2.4 IPP server (plain and TLS) and a fake HP
printer, using Jython 2.7.4 on Java 21 with the same Java socket code the
probe uses. The UCMDB API calls (`modeling.*`, `Framework.*`) were tested
against stand-ins, **not on a real UCMDB**, so do the pilot in step 5 first.

---

## Before you start

- **Rights:** your UCMDB role needs Adapter Management and Discovery Control
  Panel rights (and Modeling Studio rights for the trigger query). If
  *Adapter Management* lets you create new resources, you have them.
- **Change approval:** this puts new code on the probe. Attach
  `printer_by_ipp.py` to the change request; it is short and commented.
- **Printer CI type:** in *Modeling → CI Type Manager*, find the CI type USS uses
  for network printers (often *Net Printer*, internal name `netprinter`).
  Note the **internal name** for the `printerCiType` parameter. If there
  isn't one, use `node`.

Menu names below are as of recent UCMDB versions. If 26.2 labels something
differently, the step is the same.

## 1. Create the script (Adapter Management)

1. **Data Flow Management → Adapter Management.**
2. In the *Resources* pane, choose **Create new resource → New Jython script**.
3. Name it `printer_by_ipp`, and create or choose a package such as
   **`PrinterDiscoveryIPP`**, so all the parts can be exported together later.
4. Paste the full contents of `printer_by_ipp.py` and **Save**.

## 2. Create the adapter

1. **Create new resource → New adapter → Discovery adapter**, named
   `Printer_by_IPP`, in the same package.
2. **Adapter Definition** tab:
   - **Input CI Type:** `IpAddress` (`ip_address`)
   - **Required Protocols:** *none* (this is what makes it credential-free)
   - **Triggered CI data:** add `ip_address` = `${SOURCE.name}`
   - **Discovered CITs:** your printer CI type (e.g. `netprinter`),
     `ip_address`, `containment`, `ip_service_endpoint`, `interface`, `composition`
   - **Used Scripts:** `printer_by_ipp.py`
   - **Global Configuration Files:** none needed
3. **Adapter Parameters.** All are optional; add any you want to change:

   | Parameter | Default | Meaning |
   |---|---|---|
   | `printerCiType` | `netprinter` | CI type for the printer node (from *Before you start*) |
   | `ippPort` | `631` | IPP port |
   | `useTls` | `false` | `true` also tries `ipps://` on 631 and 443 |
   | `extraPaths` | *(empty)* | comma-separated extra IPP paths, e.g. `/printers/Finance` |
   | `connectTimeoutMs` | `1500` | TCP connect timeout |
   | `timeoutMs` | `5000` | per-request timeout |
   | `reportServiceEndpoint` | `true` | `false` reports no tcp/631 endpoint CI |
   | `reportMacFromUuid` | `true` | `false` skips the Interface CI with the MAC address taken from `printer-uuid` (see below) |
   | `dumpAttributes` | `false` | `true` also asks each printer for **all** its IPP attributes and shows them as job warnings (diagnostics, see below) |
   | `useHpUuidSerial` | `false` | `true` takes the serial number from an HP `printer-uuid` when the device ID has none (see below) |
   | `useWsd` | `false` | `true` asks the printer's own WSD metadata for its serial number when the device ID has none (see below) |
   | `useWsdDirect` | `false` | with `useWsd`, `true` also asks the WSD metadata address Canon devices use (`http://<ip>:80/wsd/mex`) when nothing answers the WS-Discovery probe (see below) |
   | `useRicohWeb` | `false` | `true` reads a Ricoh printer's Machine ID (serial number) from the web pages it shows to guests, when the device ID and WSD have none (see below) |
   | `useEscl` | `false` | `true` reads the serial number from an MFP's eSCL (AirScan) scanner capabilities when the sources above have none (see below) |

4. **Adapter Configuration** tab: during the pilot, set **Create communication
   logs** to *Always* (or *On failure*), so you can see each run from the UI.
5. **Save.**

## 3. Create the trigger query (Modeling Studio)

Create a query, e.g. `ip_for_printer_by_ipp`, with an **IpAddress** node.
Narrow it down so you don't trigger every IP in the CMDB:
- IPs in the printer/office VLAN subnets (condition on IP address or
  `ip_probename`/probe range), or
- IPs linked to Nodes NetBrain or the nmap job already marked as printers,
  to enrich them, or
- IPs whose Node has no discovered OS, i.e. unknown devices.

## 4. Create the job (Discovery Control Panel)

1. **Data Flow Management → Discovery Control Panel**, *Discovery Modules/Jobs*.
2. Create a module, e.g. **Printer Discovery**, and in it a **new job** from the
   `Printer_by_IPP` adapter.
3. **Trigger Queries:** add `ip_for_printer_by_ipp`. Leave it empty for the pilot
   (step 5).
4. **Scheduler:** e.g. daily or weekly outside office hours.

## 5. Pilot on a few known printers

1. In the job's **Details**, use the option to **add trigger CIs manually** and
   add 3–5 IP addresses of printers you know (mixed vendors if possible),
   plus one non-printer IP.
2. **Activate** the job and watch **Discovery Progress**.
3. Check the results:
   - **Discovered CIs / Results:** each printer should give one Node, one IP,
     a containment link and one endpoint.
   - **Communication log / probe log:** lines like
     `IPP printer at 10.x.x.x: <model> (sn=..., location=...)`.
   - **Warnings:** expect none for the printers, and none for the non-printer
     IP (closed port finishes silently).
4. Open a printer CI in **IT Universe** and check vendor, model, serial and
   description, and that it **merged with the existing NetBrain CI** for that
   IP instead of creating a duplicate.

If the job fails with an error naming an attribute or CI type, the USS class
model differs. Change `printerCiType`, or tell me the error text and I'll
adjust the script.

## 6. Roll out

- Add the trigger query, set the schedule, and switch communication logs back
  to *Never* or *On failure*.
- To move this to another UCMDB (e.g. test → prod), use **Administration →
  Package Manager → Export** on the `PrinterDiscoveryIPP` package and deploy
  that zip on the target. UCMDB builds the package in the right format for
  your version.

## Finding serial numbers (diagnostics)

The job takes the serial number from the `SN:` field of the printer's IEEE 1284
device ID. Many vendors leave it out, so `serial_number` can stay empty.
In the pilot, the Canon and Ricoh models didn't expose it anywhere in IPP. Four other
credential-free sources are built in, all off by default, plus a diagnostics
mode to check them first. When several sources have a value, the order is:
device ID, then WSD, then the Ricoh web pages, then eSCL, then the HP UUID.

**`dumpAttributes=true`**: after a printer is found, the job sends a second
IPP request for *all* attributes and reports them as job **warnings**, which
you can read in Discovery Control Panel without probe access. Capability and
media lists are left out. Attributes whose name suggests a serial number
(`serial`, `sn`, `device-id`, `uuid`) come first. Each warning starts with
`IPP dump <ip> (<model>) device-id serial=..., WSD serial=..., HP uuid serial candidate=...`.
The first part also has a `WSD: ...` line with what the printer's WSD metadata
says (see `useWsd`; the dump also asks the address in `useWsdDirect` when
nothing answers the probe), even when `useWsd` is off. For Ricoh printers it
also has a `RICOH WEB: ...` line (see `useRicohWeb`), and for every printer an
`ESCL: ...` line (see `useEscl`). Then come an `SLP:` part and, for printers
that no source gave a serial number, `WEB EXPLORE` parts (both below). Long
dumps are split into `[part n/m]` warnings. The dump never changes the CI that
is reported, and if a request fails you only get a warning saying so.

- **`SLP:`** what the printer's *Service Location Protocol* agent (UDP 427)
  announces: its service types and their attributes, and a `serial-like
  attribute` if one is named like a serial number. Canon's *Multicast
  Discovery* setting answers SLP. Unicast, read-only, no credentials; scope
  `DEFAULT`. This only shows in the dump and never sets the serial number.
- **`WEB EXPLORE`** what the printer's own web UI shows without a login. The
  job reads the page IPP `printer-more-info` points at (e.g. `/index.html` on
  a Ricoh M 320F, `/airprint.html` on a Canon D1600) and the root page `/`,
  then, breadth first, the pages, scripts and status/info data they reference
  (at most 14 requests, two links deep, one language per page,
  machine/serial pages first). It lists serial number / Machine ID candidates,
  where a *Machine ID* / *Serial number* label appears, what each request
  returned and what it left alone. It only sends GET requests to the printer
  itself and never requests form targets, images, styles, script libraries or
  anything whose name suggests a change (reset, save, set, print, job...).
  Where the device itself sends a browser to its login form (e.g. a Canon's
  Remote UI), it reads that form page and stops there: it never sends the
  form or logs in.

Use it only on a handful of printers per vendor (add their IPs as manual
trigger CIs), then turn it off again: it produces several warnings per
printer.

**`useHpUuidSerial=true`**: HP printers commonly build `printer-uuid` from the
serial number as ASCII hex, followed by the MAC address. For example,
`urn:uuid:564e4333-4a31-3036-3838-a0b3cc010203` decodes to `VNC3J10688`. With
this parameter on, an HP printer whose device ID has no serial gets the
decoded value. Only 10-character values with both letters and digits are
accepted, and only for HP. **Before switching it on, compare the
`HP uuid serial candidate` in a few dumps with the serial number on the
devices' labels.** A wrong serial number is worse than none, because UCMDB
may use it to match CIs.

**`useWsd=true`**: most office printers support *Web Services on Devices*
(WSD), which Windows uses to find and install them. The job sends the printer
a WS-Discovery *Probe* on **UDP 3702**. The printer answers with the address
of its metadata service, and the job then asks that service for the device
metadata with a WS-Transfer *Get* over HTTP. The metadata includes
`SerialNumber`, along with manufacturer, model, friendly name and firmware.
Like IPP, this is read-only and needs no credentials. Notes:

- Only printers whose device ID has no serial number are asked. Empty or
  placeholder values (`N/A`, `000000`...) are ignored.
- The probe needs to reach UDP 3702 on the printer, plus the HTTP port the
  printer names in its answer, which differs by vendor. If a firewall blocks
  them, the dump says `no WS-Discovery answer on udp/3702`. The printer is
  still reported, just without a serial number.
- A printer that doesn't answer adds up to two `connectTimeoutMs` waits to
  its run.
- **`useWsdDirect=true`** (with `useWsd=true`): some printers serve their WSD
  metadata over HTTP but don't answer the probe, e.g. a Canon whose
  *Multicast Discovery* is turned off. For those, the job sends the same Get
  straight to `http://<ip>:80/wsd/mex`, the address Canon devices named in
  their answers, with the IPP `printer-uuid` and then the URL as target. The
  dump always does this and shows it as `asked directly (no WS-Discovery
  answer)`; only with this parameter on does the serial number found there
  go into the CI. A Canon D1600 (firmware 11.03) that doesn't answer the
  probe gave the same serial number here and in eSCL (below). Two Canon
  imageFORCE 1440P printers (no scanner, Main Controller 02.02) that don't
  answer the probe had a serial number only here: the device ID and eSCL
  gave none.

Check the `WSD:` lines with `dumpAttributes=true` on a few printers per
vendor first, and compare `SerialNumber` with the device labels. Some devices
put a MAC address or another ID there.

**`useEscl=true`**: multifunction printers that support AirScan / Mopria scan
(*eSCL*) describe their scanner to any scan client (macOS, Android, Linux)
with one GET of `/eSCL/ScannerCapabilities`, no login. Many include the
device's serial number (`pwg:SerialNumber`). The job reads it over HTTP on
port 80, or HTTPS on 443 when port 80 doesn't answer or redirects there, for
printers the sources above gave no serial number. Printers without a scanner,
or older ones without eSCL, answer 404 (the `ESCL:` dump line says so) and
are reported without a serial number. Compare a few `ESCL:` lines with the
device labels before switching it on.

**`useRicohWeb=true`**: Ricoh's built-in web interface, *Web Image Monitor*,
shows the serial number as **Machine ID** under *Status/Information → Device
Info*, and on some models on the counter page. These pages sit under the
interface's guest path and normally need no login. For printers whose IPP
manufacturer is Ricoh, the job reads them with plain HTTP GET requests:

- `/web/guest/en/websys/status/configuration.cgi` (Device Info)
- `/web/guest/en/websys/status/getUnificationCounter.cgi` (counter)
- `/web/guest/en/websys/webArch/topPage.cgi` (top page)
- `/machinei.asp?Lang=en-us` (the *Machine Information* tab of the smaller
  models' own UI, e.g. the M 320F, which answers 404 for the pages above)

It stops at the first page that shows a Machine ID (in the page text, or set
by a script on the page as `machineID = "..."`). It uses HTTP on port 80,
and HTTPS on 443 when port 80 doesn't answer or redirects there. It sends the
`cookieOnOffChecker=on` cookie that the interface sets in browsers, and nothing
else. Notes:

- Only Ricoh printers are asked, and only when neither the device ID nor WSD
  gave a serial number.
- If an administrator has closed guest access, the pages redirect to a login
  form. The dump shows it (`HTTP 302 -> .../authForm.cgi`), and the printer is
  reported without a serial number. The job never logs in.
- With `dumpAttributes=true`, the `RICOH WEB:` line shows what each page
  returned, including a short piece of its text when there is no Machine ID,
  so the page list can be adjusted for other firmware.
- Smaller models (e.g. the **M 320F**) don't have the classic pages (HTTP
  404) and have their own web UI, which their IPP `printer-more-info` points
  at (`http://<ip>/index.html`, which leads to `index.asp`, `main.asp` and its
  Status / Counter / Machine Information tabs). When none of the pages above
  shows a Machine ID, the dump's `WEB EXPLORE` parts (see *dumpAttributes*)
  show where that UI keeps it; once they do for another model, that page can
  be added to the list above.

## MAC address from printer-uuid

Some printers build their IPP `printer-uuid` from their MAC address, and the
job reports that MAC as an Interface CI of the printer:

- **Time-based (version 1) UUIDs** end with the MAC. For example, Canon
  imageFORCE models use a fixed `6d4ff0ce-6b11-11d8-8020-` followed by the
  MAC. Their `6C:F2:D8` prefix is registered to CANON INC.
- **HP UUIDs that encode the serial number** end with the MAC as well (e.g.
  `…-1458d040ca52`, where `14:58:D0` is registered to Hewlett Packard).

Values that aren't a real, globally assigned MAC are rejected. This covers
Ricoh's time-based UUIDs (random node, multicast or locally administered
bit set) and name-based or random UUIDs (versions 3 and 4, e.g. Canon
imageFORCE 4145 / C3126). Those printers just get no Interface CI.

If the Interface CI can't be created, the printer is still reported. Set
`reportMacFromUuid=false` to turn this off. Before relying on it, check one or
two MACs against NetBrain or the switch ARP/MAC table.

## Warnings you may see

| Warning | Meaning / action |
|---|---|
| `auth required` | printer requires login even to read attributes; use another method for it |
| `TLS required` | set `useTls=true` |
| `likely print server` | CUPS or another print server; add its queue paths to `extraPaths` |
| `IPP probe failed: ...` | unexpected error; check the communication log and send it to me |

## Testing outside UCMDB (optional)

On any machine with Java (no UCMDB needed):

```bash
java -jar jython-standalone-2.7.4.jar jython_probe.py 10.1.2.3 [631] [--tls] [--path /extra]
java -jar jython-standalone-2.7.4.jar jython_probe.py 10.1.2.3 --wsd     # WSD metadata only
java -jar jython-standalone-2.7.4.jar jython_probe.py 10.1.2.3 --wsd 3702 --direct 80   # also /wsd/mex directly
java -jar jython-standalone-2.7.4.jar jython_probe.py 10.1.2.3 --ricoh-web   # Ricoh Machine ID only
java -jar jython-standalone-2.7.4.jar jython_probe.py 10.1.2.3 --escl        # eSCL scanner capabilities
java -jar jython-standalone-2.7.4.jar jython_probe.py 10.1.2.3 --slp         # SLP types and attributes
java -jar jython-standalone-2.7.4.jar jython_probe.py 10.1.2.3 --web-explore --path /airprint.html
```

The repo's tests (`python -m unittest discover -s printer_discovery/tests -t .`)
check that the adapter's results match the Python and PowerShell scanners.
Set `JYTHON_JAR=/path/to/jython-standalone-2.7.x.jar` to also test the
Java-socket transport.
