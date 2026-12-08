# Advanced IP Scanner

A native macOS app that finds devices and open TCP ports on a subnet.
Only scan networks you own or are allowed to test.

## Build

```bash
./build.sh
```

The app is written to `dist/Advanced IP Scanner.app`. Requires macOS 14 or later and Xcode.

## Use

1. Enter addresses: `192.168.1.0/24`, `192.168.1.1-100`, a comma-separated mix, or pick from **Network**.
2. Choose ports: **Quick**, **Common**, **1–1024 + common**, **All 65535**, or **Custom** (`22, 80, 8000-8100`).
3. Press **Scan** (⌘R). The first time, macOS may ask for Local Network access; choose **Allow**.

- **Status:** green answers ping, yellow ignores ping, red was seen before and is now missing.
- **Right-click** (or **Actions** in the sidebar):
  - **Open:** web, FTP, shared folders, screen sharing, Remote Desktop.
  - **Tools:** ping, traceroute, telnet, SSH, all-ports check.
  - **Power:** Wake-on-LAN; shut down, restart or cancel over SSH.
- **Favorites:** keep devices in their own tab and scan only those.
- **Details sidebar:** your own name, comment, link, and a MAC address if the scan found none.
- **Lists:** save as CSV, HTML or XML; load favorites from XML, addresses from a text file,
  and maker names from the IEEE `oui.csv` file.
- **Options:** scan speed and high-accuracy scanning.
- **Filter:** words, `"exact phrases"`, `-word`. Right-click the column header to hide columns.

Notes, favorites and history are saved in `~/Library/Application Support/SubnetScanner/`.

## Nmap window

Open it with the **Nmap** toolbar button (⇧⌘N), or **Tools → Scan with Nmap** on a device.
Needs Nmap: `brew install nmap`.

- Zenmap's ten scan profiles, an editable command line and a profile editor.
- Tabs: raw output, ports and hosts, topology map, host details, past scans.
- Filter hosts, list hosts by service, open and save XML, compare two scans.

Scans run in a Terminal window by default, because macOS blocks Nmap from the local network
when the app starts it. Scans that need administrator rights ask for your password there.

## Command line

There is also a command-line version:

```bash
swift run -c release subnetscan 192.168.1.0/24 22,80,443
```

## Limits

- A device is listed if it answers ping, answers a scanned port, or appears in the ARP table.
- MAC addresses depend on macOS sharing its ARP table with the app (Local Network access).
  The command-line tool usually gets none.
- Shared folders are listed only if the host lets a guest see them.
- Remote shutdown needs an SSH server on the other computer. Windows' own remote shutdown
  protocol and Radmin are not supported.
- Wake-on-LAN must be enabled on the other computer, on the same network.
- "Type" is a guess. Port checks are TCP only. No iCloud sync.

## Test

```bash
swift test
```
