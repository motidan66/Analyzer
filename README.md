# Analyzer

An interactive Bash automation tool for triaging disk images and memory dumps, carving readable artifacts, and analyzing Windows memory images with Volatility.

## What It Does
1. **Input & Privilege Checks:** Verifies root execution and validates the target image/memory file before starting.
2. **Artifact & Network Carving (`bulk_extractor`):** Automatically extracts files and detects embedded network traffic (`.pcap`), reporting its path and size.
3. **Strings & GeoIP Enrichment (`strings` + `geoiplookup`):** Extracts emails, URLs, IP addresses, executables, usernames, and potential passwords into structured text files—plus maps discovered IP addresses to their countries of origin.
4. **Memory Analysis (`Volatility`):** Profiles compatible memory dumps (e.g., `WinXPSP2x86`), identifies running processes, network connections, and registry hives, and exports the results as readable HTML reports.
5. **Packaging & Audit Reporting:** Logs tool checks, elapsed time, and extracted statistics into `report_analyzer.txt`, then archives everything into `results.zip`.

## Tools & Technologies
* **Core:** Bash, Linux CLI
* **Forensics:** `bulk_extractor`, `strings`, `Volatility`
* **Enrichment & Utilities:** `geoiplookup`, `figlet`, `zip`

## Usage
```bash
sudo ./wf.sh

Enter the path to your memory/image file (e.g., memdump.mem) and confirm.

Approve Volatility analysis when prompted.

Review the generated outputs inside ./reports and ./extracted_files.<HH:MM>/, or extract the bundled results.zip.

Sample Output Files
reports/report_analyzer.txt — Summary report (start time, tool checks, elapsed time, MB processed, email features found, .pcap status)

reports/report_pslist.html — Running processes

reports/report_connscan.html — Network connections

reports/report_hivelist.html — Registry hive locations

reports/strings_ip_countries.txt — GeoIP country mapping for extracted IP addresses

results.zip — Full archived output

Project Report
See Analyzer.pdf for full walkthrough screenshots and sample reports.

Disclaimer & Scope
Intended strictly for authorized digital forensics labs, CTF challenges, and educational use.
