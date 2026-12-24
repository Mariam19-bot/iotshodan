#!/usr/bin/env python3
import csv
import os
import shodan

# Read the key from the environment. Never hardcode it.
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY")
if not SHODAN_API_KEY:
    raise SystemExit("Set the SHODAN_API_KEY environment variable first.")

api = shodan.Shodan(SHODAN_API_KEY)

try:
    query = "port:23 country:IN"   # Telnet services indexed in India
    results = api.search(query)    # returns up to 100 results (page 1)
    print(f"Results found: {results['total']}")

    for result in results["matches"]:
        print(f"IP: {result['ip_str']}")
        print(result["data"])      # banner collected by Shodan
        print(f"Hostnames: {result.get('hostnames', [])}")
        print(f"Organization: {result.get('org', 'N/A')}")
        print(f"Port: {result.get('port', 'N/A')}")
        print(f"Vulnerabilities: {list(result.get('vulns', {}))}")
        print("-" * 50)

    with open("shodan_report.csv", "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["IP", "Port", "Organization", "Hostnames", "Vulnerabilities"])
        for result in results["matches"]:
            writer.writerow([
                result["ip_str"],
                result.get("port", "N/A"),
                result.get("org", "N/A"),
                ", ".join(result.get("hostnames", [])),
                ", ".join(result.get("vulns", {})),
            ])

    print("Report saved to shodan_report.csv")

except shodan.APIError as e:
    print(f"Shodan API error: {e}")
