import argparse
import time
from rich import print
from vt_client import submit_url, submit_file, lookup_domain, fetch_analysis
from analyzer import analyze_report

def main():
    parser = argparse.ArgumentParser(
        prog="Malicious Scanner",
        description="CLI tool to scan URLs, files, and domains for malware and phishing using VirusTotal",
        epilog="""
STEP-BY-STEP INSTALLATION:
  1. Clone the repository
     git clone https://github.com/yourusername/malicious-url-scanner.git
     cd malicious-url-scanner

  2. Install dependencies
     pip install -r requirements.txt

  3. Set VirusTotal API key
     export VT_API_KEY="YOUR_API_KEY"
     (Windows: setx VT_API_KEY "YOUR_API_KEY")

STEP-BY-STEP USAGE:
  Scan a URL:
     python scanner.py --url https://example.com

  Scan a file:
     python scanner.py --file suspicious.exe

  Scan a domain:
     python scanner.py --domain example.com

NOTES:
  • Do NOT upload sensitive or personal files
  • Free VirusTotal API has strict rate limits
  • This tool is for educational & research purposes only
""",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="Scan a URL for malware or phishing")
    group.add_argument("--file", help="Scan a file for malware")
    group.add_argument("--domain", help="Analyze a domain reputation")

    args = parser.parse_args()

    print("[cyan][*] Submitting for analysis...[/cyan]")

    if args.url:
        submission = submit_url(args.url)
        analysis_id = submission["data"]["id"]
        time.sleep(6)
        report = fetch_analysis(analysis_id)

    elif args.file:
        submission = submit_file(args.file)
        analysis_id = submission["data"]["id"]
        time.sleep(6)
        report = fetch_analysis(analysis_id)

    elif args.domain:
        report = lookup_domain(args.domain)

    result = analyze_report(report)

    print("\n[bold green]Scan Results[/bold green]")
    print(f"[+] Malicious  : {result['malicious']}")
    print(f"[+] Suspicious : {result['suspicious']}")
    print(f"[+] Harmless   : {result['harmless']}")
    print(f"[!] Risk Level : [bold red]{result['risk_level']}[/bold red]")

if __name__ == "__main__":
    main()
