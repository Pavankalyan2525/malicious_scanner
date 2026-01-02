# Malicious URL, File & Domain Scanner (CLI)

A Python-based CLI security tool that detects malicious URLs, files, and domains using VirusTotal threat intelligence.

## Features
- URL scanning (phishing & malware)
- File scanning (executables, documents, archives)
- Domain reputation analysis
- Multi-engine detection correlation
- Risk classification (LOW / MEDIUM / HIGH)
- Step-by-step CLI help

## Tech Stack
- Python
- VirusTotal API
- Requests
- Rich (CLI formatting)

## Installation
pip install -r requirements.txt

Set API key:
export VT_API_KEY="YOUR_API_KEY"

## Usage
python scanner.py --url https://example.com  
python scanner.py --file suspicious.exe  
python scanner.py --domain example.com  

## Disclaimer
This project is for educational and research purposes only.
Do not upload sensitive or confidential data.
