# ThreatPulse

**Live Dashboard:** https://threat-pulse-snowy.vercel.app

A threat intelligence dashboard that ingests publicly available Indicators of Compromise (IoCs) from authorized sources (**ThreatFox** and **URLhaus**), normalizes them into a unified JSON schema, defangs active indicators for safe display, and supports filtering, pagination, indicator inspection, and CSV / STIX 2.1 exports.

## Features

- **Automated Multi-Feed Ingestion:** Pulls and normalizes IoCs from ThreatFox and URLhaus every 6 hours via GitHub Actions.
- **Safe-by-Default Defanging:** Automatically converts active URLs and domains (`hxxp://`, `[.]`) across the dashboard and hides raw active indicators behind an explicit toggle in the inspector drawer.
- **Analyst Filtering & Pagination:** Real-time search across IoCs, malware families, and tags alongside Type, Source, and Severity filters with full pagination.
- **SIEM Hunting & Threat Export:** Generates ready-to-use Splunk SPL hunting queries per indicator and exports filtered datasets to CSV or STIX 2.1 JSON bundles.

## Architecture

- **Collector (`collector/fetch_feeds.py`):** Fetches recent indicators from ThreatFox and URLhaus using `ABUSECH_AUTH_KEY`, normalizes schemas, deduplicates records by deterministic hash IDs, defangs values, and writes `public/data/indicators.json`.
- **Dashboard (`public/index.html`, `public/app.js`):** Static frontend rendering KPIs, Chart.js severity/malware breakdowns, paginated tables, and a slide-over inspector drawer.
- **Automation (`.github/workflows/update-feeds.yml`):** Scheduled GitHub Actions workflow refreshing `public/data/indicators.json` and triggering automatic Vercel deployments.

## Project Structure

```text
threat-pulse/
├── .github/
│   └── workflows/
│       └── update-feeds.yml
├── collector/
│   ├── fetch_feeds.py
│   └── requirements.txt
├── public/
│   ├── data/
│   │   └── indicators.json
│   ├── app.js
│   └── index.html
├── .gitignore
└── README.md
```

## Local Setup

1. Clone the repository and enter the project directory:

   ```bash
   git clone https://github.com/SARTHAKx07/threat-pulse.git
   cd threat-pulse
   ```

2. Create and activate a virtual environment, then install Python dependencies:

   ```bash
   python -m venv venv
   venv\Scripts\activate
   pip install -r collector/requirements.txt
   ```

3. Obtain an `Auth-Key` from [abuse.ch](https://auth.abuse.ch/) and create a `.env` file in the root directory:

   ```env
   ABUSECH_AUTH_KEY=your_key_here
   ```

4. Run the collector and start a local static server:

   ```bash
   python collector/fetch_feeds.py
   python -m http.server 8000 -d public
   ```

5. Open `http://localhost:8000` in your browser.

