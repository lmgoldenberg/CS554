# CS554
CS554 Final Project

## Log Ingestion

Upload structured JSON asset inventories at `/logs` to detect potential CVEs, calculate a risk score, and save analysis reports to MongoDB.

### How to Start the Dev / Test Server

1. Make sure MongoDB is running locally (`mongodb://localhost:27017/`).
2. Install dependencies and start the Next.js server:
   ```sh
   npm ci
   npm run dev
   ```
3. Open [http://localhost:3000/logs](http://localhost:3000/logs) in your browser.
   - Click **Run sample inventory** to test right away, or upload a `.json` file (max 2 MB).

### How It Works

- **Upload & API (`src/app/api/logs/`)**: `POST /api/logs` validates the JSON (`{ assets: [{ hostname, os, software: [{ name, version }] }] }`), `GET /api/logs` lists saved reports, and `GET`/`DELETE /api/logs/[id]` reads or removes a report.
- **CVE Matching (`server/logs/analyze.js`)**: Compares each asset's software versions against supported CVE rules, tracks unmatched software, and computes a prioritization score (`highest CVSS * 10`).
- **Database (`server/mongodb/logs.js`)**: Enriches matches from the `posts` collection when populated and saves results to the `logs` collection (plus OpenSearch if `OPENSEARCH_URL` is set).

### Run Automated Tests

```sh
npm test
```
