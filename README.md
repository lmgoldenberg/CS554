# CS554
CS554 Final Project

## Database

The app uses MongoDB with the database `final_project`.

- **Local (default):** run MongoDB on `mongodb://localhost:27017/`. `npm run dev` uses it, and `npm test` uses `final_project_test`, so tests never touch your data.
- **Live site:** `MONGO_URL` is set to the MongoDB Atlas connection string (an environment variable on Amplify). To try the live database locally, put `MONGO_URL` in `.env.production.local`, then run `npm run build` and `npm start`.

Never commit the connection string, because it contains the database password. `.env` and `.env*.local` are gitignored.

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
### Run Seed File
Warning: This file will take a while to run. It is dependent on how many CVEs you add to the DB (default is all, and ~3h maximum with an API Key).

By default, it will add/update all cves to the DB (build_posts()), if you pass a number (build_posts(2000) will add/update 2000 cves), it will add/update approximately that many CVEs to the DB. Approximately instead of precisely since CVEs are gotten in batches of 2000, so build_posts(2001) may get 4000 cves. 

```sh
npm seed
```

### Redis
Redis is required to run this app, and must be installed seperately. Please start it by running the following command* in a new terminal. It has the envionment variable REDIS_URL, when left empty it defaults to local Redis (port 6379).

*command is for Windows 11, instructions may vary for other OS, Windows 11 requires docker to run Redis, which must be installed seperately.

```sh
docker exec -it redis redis-cli
```
