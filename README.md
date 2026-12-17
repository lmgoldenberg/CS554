# CS554

CS554 Final Project: CVE Tracker & Log Ingestion.

This app lets you:
1. Search CVEs on the home page (`/`).
2. Upload a `.json` software inventory on the Log Ingestion page (`/logs`) to see matching vulnerabilities and remediation steps.

## Prerequisites

- Node.js 20+
- MongoDB (running locally or via MongoDB Atlas)
- Docker Desktop 

## Local Setup

1. Install dependencies:
   ```sh
   npm install 
   npm ci
   ```
2. Create your `.env` file:
   ```sh
   cp .env.example .env
   ```
3. Fill in `.env`:
  ```env
  Firebase config (`FIREBASE_PROJECT_ID`, `NEXT_PUBLIC_FIREBASE_*`), or run `npm run emulators` in another terminal for the local auth emulator.
  MONGO_URL=leave blank for local MongoDB (`mongodb://localhost:27017/`), or set your MongoDB Atlas connection string.
  OPENSEARCH_URL= http://localhost:9200`
  OPENSEARCH_LOG_INDEX=siem-log-analyses`
  OPENSEARCH_CVE_INDEX=cve-posts`
  GUEST_SESSION_SECRET=put-a-random-secret-here-16-chars-min`
  SEED_USER_PASSWORD=make your own password and set it here, leave blank to skip creating a seed account.
  SEED_ADMIN_PASSWORD=make your own password and set it here, leave blank to skip creating a seed user.
  NVD_API_KEY=Your NIST NVD api key if you have one, leave blank if you do not have one, but will greatly accelerate NVD api queries. 
  REDIS_URL=change this value to change the url Redis connects to, leaving it blank will default to local Redis (`redis://localhost:6379`)
  SMTP_FROM="CVE Tracker <cve.tracker.notification@gmail.com>"
  SMTP_USER=cve.tracker.notification@gmail.com
  SMTP_PASS=xqpprfeeyrcpqupn
  SMTP_HOST=smtp.gmail.com
  SMTP_PORT=587
  SMTP_SECURE=false
   ```

For the graders: we have given you the .env file in our canvas submission, you can skip 2 and 3 and just use that .env file.

## OpenSearch, Redis, and Docker

If `OPENSEARCH_URL` is not set, the app automatically uses MongoDB. To enable OpenSearch locally with Docker. This step is still required for Redis.

1. Start Docker Desktop. (On Linux/WSL2, run `sudo sysctl -w vm.max_map_count=262144` first.)
2. Start the OpenSearch and Redis container:
   ```sh
   docker compose up -d
   ```
   Wait ~15 seconds, then verify it is healthy (`"status" : "green"`):
   ```sh
   curl "http://127.0.0.1:9200/_cluster/health?pretty"
   ```
3. Add these variables to `.env` if they are not there yet:
   ```env
   OPENSEARCH_URL=http://localhost:9200
   OPENSEARCH_LOG_INDEX=siem-log-analyses
   OPENSEARCH_CVE_INDEX=cve-posts
   GUEST_SESSION_SECRET=put-a-random-secret-here-16-chars-min
   REDIS_URL=change this value to change the url Redis connects to, leaving it blank will default to local Redis (`redis://localhost:6379`)
   ```
4. Restart the dev server (`npm run dev`).
5. On `/logs`, Saved Logs should show `Searching via OpenSearch`. If you already had logs or CVEs saved in MongoDB, click **Sync to OpenSearch** on `/logs` and **Sync CVEs to OpenSearch** on `/`.
6. To stop OpenSearch and Redis:
   ```sh
   docker compose down
   ```


## Run Seed File

```sh
npm run seed
```
This adds about 6,000 CVEs from late 2021 (including Log4Shell), sample comments and a sample log. It usually takes under a minute, and it is safe to run again.

Want all 400000+ CVE's from the NVD database? Go to /server/seed.js, and replace line 4 with `console.log(await postFunctions.build_posts())`
WARNING: This will take signifigantly longer to run, approximately 3h with an NVD API key. 

It also makes two accounts you can sign in with, if their passwords are set in `.env`:

| Email | Role | Password |
|---|---|---|
| `grader-admin@example.com` | Admin | `SEED_ADMIN_PASSWORD` |
| `grader-user@example.com` | User | `SEED_USER_PASSWORD` |

## Admin Accounts

New accounts are regular users. To make the first admin, sign in to the app once with that account, then run:
```sh
npm run set-role -- someone@example.com admin
```
This changes the database set in `.env`. After that, admins can change roles on the Admin page (`/admin`). Use `user` instead of `admin` to undo it.

## Running the App

1. Start the dev server:
   ```sh
   npm run dev
   ```
2. Open:
   - [http://localhost:3000](http://localhost:3000) to search CVEs
   - [http://localhost:3000/logs](http://localhost:3000/logs) to run the sample inventory or upload a `.json` file (max 2 MB)


## Deploying to Ubuntu 24.04 (Lightsail + Docker OpenSearch)

1. Run `sudo sysctl -w vm.max_map_count=262144` (and persist it in `/etc/sysctl.conf`), then run `docker compose up -d`.
2. In `.env`, set `OPENSEARCH_URL=http://localhost:9200`, `OPENSEARCH_LOG_INDEX=siem-log-analyses`, `OPENSEARCH_CVE_INDEX=cve-posts`, and a 16+ character `GUEST_SESSION_SECRET`, along with your Firebase and MongoDB credentials.
3. Run `npm run build && npm start` (behind `pm2` + Nginx for HTTPS), then sync existing records from `/logs` and `/`.

We are also currently deployed at the following URL: `https://cs554logtracker.duckdns.org/`

## Tests & Seed

- Run tests (uses in-memory test doubles; Docker is not required):
  ```sh
  npm test
  ```