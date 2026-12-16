# CS554

CS554 Final Project: CVE Tracker & Log Ingestion.

This app lets you:
1. Search CVEs on the home page (`/`).
2. Upload a `.json` software inventory on the Log Ingestion page (`/logs`) to see matching vulnerabilities and remediation steps.

## Prerequisites

- Node.js 20+
- MongoDB (running locally or via MongoDB Atlas)
- Docker Desktop (optional, for local OpenSearch; without it, the app falls back to MongoDB)

## Local Setup

1. Install dependencies:
   ```sh
   npm ci
   ```
2. Create your `.env` file:
   ```sh
   cp .env.example .env
   ```
3. Fill in `.env`:
   - Firebase config (`FIREBASE_PROJECT_ID`, `NEXT_PUBLIC_FIREBASE_*`), or run `npm run emulators` in another terminal for the local auth emulator.
   - `MONGO_URL`: leave blank for local MongoDB (`mongodb://localhost:27017/`), or set your MongoDB Atlas connection string.
   - `GUEST_SESSION_SECRET`: any random string (16+ characters) to sign guest log cookies.

## Running the App

1. Start the dev server:
   ```sh
   npm run dev
   ```
2. Open:
   - [http://localhost:3000](http://localhost:3000) to search CVEs
   - [http://localhost:3000/logs](http://localhost:3000/logs) to run the sample inventory or upload a `.json` file (max 2 MB)

## Admin Accounts

New accounts are regular users. To make the first admin, sign in to the app once with that account, then run:
```sh
npm run set-role -- someone@example.com admin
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
This changes the database set in `.env`. After that, admins can change roles on the Admin page (`/admin`). Use `user` instead of `admin` to undo it.

## OpenSearch Setup (Optional)

If `OPENSEARCH_URL` is not set, the app automatically uses MongoDB. To enable OpenSearch locally with Docker:

1. Start Docker Desktop. (On Linux/WSL2, run `sudo sysctl -w vm.max_map_count=262144` first.)
2. Start the OpenSearch container:
   ```sh
   docker compose up -d
   ```
   Wait ~15 seconds, then verify it is healthy (`"status" : "green"`):
   ```sh
   curl "http://127.0.0.1:9200/_cluster/health?pretty"
   ```
3. Add these variables to `.env`:
   ```env
   OPENSEARCH_URL=http://localhost:9200
   OPENSEARCH_LOG_INDEX=siem-log-analyses
   OPENSEARCH_CVE_INDEX=cve-posts
   GUEST_SESSION_SECRET=put-a-random-secret-here-16-chars-min
   ```
4. Restart the dev server (`npm run dev`).
5. On `/logs`, Saved Logs should show `Searching via OpenSearch`. If you already had logs or CVEs saved in MongoDB, click **Sync to OpenSearch** on `/logs` and **Sync CVEs to OpenSearch** on `/`.
6. To stop OpenSearch:
   ```sh
   docker compose down
   ```

## Deploying to Ubuntu 24.04 (Lightsail + Docker OpenSearch)

1. Run `sudo sysctl -w vm.max_map_count=262144` (and persist it in `/etc/sysctl.conf`), then run `docker compose up -d`.
2. In `.env`, set `OPENSEARCH_URL=http://localhost:9200`, `OPENSEARCH_LOG_INDEX=siem-log-analyses`, `OPENSEARCH_CVE_INDEX=cve-posts`, and a 16+ character `GUEST_SESSION_SECRET`, along with your Firebase and MongoDB credentials.
3. Run `npm run build && npm start` (behind `pm2` + Nginx for HTTPS), then sync existing records from `/logs` and `/`.

## Tests & Seed

- Run tests (uses in-memory test doubles; Docker is not required):
  ```sh
  npm test
  ```
- Seed the CVE database (fetches ~445k CVEs from NVD, which can take up to ~3 hours; pass a cap to `build_posts(cap)` in `server/seed.js` for a smaller dataset):
  ```sh
  npm run seed
  ```
