# PingMe backend (FastAPI + MongoDB)

## Run locally
1. Copy `.env.example` to `.env` and fill in MONGODB_URI, DB_NAME and ADMIN_KEY.
2. Install and check the database connection:

       pip install -r requirements.txt
       python check_db.py

3. Start the server (port 8000):

       python run.py

4. Open http://localhost:8000/health and http://localhost:8000/docs

## Collections (created automatically)
- users          one document per Emp ID (created at first login, updated at every login)
- devices        one document per phone (FCM token + Emp ID)
- notifications  title, body, to (empty = everyone), read_by, created_at

## Endpoints
| Method | Path | Purpose |
|---|---|---|
| GET  | /health | server + MongoDB check |
| POST | /login | checks Emp ID + password with the Maya API, creates/updates the user, saves the device token |
| POST | /devices | refresh a phone's FCM token |
| POST | /devices/unregister | remove a phone (logout) |
| GET  | /notifications?roll_no= | a user's notifications |
| GET  | /notifications/unread-count?roll_no= | number for the bell badge |
| POST | /notifications/{id}/read?roll_no= | mark one as read |
| POST | /notifications/read-all?roll_no= | mark all as read |
| POST | /notifications | send a notification (header X-Admin-Key) and a push to the phones |
| POST | /jobs/attendance-reminders | called every 5 minutes by a scheduler (header X-Cron-Key); sends the morning/evening punch reminders. Add ?dry_run=true to only see what would be sent |

## Render
- Root Directory: backend
- Build Command: pip install -r requirements.txt
- Start Command: uvicorn main:app --host 0.0.0.0 --port $PORT
- Environment: MONGODB_URI, DB_NAME, ADMIN_KEY, ALLOWED_ORIGINS
- Secret File: serviceAccountKey.json (Firebase key, for push)
