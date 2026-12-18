import functools
import hmac
import os
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import firebase_admin
import httpx
from bson import ObjectId
from bson.errors import InvalidId
from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from firebase_admin import credentials, messaging
from pydantic import BaseModel
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import DuplicateKeyError

load_dotenv()

# Show log lines immediately (Python otherwise holds back print() output on Render)
print = functools.partial(print, flush=True)

# ------------------------------------------------------------------ config
MONGODB_URI = os.environ["MONGODB_URI"]
DB_NAME = os.environ["DB_NAME"]
USERS_COLLECTION = os.getenv("USERS_COLLECTION", "users")
ALLOWED_ORIGINS = [
    o.strip().rstrip("/") for o in os.getenv("ALLOWED_ORIGINS", "*").split(",")
]
ADMIN_KEY = os.getenv("ADMIN_KEY", "")

# Attendance reminders (see the "attendance reminders" section at the end of this file)
CRON_KEY = os.getenv("CRON_KEY", "")
ATTENDANCE_URL = os.getenv(
    "ATTENDANCE_URL", "https://upskill.adityauniversity.in/staffattendance/api/"
)
ATTENDANCE_API_KEY = os.getenv("ATTENDANCE_API_KEY", "")
ATTENDANCE_VERIFY_SSL = os.getenv("ATTENDANCE_VERIFY_SSL", "true").lower() != "false"
MORNING_LEAD_MIN = int(os.getenv("MORNING_LEAD_MIN", "10"))    # minutes BEFORE the in time
EVENING_DELAY_MIN = int(os.getenv("EVENING_DELAY_MIN", "5"))   # minutes AFTER the out time
EVENING_WINDOW_MIN = int(os.getenv("EVENING_WINDOW_MIN", "60"))  # how long the evening reminder stays valid
JOB_WORKERS = int(os.getenv("JOB_WORKERS", "8"))
IST = ZoneInfo("Asia/Kolkata")
MAYA_LOGIN_URL = os.getenv(
    "MAYA_LOGIN_URL", "https://api.maya.adityauniversity.in/node/api/login"
)
# Roles that may not log in (comma separated). A missing role is also refused.
BLOCKED_ROLES = {
    re.sub(r"[^a-z]", "", r.lower())
    for r in os.getenv("BLOCKED_ROLES", "trainee").split(",")
    if r.strip()
}

client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=8000)
db = client[DB_NAME]
users = db[USERS_COLLECTION]
devices = db["devices"]
notifications = db["notifications"]
schedules = db["schedules"]          # each user's in/out time for today (cache)
reminder_log = db["reminder_log"]    # which reminders were already sent


def _safe_index(collection, keys, **kwargs) -> None:
    """Create an index, but never stop the server if existing data blocks it."""
    try:
        collection.create_index(keys, **kwargs)
    except Exception as exc:  # noqa: BLE001
        print(f"[db] index on {collection.name} skipped: {exc}")


_safe_index(users, [("roll_no", ASCENDING)], unique=True)
_safe_index(devices, [("token", ASCENDING)], unique=True)
_safe_index(devices, [("roll_no", ASCENDING)])
_safe_index(notifications, [("created_at", DESCENDING)])
_safe_index(schedules, [("roll_no", ASCENDING), ("date", ASCENDING)], unique=True)
_safe_index(schedules, [("fetched_at", ASCENDING)], expireAfterSeconds=3 * 24 * 3600)
_safe_index(
    reminder_log,
    [("roll_no", ASCENDING), ("date", ASCENDING), ("session", ASCENDING)],
    unique=True,
)
_safe_index(reminder_log, [("created_at", ASCENDING)], expireAfterSeconds=60 * 24 * 3600)


# ------------------------------------------------------------------ firebase
def _init_firebase() -> bool:
    """Load the Firebase service account key. Push is simply off if it is missing."""
    candidates = [
        os.getenv("FIREBASE_CREDENTIALS", ""),
        "/etc/secrets/serviceAccountKey.json",  # Render secret file
        str(Path(__file__).parent / "serviceAccountKey.json"),  # local
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            try:
                firebase_admin.initialize_app(credentials.Certificate(path))
                print(f"[push] Firebase ready ({path})")
                return True
            except Exception as exc:  # noqa: BLE001
                print(f"[push] Firebase init failed: {exc}")
                return False
    print("[push] No Firebase key found, push notifications are disabled.")
    return False


PUSH_ENABLED = _init_firebase()

app = FastAPI(title="PingMe API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.api_route("/health", methods=["GET", "HEAD"])
def health():
    client.admin.command("ping")
    return {"status": "ok"}


# ------------------------------------------------------------------ login
# There is no registration. The password is checked by the Maya login API (the same one the
# PunchPal app uses). On success the user is created in MongoDB (first login) or updated
# (later logins), and the phone's FCM token is saved in "devices". No password is stored.

_WRAP_KEYS = ("data", "user", "result", "employee", "staff", "profile", "details", "userdata")
_ID_KEYS = ("student_id", "user_id", "emp_id", "employee_id", "id", "_id")
_ROLE_KEYS = ("role", "user_role", "role_name", "usertype", "user_type")
_NAME_KEYS = ("first_name", "name", "employee_name", "emp_name", "full_name", "username", "user_name")


def _flatten(m: dict) -> dict:
    """Staff logins may wrap the profile ({"data": {...}}): merge inner maps into one."""
    out = dict(m)
    for k in _WRAP_KEYS:
        v = m.get(k)
        inner = v if isinstance(v, dict) else (
            v[0] if isinstance(v, list) and v and isinstance(v[0], dict) else None
        )
        if inner:
            for key, value in inner.items():
                out.setdefault(str(key), value)
    return out


def _first_of(m: dict, keys) -> object | None:
    for k in keys:
        v = m.get(k)
        if v is not None and str(v).strip():
            return v
    return None


def _role_text(v) -> str:
    if v is None:
        return ""
    if isinstance(v, list):
        return _role_text(v[0]) if v else ""
    if isinstance(v, dict):
        return _role_text(v.get("name") or v.get("role") or v.get("title"))
    return str(v)


def _maya_login(roll_no: str, password: str) -> dict:
    """Check the credentials with the Maya API and return a clean profile dict."""
    try:
        res = httpx.post(
            MAYA_LOGIN_URL, json={"roll_no": roll_no, "password": password}, timeout=20
        )
    except httpx.HTTPError:
        raise HTTPException(503, "The login service is not reachable. Try again in a moment.")
    try:
        body = res.json()
    except ValueError:
        body = None
    if not isinstance(body, dict) or res.status_code >= 500:
        raise HTTPException(503, "The login service is not available. Try again later.")

    data = _flatten(body)
    logged_in = any(data.get(k) is not None for k in _ID_KEYS) or _first_of(
        data, _ROLE_KEYS
    ) is not None
    if not logged_in:
        # Failures return only {"message": "..."}, e.g. "Invalid password".
        raise HTTPException(401, str(data.get("message") or "Invalid Emp ID or password."))
    if data.get("block_status") == 1:
        raise HTTPException(403, "Your account is blocked. Contact admin.")
    if data.get("drop_status") == 1:
        raise HTTPException(403, "Your account is inactive. Contact admin.")

    role = _role_text(_first_of(data, _ROLE_KEYS)).strip()
    if not role or role.lower() == "null":
        raise HTTPException(
            403, "No role is assigned to your account. Please contact the administrator."
        )
    if re.sub(r"[^a-z]", "", role.lower()) in BLOCKED_ROLES:
        raise HTTPException(403, f"Access denied. {role} accounts cannot log in.")

    return {
        "student_id": str(_first_of(data, _ID_KEYS) or roll_no),
        "roll_no": str(data.get("roll_no") or "").strip() or roll_no,
        "first_name": str(_first_of(data, _NAME_KEYS) or roll_no),
        "gender": str(data.get("gender") or ""),
        "designation": str(
            _first_of(data, ("designation", "department", "dept", "position")) or ""
        ),
        "mobile": str(_first_of(data, ("mobile", "mobile_no", "mobilenumber", "phone", "phone_no")) or ""),
        "email": str(_first_of(data, ("email", "email_id", "emailid", "mail")) or ""),
        "role": role,
        "profile_pic": str(data.get("profile_pic") or ""),
    }


class LoginIn(BaseModel):
    roll_no: str
    password: str
    fcm_token: str | None = None
    platform: str | None = None


def _public_user(doc: dict) -> dict:
    return {
        "id": str(doc["_id"]),
        "roll_no": doc["roll_no"],
        "first_name": doc.get("first_name", ""),
        "gender": doc.get("gender", ""),
        "designation": doc.get("designation", ""),
        "mobile": doc.get("mobile", ""),
        "email": doc.get("email", ""),
        "role": doc.get("role", ""),
        "profile_pic": doc.get("profile_pic", ""),
    }


@app.post("/login")
def login(body: LoginIn):
    roll_no_in = body.roll_no.strip()
    if not roll_no_in or not body.password:
        raise HTTPException(400, "Enter your Emp ID and password.")
    if len(roll_no_in) > 64 or len(body.password) > 200:
        raise HTTPException(400, "Emp ID or password is too long.")

    profile = _maya_login(roll_no_in, body.password)
    roll_no = profile["roll_no"]

    existing = users.find_one({"roll_no": roll_no}, {"blocked": 1})
    if existing and existing.get("blocked") is True:
        raise HTTPException(403, "Your account is blocked. Contact admin.")

    now = datetime.now(timezone.utc)
    fields = {k: v for k, v in profile.items() if k != "roll_no"}
    fields["last_login_at"] = now
    fields["updated_at"] = now
    update = {"$set": fields, "$setOnInsert": {"created_at": now, "blocked": False}}
    try:
        users.update_one({"roll_no": roll_no}, update, upsert=True)
    except DuplicateKeyError:  # two first logins at the same moment: the second one updates
        users.update_one({"roll_no": roll_no}, update, upsert=True)

    device_saved = False
    token = (body.fcm_token or "").strip()
    if token and len(token) <= 4096:
        devices.update_one(
            {"token": token},
            {
                "$set": {
                    "roll_no": roll_no,
                    "platform": (body.platform or "")[:20],
                    "updated_at": now,
                },
                "$setOnInsert": {"created_at": now},
            },
            upsert=True,
        )
        device_saved = True

    saved = users.find_one({"roll_no": roll_no})
    return {
        "message": "Login successful.",
        "created": existing is None,
        "device_registered": device_saved,
        "user": _public_user(saved),
    }


# ------------------------------------------------------------------ devices
class DeviceIn(BaseModel):
    roll_no: str
    token: str


class DeviceTokenIn(BaseModel):
    token: str


def _check_user(roll_no: str) -> str:
    roll_no = roll_no.strip()
    if not roll_no or not users.find_one({"roll_no": roll_no}, {"_id": 1}):
        raise HTTPException(404, "User not found.")
    return roll_no


@app.post("/devices")
def register_device(body: DeviceIn):
    """Refresh a phone's FCM token (the app calls this when the token changes)."""
    roll_no = _check_user(body.roll_no)
    token = body.token.strip()
    if not token or len(token) > 4096:
        raise HTTPException(400, "Invalid device token.")
    now = datetime.now(timezone.utc)
    devices.update_one(
        {"token": token},
        {"$set": {"roll_no": roll_no, "updated_at": now}, "$setOnInsert": {"created_at": now}},
        upsert=True,
    )
    return {"message": "Device registered."}


@app.post("/devices/unregister")
def unregister_device(body: DeviceTokenIn):
    devices.delete_one({"token": body.token.strip()})
    return {"message": "Device removed."}


# ------------------------------------------------------------------ notifications
# A notification with an empty "to" list goes to everyone; otherwise only to the
# roll numbers listed in "to". "read_by" holds the roll numbers that have read it.
def _visible(roll_no: str) -> dict:
    return {"$or": [{"to": {"$size": 0}}, {"to": roll_no}]}


class NotificationIn(BaseModel):
    title: str
    body: str
    to: list[str] = []


@app.post("/notifications", status_code=201)
def create_notification(
    payload: NotificationIn,
    background_tasks: BackgroundTasks,
    x_admin_key: str | None = Header(default=None),
):
    if (
        not ADMIN_KEY
        or not x_admin_key
        or not hmac.compare_digest(x_admin_key.encode(), ADMIN_KEY.encode())
    ):
        raise HTTPException(403, "Not allowed.")
    title = payload.title.strip()
    body = payload.body.strip()
    if not title or not body:
        raise HTTPException(400, "Title and message are required.")
    if len(title) > 120 or len(body) > 1000:
        raise HTTPException(400, "Title max 120 and message max 1000 characters.")
    doc = {
        "title": title,
        "body": body,
        "to": [r.strip() for r in payload.to if r.strip()],
        "read_by": [],
        "created_at": datetime.now(timezone.utc),
    }
    result = notifications.insert_one(doc)
    background_tasks.add_task(_send_push, str(result.inserted_id), title, body, doc["to"])
    return {
        "message": "Notification created.",
        "id": str(result.inserted_id),
        "push": PUSH_ENABLED,
    }


@app.get("/notifications")
def list_notifications(roll_no: str = Query(...), limit: int = Query(50, ge=1, le=100)):
    roll_no = _check_user(roll_no)
    items = []
    cursor = notifications.find(_visible(roll_no)).sort("created_at", -1).limit(limit)
    for d in cursor:
        items.append(
            {
                "id": str(d["_id"]),
                "title": d.get("title", ""),
                "body": d.get("body", ""),
                "created_at": d["created_at"].isoformat() + "Z",
                "read": roll_no in d.get("read_by", []),
            }
        )
    return {"items": items}


@app.get("/notifications/unread-count")
def unread_count(roll_no: str = Query(...)):
    roll_no = _check_user(roll_no)
    count = notifications.count_documents(
        {"$and": [_visible(roll_no), {"read_by": {"$ne": roll_no}}]}
    )
    return {"count": count}


@app.post("/notifications/read-all")
def read_all(roll_no: str = Query(...)):
    roll_no = _check_user(roll_no)
    result = notifications.update_many(
        {"$and": [_visible(roll_no), {"read_by": {"$ne": roll_no}}]},
        {"$addToSet": {"read_by": roll_no}},
    )
    return {"updated": result.modified_count}


@app.post("/notifications/{notification_id}/read")
def read_one(notification_id: str, roll_no: str = Query(...)):
    roll_no = _check_user(roll_no)
    try:
        oid = ObjectId(notification_id)
    except (InvalidId, TypeError):
        raise HTTPException(400, "Invalid notification id.")
    result = notifications.update_one(
        {"$and": [{"_id": oid}, _visible(roll_no)]},
        {"$addToSet": {"read_by": roll_no}},
    )
    if result.matched_count == 0:
        raise HTTPException(404, "Notification not found.")
    return {"message": "Marked as read."}


# ------------------------------------------------------------------ push (FCM)
def _unread_for(roll_no: str) -> int:
    return notifications.count_documents(
        {"$and": [_visible(roll_no), {"read_by": {"$ne": roll_no}}]}
    )


def _push_message(token: str, title: str, body: str, notification_id: str, unread: int):
    """One phone's message. `unread` is the number shown on the app icon (red badge)."""
    return messaging.Message(
        token=token,
        notification=messaging.Notification(title=title, body=body),
        data={"type": "notification", "id": notification_id, "unread": str(unread)},
        android=messaging.AndroidConfig(
            priority="high",
            notification=messaging.AndroidNotification(notification_count=unread),
        ),
        apns=messaging.APNSConfig(
            payload=messaging.APNSPayload(aps=messaging.Aps(badge=unread, sound="default"))
        ),
    )


def _send_push(notification_id: str, title: str, body: str, to: list[str]) -> None:
    if not PUSH_ENABLED:
        return
    query = {"roll_no": {"$in": to}} if to else {}
    docs = list(devices.find(query, {"token": 1, "roll_no": 1}))
    if not docs:
        print("[push] no registered devices for this notification")
        return
    unread: dict[str, int] = {}  # each user's own count for the app icon badge
    messages = []
    for d in docs:
        roll = d.get("roll_no", "")
        if roll not in unread:
            unread[roll] = max(1, _unread_for(roll))  # this notification is already stored
        messages.append(_push_message(d["token"], title, body, notification_id, unread[roll]))
    for i in range(0, len(messages), 500):  # FCM allows 500 messages per call
        chunk = messages[i : i + 500]
        try:
            resp = messaging.send_each(chunk)
        except Exception as exc:  # noqa: BLE001
            print(f"[push] send failed: {exc}")
            continue
        dead = [
            chunk[j].token
            for j, r in enumerate(resp.responses)
            if not r.success
            and isinstance(
                r.exception,
                (messaging.UnregisteredError, messaging.SenderIdMismatchError),
            )
        ]
        if dead:
            devices.delete_many({"token": {"$in": dead}})
        print(
            f"[push] sent={resp.success_count} failed={resp.failure_count} "
            f"removed={len(dead)}"
        )


# ------------------------------------------------------------------ attendance reminders
# A scheduler (cron-job.org, every 5 minutes) calls POST /jobs/attendance-reminders.
# For every user that has a registered phone:
#   morning: from (in time - 10 min) until the in time, if no morning punch is recorded
#   evening: from (out time + 5 min) for 60 minutes, if no evening punch is recorded
# The in/out times come from the staff attendance API and differ per user and per day.
# Each reminder is sent once per user, per day and session (reminder_log).
REMINDER_TITLE = "Attendance reminder"


def _key_ok(given: str | None, expected: str) -> bool:
    return bool(expected and given and hmac.compare_digest(given.encode(), expected.encode()))


def _parse_clock(text, day: date) -> datetime | None:
    """'09:30 AM' -> that time on `day` (India time)."""
    try:
        t = datetime.strptime(str(text).strip().upper(), "%I:%M %p").time()
    except ValueError:
        return None
    return datetime.combine(day, t, tzinfo=IST)


FETCH_NOTES: dict[str, str] = {}  # last problem per Emp ID (shown in dry-run reports)


def _fetch_today_row(roll_no: str, day: date) -> dict | None:
    """Today's row from the staff attendance API, or None if it can't be read."""
    try:
        res = httpx.post(
            ATTENDANCE_URL,
            json={"month": day.month, "year": day.year, "EmployeeCode": roll_no},
            headers={"X-API-KEY": ATTENDANCE_API_KEY},
            timeout=httpx.Timeout(15.0, connect=8.0),
            verify=ATTENDANCE_VERIFY_SSL,
        )
    except httpx.TimeoutException:
        FETCH_NOTES[roll_no] = "attendance API timed out"
        return None
    except httpx.HTTPError as exc:
        FETCH_NOTES[roll_no] = f"attendance API unreachable ({type(exc).__name__})"
        return None
    if res.status_code != 200:
        FETCH_NOTES[roll_no] = f"attendance API answered HTTP {res.status_code}"
        return None
    try:
        data = res.json()
    except ValueError:
        FETCH_NOTES[roll_no] = "attendance API answer is not JSON"
        return None
    if not isinstance(data, dict):
        FETCH_NOTES[roll_no] = "attendance API answer has an unexpected shape"
        return None
    want = day.strftime("%d-%m-%Y")
    for row in data.get("Attendance") or []:
        if isinstance(row, dict) and row.get("date") == want:
            FETCH_NOTES.pop(roll_no, None)
            return row
    FETCH_NOTES[roll_no] = f"no row for {want} in the attendance answer"
    return None


def _is_holiday(row: dict) -> bool:
    return (
        str(row.get("holiday", "")).strip().lower() == "yes"
        or str(row.get("full_day", "")).strip().lower() == "holiday"
    )


def _get_schedule(roll_no: str, day: date) -> dict | None:
    """The user's in/out time for the day. Fetched once a day, then read from MongoDB."""
    key = {"roll_no": roll_no, "date": day.isoformat()}
    cached = schedules.find_one(key)
    if cached:
        return cached
    row = _fetch_today_row(roll_no, day)
    if row is None:
        return None
    sched = {
        **key,
        "in_time": str(row.get("mrng_act_in_time", "")),
        "out_time": str(row.get("afternoon_act_out_time", "")),
        "holiday": _is_holiday(row),
        "fetched_at": datetime.now(timezone.utc),
    }
    schedules.update_one(key, {"$set": sched}, upsert=True)
    return sched


def _needs_reminder(row: dict, session: str) -> bool:
    """True only if nothing was punched for this session and it is not a holiday/leave."""
    if _is_holiday(row):
        return False
    status_key, record_key = (
        ("mrng", "mrng_first_record") if session == "morning"
        else ("afternoon", "afternoon_last_record")
    )
    status = str(row.get(status_key, "")).strip().lower()
    record = str(row.get(record_key, "")).strip()
    punched = record not in ("", "-")
    return (not punched) and status in ("coming soon", "absent", "")


def _reminder_text(roll_no: str, session: str, day: date) -> str:
    d = day.strftime("%d/%m/%Y")
    if session == "morning":
        return (
            f"Dear Staff ({roll_no}), you have not punched your biometric attendance "
            f"for the morning session today({d}) . ADITYA UNIVERSITY"
        )
    return (
        f"Dear Staff ({roll_no}), you have not punched your biometric attendance "
        f"for the evening session today({d}) . ADITYA UNIVERSITY, "
        f"if alredy punch ignore this message"
    )


def _claim(roll_no: str, day: date, session: str) -> bool:
    """Reserve this reminder so it is sent only once (safe if two job runs overlap)."""
    try:
        reminder_log.insert_one(
            {
                "roll_no": roll_no,
                "date": day.isoformat(),
                "session": session,
                "created_at": datetime.now(timezone.utc),
            }
        )
        return True
    except DuplicateKeyError:
        return False


def _store_notification(title: str, body: str, to: list[str]) -> str:
    result = notifications.insert_one(
        {
            "title": title,
            "body": body,
            "to": to,
            "read_by": [],
            "created_at": datetime.now(timezone.utc),
        }
    )
    return str(result.inserted_id)


def run_attendance_reminders(now: datetime | None = None, dry_run: bool = False) -> dict:
    started = datetime.now()
    now = (now or datetime.now(IST)).astimezone(IST)
    day = now.date()
    rolls = sorted({r for r in devices.distinct("roll_no") if r})

    def work(roll: str):
        info: dict = {"roll_no": roll}
        try:
            sched = _get_schedule(roll, day)
            if not sched:
                info["status"] = "no attendance data: " + FETCH_NOTES.get(roll, "unknown reason")
                return [], info
            info["in_time"] = sched.get("in_time")
            info["out_time"] = sched.get("out_time")
            if sched.get("holiday"):
                info["status"] = "holiday"
                return [], info
            in_dt = _parse_clock(sched.get("in_time"), day)
            out_dt = _parse_clock(sched.get("out_time"), day)
            due = []
            if in_dt:
                info["morning_window"] = (
                    f"{(in_dt - timedelta(minutes=MORNING_LEAD_MIN)):%H:%M} to {in_dt:%H:%M}"
                )
                if in_dt - timedelta(minutes=MORNING_LEAD_MIN) <= now < in_dt:
                    due.append("morning")
            if out_dt:
                start = out_dt + timedelta(minutes=EVENING_DELAY_MIN)
                stop = start + timedelta(minutes=EVENING_WINDOW_MIN)
                info["evening_window"] = f"{start:%H:%M} to {stop:%H:%M}"
                if start <= now < stop:
                    due.append("evening")
            if not due:
                info["status"] = "no reminder window is open now"
                return [], info
            due = [
                s for s in due
                if not reminder_log.find_one(
                    {"roll_no": roll, "date": day.isoformat(), "session": s}
                )
            ]
            if not due:
                info["status"] = "already sent today"
                return [], info
            row = _fetch_today_row(roll, day)  # fresh check: has the user punched by now?
            if row is None:
                info["status"] = "no attendance data: " + FETCH_NOTES.get(roll, "unknown reason")
                return [], info
            done = []
            for session in due:
                if not _needs_reminder(row, session):
                    info["status"] = f"{session}: already punched, on leave or not needed"
                    continue
                text = _reminder_text(roll, session, day)
                if dry_run:
                    info["status"] = f"{session}: reminder due (dry run, not sent)"
                    done.append({"roll_no": roll, "session": session, "message": text, "sent": False})
                    continue
                if _claim(roll, day, session):
                    nid = _store_notification(REMINDER_TITLE, text, [roll])
                    _send_push(nid, REMINDER_TITLE, text, [roll])
                    info["status"] = f"{session}: reminder sent"
                    done.append({"roll_no": roll, "session": session, "message": text, "sent": True})
            return done, info
        except Exception as exc:  # noqa: BLE001  one bad user must not stop the others
            print(f"[reminders] {roll}: {exc}")
            info["status"] = f"error: {exc}"
            return [], info

    with ThreadPoolExecutor(max_workers=max(1, JOB_WORKERS)) as pool:
        results = list(pool.map(work, rolls))
    reminders = [item for done, _ in results for item in done]
    seconds = round((datetime.now() - started).total_seconds(), 1)
    problems = [i for _, i in results if str(i.get("status", "")).startswith(("no attendance data", "error"))]
    print(
        f"[reminders] {now:%Y-%m-%d %H:%M} users={len(rolls)} reminders={len(reminders)} "
        f"problems={len(problems)} took={seconds}s dry_run={dry_run}"
    )
    for i in problems[:5]:
        print(f"[reminders]   {i['roll_no']}: {i['status']}")
    out = {
        "time": now.isoformat(),
        "dry_run": dry_run,
        "users_checked": len(rolls),
        "seconds": seconds,
        "reminders": reminders,
    }
    if dry_run:
        out["users"] = [i for _, i in results]
    return out


@app.post("/jobs/attendance-reminders")
def attendance_reminders_job(
    background_tasks: BackgroundTasks,
    dry_run: bool = Query(False),
    at: str | None = Query(None),
    x_cron_key: str | None = Header(default=None),
):
    if not (_key_ok(x_cron_key, CRON_KEY) or _key_ok(x_cron_key, ADMIN_KEY)):
        raise HTTPException(403, "Not allowed.")
    if not ATTENDANCE_API_KEY:
        raise HTTPException(503, "ATTENDANCE_API_KEY is not set on the server.")
    if at and not dry_run:
        raise HTTPException(400, "The 'at' test time works only with dry_run=true.")
    when = None
    if at:
        try:
            when = datetime.fromisoformat(at)
        except ValueError:
            raise HTTPException(400, "Use a time like 2026-12-17T09:21")
        if when.tzinfo is None:
            when = when.replace(tzinfo=IST)
    if dry_run:
        return run_attendance_reminders(when, dry_run=True)
    background_tasks.add_task(run_attendance_reminders, None, False)
    return {"status": "started"}
