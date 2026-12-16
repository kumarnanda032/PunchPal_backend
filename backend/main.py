import hmac
import os
import re
from datetime import datetime, timezone
from pathlib import Path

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

# ------------------------------------------------------------------ config
MONGODB_URI = os.environ["MONGODB_URI"]
DB_NAME = os.environ["DB_NAME"]
USERS_COLLECTION = os.getenv("USERS_COLLECTION", "users")
ALLOWED_ORIGINS = [
    o.strip().rstrip("/") for o in os.getenv("ALLOWED_ORIGINS", "*").split(",")
]
ADMIN_KEY = os.getenv("ADMIN_KEY", "")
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


@app.get("/health")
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
def _send_push(notification_id: str, title: str, body: str, to: list[str]) -> None:
    if not PUSH_ENABLED:
        return
    query = {"roll_no": {"$in": to}} if to else {}
    tokens = [d["token"] for d in devices.find(query, {"token": 1})]
    if not tokens:
        print("[push] no registered devices for this notification")
        return
    for i in range(0, len(tokens), 500):  # FCM allows 500 tokens per call
        chunk = tokens[i : i + 500]
        message = messaging.MulticastMessage(
            tokens=chunk,
            notification=messaging.Notification(title=title, body=body),
            data={"type": "notification", "id": notification_id},
            android=messaging.AndroidConfig(priority="high"),
        )
        try:
            resp = messaging.send_each_for_multicast(message)
        except Exception as exc:  # noqa: BLE001
            print(f"[push] send failed: {exc}")
            continue
        dead = [
            chunk[j]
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
