"""Checks the MongoDB connection using the values in .env. Run:  python check_db.py"""
import os
from urllib.parse import urlparse

from dotenv import load_dotenv
from pymongo import MongoClient

load_dotenv()
uri = os.environ.get("MONGODB_URI", "")
db_name = os.environ.get("DB_NAME", "")
if not uri or not db_name:
    raise SystemExit("Set MONGODB_URI and DB_NAME in the .env file first.")

host = urlparse(uri).hostname
print(f"Connecting to {host} ...")
client = MongoClient(uri, serverSelectionTimeoutMS=8000)
try:
    client.admin.command("ping")
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"FAILED: {exc}\n"
                     "Check the password, the Atlas Network Access list (allow 0.0.0.0/0) "
                     "and that the database user exists.")
print("Connected.")

db = client[db_name]
names = db.list_collection_names()
print(f"Database '{db_name}' has {len(names)} collection(s).")
for name in ("users", "devices", "notifications"):
    state = f"{db[name].count_documents({})} document(s)" if name in names else "not created yet (it is created automatically)"
    print(f"  {name}: {state}")
if db_name not in client.list_database_names():
    print(f"Note: no database named '{db_name}' exists yet. If your data is in another database, "
          f"change DB_NAME. Databases found: {client.list_database_names()}")
