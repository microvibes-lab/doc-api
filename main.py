import os
import sys
import json
import requests
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, Security
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt, JWTError
from typing import Optional, List

load_dotenv()

if not os.getenv("JWT_SECRET") or not os.getenv("DOCUMENTS"):
    print("ERROR: Missing required environment variables. Please configure .env file.", file=sys.stderr)
    print("Required: JWT_SECRET, DOCUMENTS", file=sys.stderr)
    sys.exit(1)

app = FastAPI()
security = HTTPBearer()

JWT_SECRET = os.getenv("JWT_SECRET")
ALGORITHM = "HS256"

DOCUMENTS = json.loads(os.getenv("DOCUMENTS"))

def get_current_user(credentials: HTTPAuthorizationCredentials = Security(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM])
        username: str = payload.get("username")
        role: str = payload.get("role")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid authentication credentials")
        return {"username": username, "role": role}
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "doc-api"}

@app.get("/documents")
def get_documents(user: dict = Depends(get_current_user)):
    # sys_admin sees all documents, staff sees only public documents
    if user["role"] == "sys_admin":
        return DOCUMENTS
    return [d for d in DOCUMENTS if d["access"] == "public"]

@app.get("/documents/public")
def get_public_documents():
    return [d for d in DOCUMENTS if d["access"] == "public"]

@app.post("/documents/import")
def import_document(url: str, user: dict = Depends(get_current_user)):
    """Import a document from an external URL."""
    if user["role"] != "sys_admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    response = requests.get(url)
    return {"content": response.text, "status_code": response.status_code}
