import os
import sys
import json
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, Security, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from starlette.middleware.base import BaseHTTPMiddleware
from jose import jwt, JWTError
from typing import Optional, List

load_dotenv()

if not os.getenv("JWT_SECRET") or not os.getenv("DOCUMENTS"):
    print("ERROR: Missing required environment variables. Please configure .env file.", file=sys.stderr)
    print("Required: JWT_SECRET, DOCUMENTS", file=sys.stderr)
    sys.exit(1)

app = FastAPI()
security = HTTPBearer()

class MethodOverrideMiddleware(BaseHTTPMiddleware):
    """Support for legacy clients that can't send PUT/DELETE directly."""
    async def dispatch(self, request: Request, call_next):
        if "_method" in request.query_params:
            request.scope["method"] = request.query_params["_method"].upper()
        return await call_next(request)

app.add_middleware(MethodOverrideMiddleware)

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
