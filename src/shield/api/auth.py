import os
import time
import jwt
import logging
from typing import Optional
from fastapi import Request, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

logger = logging.getLogger("shield.audit")

JWT_SECRET = os.environ.get("SHIELD_JWT_SECRET", "super-secret-default-key")
JWT_ALGORITHM = "HS256"
SYSTEM_API_KEY = os.environ.get("SHIELD_API_KEY", "system-shadow-key")

security = HTTPBearer(auto_error=False)

def audit_log(event_type: str, user: str, details: str):
    """Lightweight audit logging"""
    logger.info(f"AUDIT | {event_type} | User: {user} | {details}")

class LoginRequest(BaseModel):
    username: str
    password: str

def create_jwt_token(username: str, role: str) -> str:
    payload = {
        "sub": username,
        "role": role,
        "exp": time.time() + 3600  # 1 hour expiration
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

async def verify_api_key(request: Request) -> str:
    """Verifies API key for System endpoints (Ingestion)"""
    api_key = request.headers.get("X-API-Key")
    if not api_key or api_key != SYSTEM_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API Key")
    return "System"

async def verify_jwt(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    """Verifies JWT for Analyst endpoints"""
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing Bearer Token")
        
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def require_role(required_role: str):
    async def role_checker(payload: dict = Depends(verify_jwt)):
        if payload.get("role") != required_role:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return payload
    return role_checker
