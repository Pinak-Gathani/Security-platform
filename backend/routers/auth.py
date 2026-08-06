import jwt
import hashlib
from datetime import datetime, timedelta
from fastapi import APIRouter, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from backend.config import settings
from backend.models import UserLogin, UserCreate, UserResponse, TokenResponse, RoleEnum

router = APIRouter(prefix="/auth", tags=["Authentication"])

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

# Mock User Database
USERS_DB = {
    "admin": {
        "id": "usr-001",
        "username": "admin",
        "email": "admin@securescan.ai",
        "password_hash": hashlib.sha256("admin123".encode()).hexdigest(),
        "role": RoleEnum.ADMIN,
        "full_name": "Chief Information Security Officer",
        "created_at": "2026-01-01T00:00:00Z"
    },
    "analyst": {
        "id": "usr-002",
        "username": "analyst",
        "email": "analyst@securescan.ai",
        "password_hash": hashlib.sha256("analyst123".encode()).hexdigest(),
        "role": RoleEnum.ANALYST,
        "full_name": "Lead Security Auditor",
        "created_at": "2026-01-15T00:00:00Z"
    }
}

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def create_access_token(data: dict, expires_delta: timedelta = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt

def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        username: str = payload.get("sub")
        if username is None or username not in USERS_DB:
            raise HTTPException(status_code=401, detail="Invalid token credentials")
        return USERS_DB[username]
    except Exception:
        raise HTTPException(status_code=401, detail="Could not validate authentication token")

@router.post("/login", response_model=TokenResponse)
def login(form_data: UserLogin):
    user = USERS_DB.get(form_data.username)
    if not user or user["password_hash"] != hash_password(form_data.password):
        raise HTTPException(status_code=400, detail="Incorrect username or password")
    
    access_token = create_access_token(data={"sub": user["username"], "role": user["role"]})
    user_res = UserResponse(
        id=user["id"],
        username=user["username"],
        email=user["email"],
        role=user["role"],
        full_name=user["full_name"],
        created_at=user["created_at"]
    )
    return TokenResponse(access_token=access_token, user=user_res)

@router.post("/register", response_model=UserResponse)
def register(user_in: UserCreate):
    if user_in.username in USERS_DB:
        raise HTTPException(status_code=400, detail="Username already registered")
    
    new_user = {
        "id": f"usr-00{len(USERS_DB) + 1}",
        "username": user_in.username,
        "email": user_in.email,
        "password_hash": hash_password(user_in.password),
        "role": user_in.role,
        "full_name": user_in.full_name,
        "created_at": datetime.utcnow().isoformat() + "Z"
    }
    USERS_DB[user_in.username] = new_user
    return UserResponse(**new_user)

@router.get("/me", response_model=UserResponse)
def get_me(current_user: dict = Depends(get_current_user)):
    return UserResponse(**current_user)
