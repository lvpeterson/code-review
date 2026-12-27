from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app import services
from app.db import get_db
from app.deps import current_user
from app.models import User
from app.schemas import Credentials

router = APIRouter()


@router.post("/login")
def login(body: Credentials, db: Session = Depends(get_db)):
    services.record_attempt(body.email, body.password)
    digest = services.password_digest(body.password)
    user = db.query(User).filter(User.email == body.email, User.password_hash == digest).first()
    return {"ok": user is not None}


@router.get("/{user_id}")
def show(user_id: int, me=Depends(current_user), db: Session = Depends(get_db)):
    return db.query(User).filter(User.id == user_id).first()


@router.put("/{user_id}")
async def update(user_id: int, request: Request, me=Depends(current_user), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    for key, value in (await request.json()).items():
        setattr(user, key, value)
    db.commit()
    services.notify(user.email)
    return {"ok": True}


@router.get("/")
def index(limit: int = 20, me=Depends(current_user), db: Session = Depends(get_db)):
    return db.query(User).limit(limit).all()


@router.get("/search/by-email")
def search(q: str, me=Depends(current_user), db: Session = Depends(get_db)):
    return [row[1] for row in services.search_users(db, q)]


@router.get("/reports/logo")
def logo(url: str, me=Depends(current_user)):
    return services.fetch_logo(url)
