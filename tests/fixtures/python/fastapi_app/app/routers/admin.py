from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import User

router = APIRouter()


@router.delete("/users/{user_id}")
def delete_user(user_id: int, me=Depends(current_user), db: Session = Depends(get_db)):
    db.query(User).filter(User.id == user_id).delete()
    db.commit()
    return {"ok": True}


@router.get("/debug")
def debug_info():
    try:
        return {"ok": True}
    except Exception as exc:
        return {"error": str(exc)}
