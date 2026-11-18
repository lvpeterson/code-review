import jwt
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException

app = FastAPI()
router = APIRouter()


def get_current_user(authorization: str = Header(...)):
    try:
        return jwt.decode(authorization, "key", algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)


@router.get("/profile")
def profile(user=Depends(get_current_user)):
    return {"user": user}


app.include_router(router, prefix="/api")
