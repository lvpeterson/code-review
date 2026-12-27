import jwt
from fastapi import Header, HTTPException


def current_user(authorization: str = Header(...)):
    try:
        return jwt.decode(authorization, options={"verify_signature": False})
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)
