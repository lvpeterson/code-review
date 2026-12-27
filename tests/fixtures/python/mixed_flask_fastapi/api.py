import hashlib

from fastapi import FastAPI

api = FastAPI()


@api.get("/digest")
def digest(value: str):
    return {"digest": hashlib.md5(value.encode()).hexdigest()}
