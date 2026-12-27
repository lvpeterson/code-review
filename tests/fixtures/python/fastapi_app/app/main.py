from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import admin, users

app = FastAPI(debug=True)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
app.include_router(users.router, prefix="/api/v1/users")

internal = FastAPI()
internal.include_router(admin.router, prefix="/admin")
app.mount("/internal", internal)
