import logging
from uuid import uuid4

from app.api import api_router, public_router
from app.config import settings
from app.database import SessionLocal, engine
from app.schema_upgrade import initialize_schema
from app.utils.seeder import seed_database_if_empty
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# Initialize SQLAlchemy Tables
initialize_schema(engine)

# Populate demo data if empty
if settings.SEED_DEMO_DATA:
    with SessionLocal() as db:
        seed_database_if_empty(db)

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Defensive Cybersecurity Platform for Network Intrusion Detection & Threat Analysis",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Secure CORS Setup
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

logger = logging.getLogger(__name__)


@app.middleware("http")
async def request_identifier(request: Request, call_next):
    request.state.request_id = uuid4().hex
    response = await call_next(request)
    response.headers["X-Request-ID"] = request.state.request_id
    return response


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # A rejected value (for example infinity) may itself be impossible to encode as JSON.
    detail = [{key: error[key] for key in ("loc", "msg", "type")} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": detail})


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    request_id = request.state.request_id
    logger.exception("Request failed id=%s method=%s path=%s", request_id, request.method, request.url.path,
                     exc_info=exc)
    return JSONResponse(
        status_code=500,
        headers={"X-Request-ID": request_id},
        content={"detail": "An internal server error occurred.", "request_id": request_id},
    )

# Include API Router
app.include_router(api_router, prefix=settings.API_PREFIX)
app.include_router(public_router, prefix=settings.API_PREFIX)

@app.get("/")
def root():
    return {
        "message": f"Welcome to {settings.PROJECT_NAME} API v{settings.VERSION}",
        "docs": "/docs",
        "health": f"{settings.API_PREFIX}/health"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)
