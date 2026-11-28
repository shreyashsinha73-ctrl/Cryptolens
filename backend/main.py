import logging
import os

from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.core.security import is_production, log_auth_posture
from backend.routes import analyze, results, report, capture, live, remediation, xai

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper())
logger = logging.getLogger("cryptolens")


def _env_true(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("true", "1", "yes")


def get_allowed_origins() -> list[str]:
    """
    Comma-separated FRONTEND_ORIGINS (or legacy single FRONTEND_ORIGIN).
    Local Vite dev origins are only added outside production.
    """
    raw = os.getenv("FRONTEND_ORIGINS") or os.getenv("FRONTEND_ORIGIN") or ""
    origins = [o.strip().rstrip("/") for o in raw.split(",") if o.strip()]
    if not is_production():
        origins += ["http://localhost:5173", "http://127.0.0.1:5173"]
    if _env_true("ALLOW_ALL_ORIGINS") and not is_production():
        origins = ["*"]
    return list(dict.fromkeys(origins))


docs_enabled = _env_true("ENABLE_API_DOCS", "false" if is_production() else "true")

app = FastAPI(
    title="IPsec Protocol Analysis API",
    version="1.0.0",
    docs_url="/docs" if docs_enabled else None,
    redoc_url="/redoc" if docs_enabled else None,
    openapi_url="/openapi.json" if docs_enabled else None,
)

ALLOWED_ORIGINS = get_allowed_origins()

# No cookies are used (auth is a bearer header), so credentials stay disabled.
# This also keeps the wildcard dev mode valid per the CORS spec.
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "HEAD", "OPTIONS"],
    allow_headers=["Authorization", "X-API-Token", "Content-Type"],
    max_age=600,
)


_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for header, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(header, value)
    if not request.url.path.startswith(("/docs", "/redoc")):
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    if is_production():
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.exception_handler(Exception)
async def custom_exception_handler(request: Request, exc: Exception):
    # Log details server-side; never return stack/exception text to clients.
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"error_code": "INTERNAL_SERVER_ERROR", "message": "An internal error occurred."},
    )


app.include_router(analyze.router, prefix="/api/v1", tags=["Analysis"])
app.include_router(results.router, prefix="/api/v1", tags=["Results"])
app.include_router(report.router, prefix="/api/v1", tags=["Report"])
app.include_router(capture.router, prefix="/api/v1", tags=["Capture"])
app.include_router(live.router, tags=["Live Streaming"])
app.include_router(remediation.router, tags=["Remediation"])
app.include_router(xai.router, tags=["XAI"])


@app.on_event("startup")
def log_startup_configuration():
    from backend.services.neon_db import init_neon_tables
    init_neon_tables()
    cloud_ai = _env_true("ENABLE_CLOUD_LLM")
    provider = os.getenv("LLM_PROVIDER", "gemini" if cloud_ai else "none").strip().lower()
    fallback = os.getenv("LLM_FALLBACK_PROVIDER", "none").strip().lower()
    status_str = (
        f"ON (Provider: {provider}, Fallback: {fallback})"
        if (cloud_ai and provider != "none")
        else "OFF (Air-gapped / Deterministic Templates only)"
    )
    logger.info("CryptoLens Core initialized. Cloud AI Explainer: %s", status_str)
    logger.info("CORS allowed origins: %s", ALLOWED_ORIGINS or "(none)")
    log_auth_posture()



@app.api_route("/", methods=["GET", "HEAD"])
def root():
    body = {"status": "online", "service": "CryptoLens Core Analysis Engine", "health": "/health"}
    if docs_enabled:
        body["docs"] = "/docs"
    return body


@app.api_route("/health", methods=["GET", "HEAD"])
def health_check():
    return {"status": "healthy", "service": "CryptoLens Core Analysis Engine", "version": "1.0.0"}


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(app, host=host, port=port, proxy_headers=True)
