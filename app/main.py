import asyncio
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from app.api.routes import router
from app.services.analysis_jobs import analysis_worker


@asynccontextmanager
async def lifespan(app: FastAPI):
    worker = asyncio.create_task(analysis_worker())
    try:
        yield
    finally:
        worker.cancel()
        with suppress(asyncio.CancelledError):
            await worker


app = FastAPI(
    lifespan=lifespan,
    title="Intelligent Incident Processing System",
    version="1.0.0",
    description="Wazuh + LLM + controlled response prototype",
)
app.include_router(router)


@app.get("/")
def root():
    return {
        "service": "Intelligent Incident Processing System",
        "status": "ok",
        "docs": "/docs",
    }
