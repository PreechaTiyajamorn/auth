from fastapi import FastAPI

from crestview_auth.api.auth import router as auth_router
from crestview_auth.api.iam import legacy_get_router, router as iam_router
from crestview_auth.core.errors import install_error_handlers


def create_app() -> FastAPI:
    app = FastAPI(title="CrestView Auth & Identity Service", version="0.1.0")
    install_error_handlers(app)
    app.include_router(auth_router)
    app.include_router(iam_router)
    app.include_router(legacy_get_router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
