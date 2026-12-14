"""Root router for ``/v1``. Feature routers are included here."""

from fastapi import APIRouter

from hawkxdr.api.v1.events.router import router as events_router

router = APIRouter(prefix="/v1")
router.include_router(events_router)
