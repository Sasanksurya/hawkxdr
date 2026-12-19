"""Root router for ``/v1``. Feature routers are included here."""

from fastapi import APIRouter

from hawkxdr.api.v1.agent_tokens.router import router as agent_tokens_router
from hawkxdr.api.v1.events.router import router as events_router
from hawkxdr.api.v1.guard.router import router as guard_router
from hawkxdr.api.v1.operator.router import router as operator_router

router = APIRouter(prefix="/v1")
router.include_router(events_router)
router.include_router(guard_router)
router.include_router(agent_tokens_router)
router.include_router(operator_router)
