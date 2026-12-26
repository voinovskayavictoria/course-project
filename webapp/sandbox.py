"""
Песочница теперь работает автоматически при сканировании ZIP-архива:
реальные атаки выполняются в рамках отчёта по скану.

Отдельной страницы-симуляции больше нет — она вводила в заблуждение,
показывая «атаку», которая на самом деле не выполнялась.
"""
from fastapi import APIRouter
from fastapi.responses import RedirectResponse

router = APIRouter()


@router.get("/sandbox")
async def sandbox_page():
    return RedirectResponse(url="/", status_code=303)
