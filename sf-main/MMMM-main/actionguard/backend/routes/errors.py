"""The one error handler: every error a client sees has the body ``{"detail": ..., "reason": ...}``.

``ActionGuardError`` (raised by services and routes) keeps its status and headers. FastAPI's own errors
(unknown routes, wrong methods, request validation) are rewritten to the same shape, keeping ``detail`` exactly
as FastAPI produced it so existing clients still parse it.
"""

from __future__ import annotations

from http import HTTPStatus
from typing import cast

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from core.errors import ActionGuardError, error_body, validation_reason

__all__ = ["install_handlers"]


async def _actionguard_error(_request: Request, exc: Exception) -> JSONResponse:
    error = cast(ActionGuardError, exc)          # registered for this type only
    return JSONResponse(error_body(error.detail), status_code=error.status, headers=error.headers or None)


async def _http_error(_request: Request, exc: Exception) -> JSONResponse:
    http = cast(StarletteHTTPException, exc)     # registered for this type only
    return JSONResponse(error_body(http.detail), status_code=http.status_code, headers=http.headers)


async def _validation_error(_request: Request, exc: Exception) -> JSONResponse:
    raw = cast(RequestValidationError, exc).errors()   # registered for this type only
    errors = [{key: value for key, value in error.items() if key != "ctx"} for error in raw]  # ctx: exceptions
    return JSONResponse(error_body(errors, validation_reason(errors)), status_code=HTTPStatus.UNPROCESSABLE_ENTITY)


def install_handlers(app: FastAPI) -> None:
    """Route every error through ``error_body``.

    Args:
        app: The application.
    """
    app.add_exception_handler(ActionGuardError, _actionguard_error)
    app.add_exception_handler(StarletteHTTPException, _http_error)
    app.add_exception_handler(RequestValidationError, _validation_error)
