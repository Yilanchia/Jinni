"""Container factory: no automatic demo seeding; host checks remain in the app."""

import os

from fastapi import FastAPI

from jinni.web.workbench import create_app as workbench_app


def create_app() -> FastAPI:
    return workbench_app(os.environ.get("JINNI_DATA_DIR", "/data"))
