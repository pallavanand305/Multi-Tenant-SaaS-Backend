"""
Pytest Configuration and Fixtures

This module provides shared fixtures and configuration for all tests.
"""

import pytest
import asyncio
import os
from typing import AsyncGenerator, Generator
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy.pool import NullPool

from main import app
from app.config import settings


# Configure pytest-asyncio
pytest_plugins = ('pytest_asyncio',)


@pytest.fixture(scope="session")
def event_loop() -> Generator:
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture(scope="function")
def client() -> TestClient:
    """Create a test client for the FastAPI application"""
    return TestClient(app)


@pytest.fixture(scope="session")
async def test_db_engine():
    """Create a test database engine.

    Uses DATABASE_URL from the environment (set by CI or .env).  In CI the
    database is 'test_db'; locally it falls back to whatever settings.DATABASE_URL
    resolves to.  We no longer attempt a fragile string-replace of the db name
    because that only worked when the default URL contained '/saas_platform'.
    """
    db_url = os.environ.get("DATABASE_URL", settings.DATABASE_URL)

    engine = create_async_engine(
        db_url,
        poolclass=NullPool,
        echo=False,
    )

    yield engine

    await engine.dispose()


@pytest.fixture(scope="function")
async def db_session(test_db_engine) -> AsyncGenerator[AsyncSession, None]:
    """Create a test database session scoped to the tenant_test schema."""
    from sqlalchemy import text

    async_session = async_sessionmaker(
        test_db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    async with async_session() as session:
        # Route all queries in this session to the tenant_test schema
        await session.execute(text("SET search_path TO tenant_test, public"))
        yield session
        await session.rollback()


@pytest.fixture(scope="function")
def mock_tenant_id() -> str:
    """Provide a mock tenant ID for testing"""
    return "tenant_test123"


@pytest.fixture(scope="function")
def mock_user_id() -> str:
    """Provide a mock user ID for testing"""
    return "user_test456"


# Hypothesis settings for property-based tests
from hypothesis import settings as hypothesis_settings

hypothesis_settings.register_profile(
    "default",
    max_examples=100,
    deadline=None,
    print_blob=True,
)

hypothesis_settings.register_profile(
    "ci",
    max_examples=1000,
    deadline=None,
)

hypothesis_settings.load_profile("default")
