"""
PhishShield AI – Authentication Tests
"""
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_register_user(client: AsyncClient):
    """Test user registration creates a new account."""
    resp = await client.post("/api/v1/auth/register", json={
        "email": "newuser@example.com",
        "username": "newuser",
        "password": "SecurePass123!",
        "full_name": "New User",
    })
    assert resp.status_code == 201
    data = resp.json()
    assert "id" in data
    assert data["email"] == "newuser@example.com"


@pytest.mark.asyncio
async def test_register_duplicate_email(client: AsyncClient):
    """Test that duplicate email registration returns 409."""
    payload = {"email": "dup@example.com", "username": "dup1", "password": "Pass123!"}
    await client.post("/api/v1/auth/register", json=payload)
    resp = await client.post("/api/v1/auth/register", json={**payload, "username": "dup2"})
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_login_success(client: AsyncClient):
    """Test successful login returns JWT tokens."""
    await client.post("/api/v1/auth/register", json={
        "email": "logintest@example.com",
        "username": "logintest",
        "password": "LoginPass123!",
    })
    resp = await client.post(
        "/api/v1/auth/login",
        data={"username": "logintest", "password": "LoginPass123!"},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"


@pytest.mark.asyncio
async def test_login_wrong_password(client: AsyncClient):
    """Test login with wrong password returns 401."""
    await client.post("/api/v1/auth/register", json={
        "email": "wrongpw@example.com",
        "username": "wrongpwuser",
        "password": "CorrectPass123!",
    })
    resp = await client.post(
        "/api/v1/auth/login",
        data={"username": "wrongpwuser", "password": "WrongPass!"},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_get_me(client: AsyncClient, auth_headers: dict):
    """Test authenticated user can retrieve their profile."""
    resp = await client.get("/api/v1/users/me", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "email" in data
    assert "username" in data


@pytest.mark.asyncio
async def test_refresh_token(client: AsyncClient):
    """Test refresh token generates a new access token."""
    await client.post("/api/v1/auth/register", json={
        "email": "refresh@example.com",
        "username": "refreshuser",
        "password": "RefreshPass123!",
    })
    login = await client.post(
        "/api/v1/auth/login",
        data={"username": "refreshuser", "password": "RefreshPass123!"},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    refresh_token = login.json()["refresh_token"]
    resp = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


@pytest.mark.asyncio
async def test_unauthorized_access(client: AsyncClient):
    """Test that protected endpoints require authentication."""
    resp = await client.get("/api/v1/users/me")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_health_check(client: AsyncClient):
    """Test health check endpoint returns 200."""
    resp = await client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
