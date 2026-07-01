"""
PhishShield AI – Campaign API Integration Tests
"""
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_create_campaign(client: AsyncClient, auth_headers: dict):
    """Create a new campaign and verify response fields."""
    resp = await client.post(
        "/api/v1/campaigns",
        json={
            "name": "Q1 Phishing Test",
            "description": "Authorized security awareness simulation",
            "campaign_type": "email",
        },
        headers=auth_headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "Q1 Phishing Test"
    assert data["status"] == "draft"
    assert "id" in data


@pytest.mark.asyncio
async def test_list_campaigns(client: AsyncClient, auth_headers: dict):
    """List campaigns returns an array."""
    # Create one first
    await client.post(
        "/api/v1/campaigns",
        json={"name": "List Test Campaign", "campaign_type": "email"},
        headers=auth_headers,
    )
    resp = await client.get("/api/v1/campaigns", headers=auth_headers)
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


@pytest.mark.asyncio
async def test_get_campaign_not_found(client: AsyncClient, auth_headers: dict):
    """Getting non-existent campaign returns 404."""
    resp = await client.get(
        "/api/v1/campaigns/00000000-0000-0000-0000-000000000000",
        headers=auth_headers,
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_add_targets_to_campaign(client: AsyncClient, auth_headers: dict):
    """Add targets to a campaign."""
    create = await client.post(
        "/api/v1/campaigns",
        json={"name": "Target Test", "campaign_type": "email"},
        headers=auth_headers,
    )
    campaign_id = create.json()["id"]

    resp = await client.post(
        f"/api/v1/campaigns/{campaign_id}/targets",
        json=[
            {"email": "employee1@company.com", "first_name": "Alice", "department": "Finance"},
            {"email": "employee2@company.com", "first_name": "Bob", "department": "IT"},
        ],
        headers=auth_headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["added"] == 2


@pytest.mark.asyncio
async def test_campaign_stats_empty(client: AsyncClient, auth_headers: dict):
    """Campaign stats for a new campaign returns all zeros."""
    create = await client.post(
        "/api/v1/campaigns",
        json={"name": "Stats Test", "campaign_type": "email"},
        headers=auth_headers,
    )
    campaign_id = create.json()["id"]

    resp = await client.get(
        f"/api/v1/campaigns/{campaign_id}/stats",
        headers=auth_headers,
    )
    assert resp.status_code == 200
    stats = resp.json()
    assert stats["total_targets"] == 0
    assert stats["emails_sent"] == 0


@pytest.mark.asyncio
async def test_delete_draft_campaign(client: AsyncClient, auth_headers: dict):
    """Deleting a draft campaign returns 204."""
    create = await client.post(
        "/api/v1/campaigns",
        json={"name": "Delete Me", "campaign_type": "email"},
        headers=auth_headers,
    )
    campaign_id = create.json()["id"]

    resp = await client.delete(f"/api/v1/campaigns/{campaign_id}", headers=auth_headers)
    assert resp.status_code == 204


@pytest.mark.asyncio
async def test_launch_campaign(client: AsyncClient, auth_headers: dict):
    """Launching a draft campaign changes status to active."""
    create = await client.post(
        "/api/v1/campaigns",
        json={"name": "Launch Test", "campaign_type": "email"},
        headers=auth_headers,
    )
    campaign_id = create.json()["id"]

    resp = await client.post(
        f"/api/v1/campaigns/{campaign_id}/launch",
        headers=auth_headers,
    )
    assert resp.status_code == 200
    assert "launched" in resp.json()["message"].lower()


@pytest.mark.asyncio
async def test_campaigns_require_auth(client: AsyncClient):
    """Campaign endpoints require authentication."""
    resp = await client.get("/api/v1/campaigns")
    assert resp.status_code == 401
