from conftest import QA_PASSWORD


def test_refresh_session_survives_role_change_and_fresh_login(client):
    admin_login = client.post(
        "/api/v1/auth/login", json={"email": "admin@sam.local", "password": QA_PASSWORD}
    )
    assert admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

    created = client.post(
        "/api/v1/auth/users",
        json={"email": "role-refresh@sam.local", "password": QA_PASSWORD, "role": "analyst"},
        headers={**admin_headers, "Idempotency-Key": "qa-role-refresh-create-00001"},
    )
    assert created.status_code == 201

    first_login = client.post(
        "/api/v1/auth/login",
        json={"email": "role-refresh@sam.local", "password": QA_PASSWORD},
    )
    assert first_login.status_code == 200
    first_csrf = client.cookies.get("sam_csrf")
    assert first_csrf
    first_refresh = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": first_csrf})
    assert first_refresh.status_code == 200
    first_logout = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {first_refresh.json()['access_token']}"},
    )
    assert first_logout.status_code == 200

    second_admin_login = client.post(
        "/api/v1/auth/login", json={"email": "admin@sam.local", "password": QA_PASSWORD}
    )
    assert second_admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {second_admin_login.json()['access_token']}"}
    user_page = client.get("/api/v1/auth/users?limit=200", headers=admin_headers)
    user_id = next(
        item["id"]
        for item in user_page.json()["items"]
        if item["email"] == "role-refresh@sam.local"
    )
    changed = client.patch(
        f"/api/v1/auth/users/{user_id}/role",
        json={"role": "auditor"},
        headers={**admin_headers, "Idempotency-Key": "qa-role-refresh-change-00001"},
    )
    assert changed.status_code == 200
    admin_logout = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {second_admin_login.json()['access_token']}"},
    )
    assert admin_logout.status_code == 200

    second_login = client.post(
        "/api/v1/auth/login",
        json={"email": "role-refresh@sam.local", "password": QA_PASSWORD},
    )
    assert second_login.status_code == 200
    assert second_login.json()["user"]["role"] == "auditor"
    csrf = client.cookies.get("sam_csrf")
    assert csrf
    refreshed = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert refreshed.status_code == 200
    assert refreshed.json()["user"]["role"] == "auditor"
