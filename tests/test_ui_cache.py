"""The browser must revalidate the UI after an upgrade."""
import pytest


@pytest.mark.parametrize("path", ["/", "/invite/accept", "/app.js"])
def test_ui_files_are_revalidated(fresh_app, path):
    response = fresh_app.get(path)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["etag"]
