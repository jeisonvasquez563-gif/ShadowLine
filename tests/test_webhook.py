import requests

from shadowline.notify.webhook import send_webhook


class FakeResponse:
    def raise_for_status(self):
        pass


def test_send_webhook_returns_false_when_url_is_none():
    assert send_webhook(None, 1, "t", []) is False


def test_send_webhook_posts_expected_payload(monkeypatch):
    captured = {}

    def fake_post(url, json, timeout):
        captured["url"] = url
        captured["json"] = json
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr(requests, "post", fake_post)

    result = send_webhook(
        "https://hooks.example.com/hook",
        scan_id=42,
        started_at="2026-08-09T00:00:00",
        findings=[{"finding_type": "new_host"}],
        timeout=5,
    )

    assert result is True
    assert captured["url"] == "https://hooks.example.com/hook"
    assert captured["json"]["scan_id"] == 42
    assert captured["json"]["report_url"] is None
    assert captured["timeout"] == 5


def test_send_webhook_returns_false_on_request_exception(monkeypatch):
    def fake_post(url, json, timeout):
        raise requests.ConnectionError("boom")

    monkeypatch.setattr(requests, "post", fake_post)

    result = send_webhook("https://hooks.example.com/hook", 1, "t", [])
    assert result is False


def test_send_webhook_returns_false_on_http_error(monkeypatch):
    class FailingResponse:
        def raise_for_status(self):
            raise requests.HTTPError("500 error")

    monkeypatch.setattr(requests, "post", lambda url, json, timeout: FailingResponse())

    result = send_webhook("https://hooks.example.com/hook", 1, "t", [])
    assert result is False
