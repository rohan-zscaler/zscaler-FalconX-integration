"""With looping enabled, the bridge waits 12 hours between cycles."""
import intelbridge as ib


def test_loop_sleeps_twelve_hours_between_cycles(monkeypatch, no_sleep):
    monkeypatch.setattr(ib, "chron", 0)
    monkeypatch.setattr(ib, "get_status", lambda token: ("ACTIVE", token))
    monkeypatch.setattr(ib, "validate_category", lambda token, create=True: ({"id": "CUSTOM_01", "content": {"urls": []}}, token))
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: (["url_a.example.com"], True))
    monkeypatch.setattr(ib, "look_up_indicators", lambda urls, token: ({"urls": list(urls)}, 0, token))
    monkeypatch.setattr(ib, "get_remaining_quota", lambda token: (None, token))
    monkeypatch.setattr(ib.IntelBridge, "sync", lambda self, token, *a: (
        {"pushed": 0, "rejected": 0, "unisolated": 0, "quota_skipped": 0}, None, [], token))
    assert ib.IntelBridge().etl_loop(None, "live", False, 1) == (False, 2)
    assert no_sleep[-1] == 12 * 60 * 60
