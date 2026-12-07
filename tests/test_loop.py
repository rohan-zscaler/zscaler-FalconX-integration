"""With looping enabled, the bridge waits 12 hours between cycles."""
import intelbridge as ib


def test_loop_sleeps_twelve_hours_between_cycles(monkeypatch, no_sleep):
    monkeypatch.setattr(ib, "chron", 0)
    monkeypatch.setattr(ib, "validate_category", lambda token: ({"id": "CUSTOM_01", "content": {"urls": []}}, token))
    monkeypatch.setattr(ib.IntelBridge, "pull", lambda self, falcon, deleted: [])
    monkeypatch.setattr(ib.IntelBridge, "prepare", lambda self, token, indicators: ({"urls": []}, 0, token))
    monkeypatch.setattr(ib.IntelBridge, "update",
                        lambda self, *a: ({"pushed": 0, "rejected": 0, "quota_skipped": 0}, None, []))
    assert ib.IntelBridge().etl_loop(None, "live", False, 1) == (False, 2)
    assert no_sleep[-1] == 12 * 60 * 60
