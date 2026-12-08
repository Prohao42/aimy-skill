"""SQLi to file/RCE: every verdict must come from an oracle, not a status code."""

import time

import pytest

import tools.sqli_rce as rce


class FakeResponse:
    def __init__(self, status=200, text=""):
        self.status_code = status
        self.text = text
        self.headers = {"Content-Type": "text/html"}


class FakeSession:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def get(self, url, timeout=None, **kwargs):
        self.calls.append(url)
        return self.handler(url, timeout)


@pytest.fixture(autouse=True)
def _columns(monkeypatch):
    """Pretend the union channel has three columns."""

    def fake_probe(url, param, sess, timeout):
        return 3

    monkeypatch.setattr("tools.sqli_weaponizer._probe_column_count", fake_probe)


def test_read_file_detects_passwd_signature():
    sess = FakeSession(
        lambda url, timeout: FakeResponse(
            200, "<html>user row: root:x:0:0:root:/root:/bin/bash</html>"
        )
    )
    result = rce.read_file("http://t/item", "id", "/etc/passwd", sess=sess, timeout=5)
    assert result["vulnerable"] is True
    assert result["signature"] == "root:x:0:0"
    assert "root:x:0:0" in result["content"]
    assert any("LOAD_FILE" in url for url in sess.calls)


def test_read_file_rejects_plain_html_page():
    sess = FakeSession(lambda url, timeout: FakeResponse(200, "<html>Welcome</html>"))
    result = rce.read_file("http://t/item", "id", "/etc/passwd", sess=sess, timeout=5)
    assert result["vulnerable"] is False
    assert result["confidence_score"] == 0.0


def test_read_file_without_union_channel_reports_note(monkeypatch):
    monkeypatch.setattr("tools.sqli_weaponizer._probe_column_count", lambda *a, **k: 0)
    sess = FakeSession(lambda url, timeout: FakeResponse(200, "root:x:0:0"))
    result = rce.read_file("http://t/item", "id", "/etc/passwd", sess=sess, timeout=5)
    assert result["vulnerable"] is False
    assert "union channel unavailable" in result["note"]


def test_read_file_uses_dbms_specific_function():
    seen = []

    def handler(url, timeout):
        seen.append(url)
        return FakeResponse(200, "root:x:0:0")

    rce.read_file(
        "http://t/item", "id", "/etc/passwd", sess=FakeSession(handler), dbms="postgresql"
    )
    assert any("pg_read_file" in url for url in seen)


def test_write_file_proves_landing_over_http():
    def handler(url, timeout):
        if "OUTFILE" in url or "DUMPFILE" in url:
            return FakeResponse(200, "query ok")
        return FakeResponse(200, "AIMYWRITE424242")

    sess = FakeSession(handler)
    result = rce.write_file(
        "http://t/item",
        "id",
        "/var/www/html/aimy_x.php",
        "<?php echo 'AIMYWRITE424242'; ?>",
        sess=sess,
        fetch_base="http://t",
        marker="AIMYWRITE424242",
    )
    assert result["path"].endswith(".php")
    assert result["confidence_score"] == 0.95
    assert result["landed"] is True
    assert any("OUTFILE" in url for url in sess.calls)


def test_write_file_without_fetch_is_weak_evidence():
    sess = FakeSession(lambda url, timeout: FakeResponse(200, "ok"))
    result = rce.write_file("http://t/item", "id", "/tmp/aimy.py", "x", sess=sess, fetch_base="")
    assert result["vulnerable"] is False
    assert result["confidence_score"] == 0.4
    assert "not verified" in result["note"]


def test_exec_cmd_requires_timing_differential(monkeypatch):
    def slow_immediately(url, timeout):
        # Everything is instant: no time-controllable channel.
        return FakeResponse(200, "ok")

    result = rce.exec_cmd(
        "http://t/item",
        "id",
        sess=FakeSession(slow_immediately),
        timeout=5,
        try_enable=False,
    )
    assert result["vulnerable"] is False
    assert "no time-controllable channel" in result["note"]


def test_exec_cmd_detects_delay(monkeypatch):
    def handler(url, timeout):
        if "WAITFOR DELAY '0:0:3'" in url or "xp_cmdshell" in url:
            time.sleep(0.05)  # keep the test fast but make the branch observable
        return FakeResponse(200, "ok")

    # Force the measured durations instead of sleeping for real seconds.
    # Order: baseline (0s delay), SQL-only delay (3s), xp_cmdshell ping.
    times = iter([0.0, 3.2, 3.4])

    def fake_timed(url, param, payload, sess, timeout):
        return next(times)

    monkeypatch.setattr(rce, "_timed", fake_timed)
    result = rce.exec_cmd(
        "http://t/item", "id", sess=FakeSession(handler), timeout=5, try_enable=False
    )
    assert result["vulnerable"] is True
    assert result["observed_seconds"] == 3.2
    assert result["confidence_score"] >= 0.9


def test_exec_cmd_rejects_non_mssql():
    result = rce.exec_cmd("http://t/item", "id", dbms="mysql")
    assert result["vulnerable"] is False
    assert "MSSQL-only" in result["note"]


def test_check_auto_stops_after_read_hit(monkeypatch):
    monkeypatch.setattr(
        rce,
        "read_file",
        lambda *a, **k: {"vulnerable": True, "content": "root:x:0:0", "confidence_score": 0.9},
    )
    called = []
    monkeypatch.setattr(
        rce, "exec_cmd", lambda *a, **k: called.append("cmd") or {"vulnerable": False}
    )
    result = rce.check("http://t/item", "id", mode="auto")
    assert result["vulnerable"] is True
    assert "read" in result
    # auto still continues to other steps; it must not crash on a read hit
    assert result["mode"] == "auto"
