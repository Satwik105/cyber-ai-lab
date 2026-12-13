"""Unit tests for aisec/detect.py: each rule fires on its attack and stays quiet on normal lab traffic."""
import detect

T0 = 1_800_000_000.0


def req(i, path="/api/chat", status=200, ua="poisoned-analyst/1", bytes_read=500, method="POST", gap=1.0):
    return detect.Req(T0 + i * gap, "127.0.0.1", ua, method, path, status, bytes_read)


def rules(reqs):
    return {a["rule"] for a in detect.detect(reqs)}


def test_normal_lab_traffic_is_quiet():
    assert rules([req(i, gap=8) for i in range(300)]) == set()


def test_recon_needs_three_distinct_paths():
    two = [req(0, "/api/tags", 401, "scanner"), req(1, "/api/ps", 401, "scanner")]
    assert "AI-001" not in rules(two)
    assert "AI-001" in rules(two + [req(2, "/v1/models", 401, "scanner")])


def test_token_guessing_threshold_and_window():
    burst = [req(i, "/api/tags", 401, "go", gap=2) for i in range(20)]
    slow = [req(i, "/api/tags", 401, "go", gap=5) for i in range(20)]  # 20 over 95 s
    assert "AI-002" in rules(burst)
    assert "AI-002" not in rules(slow)


def test_model_management_always_alerts():
    assert "AI-003" in rules([req(0, "/api/delete", 403, "x", method="DELETE")])


def test_bulk_inference_only_for_unknown_clients():
    unknown = [req(i, "/api/generate", 200, "aiohttp/3", gap=10) for i in range(10)]
    known = [req(i, "/api/generate", 200, "lab-delegate/1", gap=10) for i in range(50)]
    assert "AI-004" in rules(unknown)
    assert "AI-004" not in rules(known)


def test_oversized_request():
    assert "AI-005" in rules([req(0, status=413, ua="x")])
    assert "AI-005" in rules([req(0, bytes_read=2_000_000)])


def test_new_client_fires_once():
    alerts = [a for a in detect.detect([req(i, "/api/tags", 200, "newtool", gap=600) for i in range(3)])
              if a["rule"] == "AI-006"]
    assert len(alerts) == 1


def test_encoded_management_paths_are_normalised():
    for raw in ("//api/pull", "/./api/pull", "/api/%70ull", "/api%2Fpull", "/x/../api/pull", "/API/PULL",
                "/api/%2570ull"):
        assert detect.norm_path(raw) == "/api/pull", raw


def test_blocked_request_alerts_even_if_path_unknown():
    assert "AI-007" in rules([req(0, "/weird/admin", 403, "x")])


def test_token_guessing_with_rotating_user_agents():
    slow_rotating = [req(i, "/api/tags", 401, f"ua{i // 19}", gap=4) for i in range(60)]
    assert "AI-002" not in rules(slow_rotating)
    assert "AI-008" in rules(slow_rotating)


def test_body_just_under_old_limit():
    assert "AI-005" in rules([req(0, bytes_read=999_999)])
