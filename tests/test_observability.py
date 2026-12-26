"""Tests for core.observability helpers (#43)."""

from core.observability import MetricsRegistry, request_id_var, sanitize_request_id


def test_sanitize_request_id_accepts_safe_value():
    assert sanitize_request_id("req-123_abc.9") == "req-123_abc.9"


def test_sanitize_request_id_replaces_unsafe_or_missing():
    for bad in (None, "", "a" * 65, "bad id\nInjected", "../evil"):
        generated = sanitize_request_id(bad)
        assert len(generated) == 32
        assert generated.isalnum()


def test_metrics_registry_records_and_renders_prometheus():
    reg = MetricsRegistry()
    reg.record_decision("ALLOW", 12.5)
    reg.record_decision("block", 3.5)
    reg.record_model_error()
    reg.record_sandbox_outcome("ok")
    reg.record_spend_nano(2500)
    reg.record_spend_nano(-10)  # ignored

    snap = reg.snapshot()
    assert snap["decisions"] == {"ALLOW": 1, "BLOCK": 1}
    assert snap["model_errors"] == 1
    assert snap["sandbox_outcomes"] == {"ok": 1}
    assert snap["latency_ms_sum"] == 16.0
    assert snap["latency_ms_count"] == 2
    assert snap["spend_nano"] == 2500

    prom = reg.render_prometheus()
    assert 'agentguard_decisions_total{decision="ALLOW"} 1' in prom
    assert "agentguard_model_errors_total 1" in prom
    assert "agentguard_spend_nano_total 2500" in prom


def test_request_id_contextvar_default():
    assert request_id_var.get() == "-"
