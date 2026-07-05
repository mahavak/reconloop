"""Tests for reconloop — config parsing, target parsing, checker, diff logic."""

import json
import os
import tempfile
from pathlib import Path
import pytest

from reconloop.config import load_config, parse_target_arg, DEFAULT_CONFIG
from reconloop.core import check_findings, diff_target, progress_hash


class TestConfig:
    def test_default_config(self):
        config = load_config(None)
        assert config["targets"] == {}
        assert config["settings"]["max_iterations"] == 10

    def test_missing_file(self):
        with pytest.raises(FileNotFoundError):
            load_config("/nonexistent/path.yaml")

    def test_parse_target_plain(self):
        domain, ip = parse_target_arg("example.com")
        assert domain == "example.com"
        assert ip is None

    def test_parse_target_with_ip(self):
        domain, ip = parse_target_arg("example.com:1.2.3.4")
        assert domain == "example.com"
        assert ip == "1.2.3.4"


class TestChecker:
    def test_empty_findings_fail(self):
        state = {"findings": {}}
        passed, issues = check_findings(state)
        assert not passed
        assert len(issues) > 0

    def test_complete_findings_pass(self):
        state = {
            "findings": {
                "dns_records": {"dns_records": {"A": ["1.2.3.4"]}},
                "subdomains": {"subdomains": ["example.com"]},
                "http_headers": {"live_hosts": [{"host": "example.com", "status": "200"}]},
                "ssl_info": {"cert_days_remaining": 90},
                "port_scan": {"open_ports": [{"port": "443/tcp", "state": "open", "service": "https"}]},
                "services": {"services": [{"port": "443/tcp", "service": "https", "version": "nginx"}]},
                "tech_fingerprint": {"technologies": [{"name": "nginx"}]},
                "directory_enum": {"directories": []},
                "nuclei_scan": {"nuclei_findings": []},
            }
        }
        passed, issues = check_findings(state)
        assert passed
        assert issues == []

    def test_expired_ssl_fail(self):
        state = {
            "findings": {
                "dns_records": {"dns_records": {"A": ["1.2.3.4"]}},
                "subdomains": {"subdomains": ["example.com"]},
                "http_headers": {"live_hosts": [{"host": "example.com"}]},
                "ssl_info": {"cert_days_remaining": -5},
                "port_scan": {"open_ports": [{"port": "443/tcp"}]},
                "services": {"services": [{"port": "443/tcp", "service": "https"}]},
                "tech_fingerprint": {"technologies": [{"name": "nginx"}]},
                "directory_enum": {"directories": []},
                "nuclei_scan": {"nuclei_findings": []},
            }
        }
        passed, issues = check_findings(state)
        assert not passed
        assert any("EXPIRED" in i for i in issues)

    def test_complete_with_new_phases_pass(self):
        state = {
            "findings": {
                "dns_records": {"dns_records": {"A": ["1.2.3.4"]}},
                "subdomains": {"subdomains": ["example.com"]},
                "http_headers": {"live_hosts": [{"host": "example.com", "status": "200"}]},
                "ssl_info": {"cert_days_remaining": 90},
                "port_scan": {"open_ports": [{"port": "443/tcp", "state": "open", "service": "https"}]},
                "services": {"services": [{"port": "443/tcp", "service": "https", "version": "nginx"}]},
                "tech_fingerprint": {"technologies": [{"name": "nginx", "value": "1.24", "source": "header"}]},
                "directory_enum": {"directories": [{"path": "robots.txt", "status": "200"}]},
                "nuclei_scan": {"nuclei_findings": []},
            }
        }
        passed, issues = check_findings(state)
        assert passed
        assert issues == []

    def test_nuclei_error_fail(self):
        state = {
            "findings": {
                "dns_records": {"dns_records": {"A": ["1.2.3.4"]}},
                "subdomains": {"subdomains": ["example.com"]},
                "http_headers": {"live_hosts": [{"host": "example.com"}]},
                "ssl_info": {"cert_days_remaining": 90},
                "port_scan": {"open_ports": [{"port": "443/tcp"}]},
                "services": {"services": [{"port": "443/tcp", "service": "https"}]},
                "tech_fingerprint": {"technologies": [{"name": "nginx"}]},
                "directory_enum": {"directories": []},
                "nuclei_scan": {"error": "nuclei not found"},
            }
        }
        passed, issues = check_findings(state)
        assert not passed
        assert any("nuclei:" in i for i in issues)

    def test_no_tech_detected_fail(self):
        state = {
            "findings": {
                "dns_records": {"dns_records": {"A": ["1.2.3.4"]}},
                "subdomains": {"subdomains": ["example.com"]},
                "http_headers": {"live_hosts": [{"host": "example.com"}]},
                "ssl_info": {"cert_days_remaining": 90},
                "port_scan": {"open_ports": [{"port": "443/tcp"}]},
                "services": {"services": [{"port": "443/tcp", "service": "https"}]},
                "tech_fingerprint": {"technologies": []},
                "directory_enum": {"directories": []},
                "nuclei_scan": {"nuclei_findings": []},
            }
        }
        passed, issues = check_findings(state)
        assert not passed
        assert any("tech_fingerprint" in i for i in issues)

    def test_ssl_error_fail(self):
        state = {
            "findings": {
                "dns_records": {"dns_records": {"A": ["1.2.3.4"]}},
                "subdomains": {"subdomains": ["example.com"]},
                "http_headers": {"live_hosts": [{"host": "example.com"}]},
                "ssl_info": {"error": "connection refused"},
                "port_scan": {"open_ports": [{"port": "80/tcp"}]},
                "services": {"services": [{"port": "80/tcp", "service": "http"}]},
                "tech_fingerprint": {"technologies": [{"name": "nginx"}]},
                "directory_enum": {"directories": []},
                "nuclei_scan": {"nuclei_findings": []},
            }
        }
        passed, issues = check_findings(state)
        assert not passed
        assert any("ssl:" in i for i in issues)


class TestDiff:
    def test_no_previous_state(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            changes = diff_target(tmpdir, "example.com")
            assert len(changes) == 1
            assert changes[0]["type"] == "NEW"

    def test_first_run_no_prev_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create state.json but no .prev
            target_dir = Path(tmpdir) / "example.com"
            target_dir.mkdir(parents=True)
            state = {"findings": {"port_scan": {"open_ports": []}}}
            with open(target_dir / "state.json", "w") as f:
                json.dump(state, f)
            changes = diff_target(tmpdir, "example.com")
            assert len(changes) == 1
            assert changes[0]["type"] == "NEW"

    def test_new_port_detected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir) / "example.com"
            target_dir.mkdir(parents=True)
            # Previous state: port 80
            prev_state = {
                "findings": {
                    "port_scan": {"open_ports": [{"port": "80/tcp", "state": "open", "service": "http"}]},
                    "subdomains": {"subdomains": ["example.com"]},
                    "ssl_info": {"cert_days_remaining": 90},
                    "http_headers": {"missing_security_headers": []},
                }
            }
            with open(target_dir / "state.json.prev", "w") as f:
                json.dump(prev_state, f)
            # Current state: ports 80 + 443
            curr_state = {
                "findings": {
                    "port_scan": {"open_ports": [
                        {"port": "80/tcp", "state": "open", "service": "http"},
                        {"port": "443/tcp", "state": "open", "service": "https"},
                    ]},
                    "subdomains": {"subdomains": ["example.com"]},
                    "ssl_info": {"cert_days_remaining": 90},
                    "http_headers": {"missing_security_headers": []},
                }
            }
            with open(target_dir / "state.json", "w") as f:
                json.dump(curr_state, f)
            changes = diff_target(tmpdir, "example.com")
            assert any(c["type"] == "NEW_PORT" for c in changes)

    def test_ssl_expiring_urgent(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir) / "example.com"
            target_dir.mkdir(parents=True)
            prev_state = {
                "findings": {
                    "port_scan": {"open_ports": [{"port": "443/tcp"}]},
                    "subdomains": {"subdomains": ["example.com"]},
                    "ssl_info": {"cert_days_remaining": 35},
                    "http_headers": {"missing_security_headers": []},
                }
            }
            with open(target_dir / "state.json.prev", "w") as f:
                json.dump(prev_state, f)
            curr_state = {
                "findings": {
                    "port_scan": {"open_ports": [{"port": "443/tcp"}]},
                    "subdomains": {"subdomains": ["example.com"]},
                    "ssl_info": {"cert_days_remaining": 20},
                    "http_headers": {"missing_security_headers": []},
                }
            }
            with open(target_dir / "state.json", "w") as f:
                json.dump(curr_state, f)
            changes = diff_target(tmpdir, "example.com")
            assert any(c["type"] == "SSL_EXPIRING" for c in changes)

    def test_stable_no_changes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir) / "example.com"
            target_dir.mkdir(parents=True)
            state = {
                "findings": {
                    "port_scan": {"open_ports": [{"port": "443/tcp"}]},
                    "subdomains": {"subdomains": ["example.com"]},
                    "ssl_info": {"cert_days_remaining": 90},
                    "http_headers": {"missing_security_headers": []},
                }
            }
            with open(target_dir / "state.json", "w") as f:
                json.dump(state, f)
            with open(target_dir / "state.json.prev", "w") as f:
                json.dump(state, f)
            changes = diff_target(tmpdir, "example.com")
            assert len(changes) == 0


class TestProgressHash:
    def test_same_findings_same_hash(self):
        state1 = {"findings": {"a": 1, "b": [1, 2]}}
        state2 = {"findings": {"b": [1, 2], "a": 1}}
        assert progress_hash(state1) == progress_hash(state2)

    def test_different_findings_different_hash(self):
        state1 = {"findings": {"a": 1}}
        state2 = {"findings": {"a": 2}}
        assert progress_hash(state1) != progress_hash(state2)