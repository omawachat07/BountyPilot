"""Unit tests for Pluggable Security Tool CLI Adapters (Phase 4A)."""

import io
import threading
from unittest.mock import MagicMock, patch

import pytest

from bountypilot.core.exceptions import ProhibitedPortError, ToolNotFoundError
from bountypilot.recon.adapters import (
    DnsxAdapter,
    HttpxCliAdapter,
    NaabuAdapter,
    NucleiAdapter,
    NucleiTemplatePolicy,
    SubfinderAdapter,
)
from bountypilot.recon.base import ExecutionStatus


def _create_mock_popen(
    stdout_text: str = "", stderr_text: str = "", returncode: int = 0
) -> MagicMock:
    proc = MagicMock()
    proc.stdout = io.StringIO(stdout_text)
    proc.stderr = io.StringIO(stderr_text)
    proc.poll.return_value = returncode
    proc.returncode = returncode
    proc.wait.return_value = returncode
    return proc


def test_adapters_report_missing_when_not_installed() -> None:
    """Verify adapters detect missing external tools cleanly and never fabricate results."""
    adapters = [
        SubfinderAdapter(),
        DnsxAdapter(),
        HttpxCliAdapter(),
        NaabuAdapter(),
        NucleiAdapter(),
    ]

    for adapter in adapters:
        with patch.object(adapter, "get_executable_path", return_value=None):
            status = adapter.check_availability()
            assert status.available is False
            assert "not found" in status.reason

            # Calling run() must raise ToolNotFoundError
            with pytest.raises(ToolNotFoundError) as exc_info:
                adapter.run(target="example.com")
            assert "Cannot execute" in str(exc_info.value)


def test_version_detection_regex() -> None:
    """Verify version regex extraction across tools without shell invocation."""
    adapter = NucleiAdapter(custom_path="/usr/bin/nuclei")
    mock_run = MagicMock()
    mock_run.stdout = "Nuclei Engine Version: v3.2.4\n"
    mock_run.stderr = ""

    with patch("subprocess.run", return_value=mock_run):
        version = adapter.detect_version("/usr/bin/nuclei")
        assert version == "3.2.4"


def test_subfinder_adapter_streaming_json() -> None:
    """Verify subfinder adapter streams JSON lines into DiscoveredAsset metadata."""
    adapter = SubfinderAdapter(custom_path="/usr/bin/subfinder")
    mock_proc = _create_mock_popen(
        stdout_text='{"host": "api.example.com", "source": "crtsh"}\n{"host": "auth.example.com", "source": "alienvault"}\n',
        returncode=0,
    )

    with (
        patch("shutil.which", return_value="/usr/bin/subfinder"),
        patch("subprocess.Popen", return_value=mock_proc),
    ):
        res = adapter.run("example.com")
        assert res.tool_name == "subfinder"
        assert res.status == ExecutionStatus.COMPLETED
        assert res.exit_code == 0
        assert len(res.raw_records) == 2


def test_nuclei_adapter_template_policy_and_streaming() -> None:
    """Verify nuclei adapter enforces template exclusions and parses JSONL findings."""
    adapter = NucleiAdapter(custom_path="/usr/bin/nuclei")
    policy = NucleiTemplatePolicy(
        allowed_tags=["cve", "exposure"],
        excluded_tags=["dos", "fuzz", "rce"],
        disable_interactsh=True,
    )

    mock_proc = _create_mock_popen(
        stdout_text='{"template-id": "git-head-disclosure", "info": {"name": "Git HEAD", "severity": "critical"}, "matched-at": "https://target.local/.git/HEAD"}\n',
        returncode=0,
    )

    with (
        patch("shutil.which", return_value="/usr/bin/nuclei"),
        patch("subprocess.Popen", return_value=mock_proc) as mock_popen,
    ):
        res = adapter.run("https://target.local", engagement_id="eng_01", policy=policy)
        assert res.tool_name == "nuclei"
        assert res.status == ExecutionStatus.COMPLETED
        assert len(res.metadata["findings"]) == 1
        finding = res.metadata["findings"][0]
        assert finding.rule_id == "git-head-disclosure"

        # Verify command flags passed to subprocess
        called_cmd = mock_popen.call_args[0][0]
        assert "-no-interactsh" in called_cmd
        assert "-exclude-tags" in called_cmd
        assert "dos,fuzz,rce" in called_cmd


def test_naabu_requires_explicit_ports() -> None:
    """Verify naabu adapter prohibits unconstrained port scanning."""
    adapter = NaabuAdapter(custom_path="/usr/bin/naabu")
    with patch("shutil.which", return_value="/usr/bin/naabu"), pytest.raises(ProhibitedPortError):
        adapter.run("127.0.0.1", ports=None)


def test_naabu_adapter_parses_open_ports() -> None:
    """Verify naabu adapter parses open port numbers from JSON stdout."""
    adapter = NaabuAdapter(custom_path="/usr/bin/naabu")
    mock_proc = _create_mock_popen(
        stdout_text='{"host": "127.0.0.1", "port": 3000}\n{"host": "127.0.0.1", "port": 8080}\n',
        returncode=0,
    )

    with (
        patch("shutil.which", return_value="/usr/bin/naabu"),
        patch("subprocess.Popen", return_value=mock_proc) as mock_popen,
    ):
        res = adapter.run("127.0.0.1", engagement_id="eng_01", ports=[3000, 8080])
        assert res.tool_name == "naabu"
        assert res.status == ExecutionStatus.COMPLETED
        assert len(res.metadata["ports"]) == 2
        ports = [p.port for p in res.metadata["ports"]]
        assert ports == [3000, 8080]

        # Verify -s c is forced
        called_cmd = mock_popen.call_args[0][0]
        assert "-s" in called_cmd
        assert "c" in called_cmd


def test_dnsx_adapter_structured_output() -> None:
    """Verify dnsx adapter parses A, MX, TXT records from JSON stdout."""
    adapter = DnsxAdapter(custom_path="/usr/bin/dnsx")
    mock_proc = _create_mock_popen(
        stdout_text='{"host": "app.local", "a": ["127.0.0.1"], "mx": ["10 mail.local"]}\n',
        returncode=0,
    )

    with (
        patch("shutil.which", return_value="/usr/bin/dnsx"),
        patch("subprocess.Popen", return_value=mock_proc),
    ):
        res = adapter.run("app.local", engagement_id="eng_01")
        assert res.tool_name == "dnsx"
        assert res.status == ExecutionStatus.COMPLETED
        assert len(res.metadata["records"]) == 2


def test_httpx_cli_adapter_parsing() -> None:
    """Verify httpx CLI adapter parses status, title, and technology."""
    adapter = HttpxCliAdapter(custom_path="/usr/bin/httpx")
    mock_proc = _create_mock_popen(
        stdout_text='{"url": "https://app.local", "status_code": 200, "title": "Test App", "webserver": "nginx"}\n',
        returncode=0,
    )

    with (
        patch("shutil.which", return_value="/usr/bin/httpx"),
        patch("subprocess.Popen", return_value=mock_proc),
    ):
        res = adapter.run("https://app.local", engagement_id="eng_01")
        assert res.tool_name == "httpx"
        assert res.status == ExecutionStatus.COMPLETED
        assert len(res.metadata["endpoints"]) == 1
        assert len(res.metadata["technologies"]) == 1


def test_adapter_cancellation_handling() -> None:
    """Verify adapter responds to cancellation signal and safely terminates process."""
    adapter = SubfinderAdapter(custom_path="/usr/bin/subfinder")
    mock_proc = MagicMock()
    mock_proc.stdout = io.StringIO()
    mock_proc.stderr = io.StringIO()
    # poll returns None (still running)
    mock_proc.poll.return_value = None

    cancel_evt = threading.Event()
    cancel_evt.set()  # Pre-cancelled

    with (
        patch("shutil.which", return_value="/usr/bin/subfinder"),
        patch("subprocess.Popen", return_value=mock_proc),
    ):
        res = adapter.run("example.com", cancel_event=cancel_evt)
        assert res.status == ExecutionStatus.CANCELLED
        mock_proc.terminate.assert_called_once()


def test_subfinder_source_controls_and_ct_only() -> None:
    """Verify subfinder adapter respects source controls to prevent leaking targets to all 3rd parties."""
    adapter = SubfinderAdapter(custom_path="/usr/bin/subfinder")
    mock_proc = _create_mock_popen(stdout_text="", returncode=0)

    # 1. Test ct_only mode
    with (
        patch("shutil.which", return_value="/usr/bin/subfinder"),
        patch("subprocess.Popen", return_value=mock_proc) as mock_popen,
    ):
        adapter.run("confidential-target.com", passive_source_mode="ct_only")
        called_cmd = mock_popen.call_args[0][0]
        assert "-s" in called_cmd
        assert "crtsh" in called_cmd
        assert "-all" not in called_cmd

    # 2. Test explicit sources and exclude_sources
    mock_proc2 = _create_mock_popen(stdout_text="", returncode=0)
    with (
        patch("shutil.which", return_value="/usr/bin/subfinder"),
        patch("subprocess.Popen", return_value=mock_proc2) as mock_popen2,
    ):
        adapter.run("target.com", sources=["crtsh", "certspotter"], exclude_sources=["alienvault"])
        called_cmd2 = mock_popen2.call_args[0][0]
        assert "-s" in called_cmd2
        assert "crtsh,certspotter" in called_cmd2
        assert "-es" in called_cmd2
        assert "alienvault" in called_cmd2


def test_nuclei_strict_oast_suppression_and_lockout_exclusion() -> None:
    """Verify nuclei adapter enforces mandatory OAST suppression and default-login lockout exclusion."""
    from bountypilot.recon.adapters.nuclei import DEFAULT_ALLOWED_TAGS, DEFAULT_EXCLUDED_TAGS

    # default-login must never be in allowed tags to prevent target account lockouts
    assert "default-login" not in DEFAULT_ALLOWED_TAGS
    assert "default-login" in DEFAULT_EXCLUDED_TAGS

    # OAST / interactsh tags must be explicitly excluded
    assert "oast" in DEFAULT_EXCLUDED_TAGS
    assert "interactsh" in DEFAULT_EXCLUDED_TAGS

    # Run execution must append -no-interactsh and -duc
    adapter = NucleiAdapter(custom_path="/usr/bin/nuclei")
    mock_proc = _create_mock_popen(stdout_text="", returncode=0)

    with (
        patch("shutil.which", return_value="/usr/bin/nuclei"),
        patch("subprocess.Popen", return_value=mock_proc) as mock_popen,
    ):
        adapter.run("https://target.local")
        cmd = mock_popen.call_args[0][0]
        assert "-no-interactsh" in cmd
        assert "-duc" in cmd
        assert "-exclude-tags" in cmd
