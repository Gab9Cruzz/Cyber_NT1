import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import __version__
from app.capture import __main__ as capture_cli
from app.capture.sources import CAPTURE_SWITCH_INTERVAL, CaptureUnavailableError, PcapFileSource
from tests.conftest import FIXTURES, load_expected


@pytest.mark.parametrize("module", ["app.capture", "app.worker"])
def test_module_prints_version(module: str) -> None:
    result = subprocess.run(  # noqa: S603 - comando fijo, sin entrada externa
        [sys.executable, "-m", module, "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )

    assert result.returncode == 0
    assert __version__ in result.stdout


def test_capture_lists_interfaces(capsys: pytest.CaptureFixture[str]) -> None:
    assert capture_cli.main(["--list-interfaces"]) == 0

    lines = capsys.readouterr().out.strip().splitlines()
    assert lines, "debe haber al menos una interfaz"
    assert all("\t" in line for line in lines)


def test_capture_pcap_to_jsonl(tmp_path: Path) -> None:
    out = tmp_path / "events.jsonl"

    code = capture_cli.main(
        [
            "--pcap",
            str(FIXTURES / "basic_mix.pcap"),
            "--local-ip",
            "192.168.1.10",
            "--output",
            "jsonl",
            "--out-file",
            str(out),
        ]
    )

    assert code == 0
    events = [json.loads(line) for line in out.read_text("utf-8").splitlines()]
    assert len(events) == load_expected("basic_mix")["total_packets"]


def test_capture_without_npcap_exits_with_clear_message(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unavailable(args: object, settings: object) -> int:
        raise CaptureUnavailableError("Npcap no está instalado")

    monkeypatch.setattr(capture_cli, "run", unavailable)

    assert capture_cli.main(["--interface", "Wi-Fi"]) == capture_cli.EXIT_UNAVAILABLE
    assert "Npcap no está instalado" in capsys.readouterr().err


def test_unknown_interface_is_reported(capsys: pytest.CaptureFixture[str]) -> None:
    code = capture_cli.main(["--interface", "no-existe-xyz", "--output", "jsonl"])

    assert code == capture_cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "no existe" in err
    assert "Filter" not in err  # no lista pseudo-interfaces de filtros NDIS


@pytest.mark.parametrize("live", [True, False])
def test_live_capture_shortens_the_thread_switch_interval(
    live: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Solo la captura en vivo cambia el intervalo (que el lector no espere al consumidor, D-28)."""
    calls: list[float] = []
    monkeypatch.setattr(sys, "setswitchinterval", calls.append)
    pcap = FIXTURES / "basic_mix.pcap"
    iface = SimpleNamespace(name="eth-test", ips=["192.168.1.10"], mac=None, description="prueba")
    monkeypatch.setattr(capture_cli, "find_interface", lambda name: iface)
    monkeypatch.setattr(capture_cli, "LiveCaptureSource", lambda name, bpf: PcapFileSource(pcap))
    source = ["--interface", "eth-test"] if live else ["--pcap", str(pcap)]
    out = ["--output", "jsonl", "--out-file", str(tmp_path / "e.jsonl")]

    assert capture_cli.main([*source, *out]) == 0
    assert calls == ([CAPTURE_SWITCH_INTERVAL] if live else [])
