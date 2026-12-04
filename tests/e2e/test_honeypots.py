import configparser
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest


TEST_DIR = Path(__file__).resolve().parent
ROOT_DIR = TEST_DIR.parents[1]
FIXTURES_DIR = TEST_DIR / "fixtures"


def prepare_test_environment(honeypot, fixture_dir, tmp_path):

    shutil.copyfile(fixture_dir / "input.json", tmp_path / "input.json")

    for directory in ("log", "spool", "json"):
        (tmp_path / directory).mkdir()

    config = configparser.ConfigParser(interpolation=None)
    config.read(ROOT_DIR / "ews.cfg.default")

    for section in config.sections():
        if section.lower() in config[section]:
            config[section][section.lower()] = "false"

    config["MAIN"].update(
        {
            "homedir": str(tmp_path),
            "logdir": str(tmp_path / "log"),
            "spooldir": str(tmp_path / "spool"),
            "ip_int": "10.0.0.1",
            "ip_ext": "192.0.2.1",
            "send_malware": "false",
            "del_malware_after_send": "false",
            "sendlimit": "400",
            "contact": "test@example.invalid",
        }
    )

    config["EWS"].update(
        {
            "ews": "true",
            "username": "test",
            "token": "test",
            "rhost_first": "https://example.invalid",
            "rhost_second": "https://example.invalid",
        }
    )

    config["HPFEED"]["hpfeed"] = "false"
    config["EWSJSON"]["json"] = "false"
    config["EWSJSON"]["jsondir"] = str(tmp_path / "json")

    honeypot_config = config[honeypot.upper()]
    honeypot_config[honeypot] = "true"
    honeypot_config["nodeid"] = "1234"
    honeypot_config["logfile"] = str(tmp_path / "input.json")

    with (tmp_path / "ews.cfg").open("w") as config_file:
        config.write(config_file)


def run_ewsposter(honeypot, tmp_path, timezone="UTC"):
    environment = {
        **os.environ,
        "TZ": timezone,
        "MY_HOSTNAME": "synthetic-host",
        "HONEY_UUID": "00000000-0000-0000-0000-000000000001",
    }

    command = [
        sys.executable,
        str(ROOT_DIR / "ews.py"),
        "-c",
        str(tmp_path),
        "-m",
        honeypot,
        "-E",
        "-d",
    ]

    result = subprocess.run(
        command,
        env=environment,
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, (
        f"EWSPoster failed:\n{result.stdout}\n{result.stderr}"
    )


@pytest.mark.parametrize(
    "honeypot, scenario",
    [
        ("cowrie", "failed_login"),
        ("cowrie", "successful_login"),
        ("cowrie", "no_login"),
        ("cowrie", "telnet"),
        ("cowrie", "bytestring_version"),
        ("cowrie", "incomplete_session"),
        ("cowrie", "repeated_login"),
        ("cowrie", "overlapping_sessions"),
        ("cowrie", "duplicate_connect"),
        ("cowrie", "ignored_events"),
        ("wordpot", "basic_request"),
        ("wordpot", "full_request"),
        ("wordpot", "invalid_timestamp"),
        ("wordpot", "multiple_requests"),
        ("wordpot", "string_ports"),
        ("wordpot", "invalid_json"),
        ("wordpot", "missing_required_fields"),
    ],
)
def test_honeypot_output(honeypot, scenario, tmp_path):
    fixture_dir = FIXTURES_DIR / honeypot / scenario

    prepare_test_environment(honeypot, fixture_dir, tmp_path)
    run_ewsposter(honeypot, tmp_path, timezone="Europe/Berlin")

    expected_file = fixture_dir / "expected.ews"
    output_files = list((tmp_path / "spool").glob("*.ews"))

    assert len(output_files) == 1, f"Expected one EWS file, found {len(output_files)}"

    expected_xml = ET.canonicalize(
        from_file=expected_file,
        strip_text=True,
    )
    actual_xml = ET.canonicalize(
        from_file=output_files[0],
        strip_text=True,
    )

    assert actual_xml == expected_xml
