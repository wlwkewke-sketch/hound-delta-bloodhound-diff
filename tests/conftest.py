from pathlib import Path

import pytest

from hound_delta.parser import parse_collection

FIXTURES = Path(__file__).parent / "fixtures"
BEFORE_DIR = FIXTURES / "before"
AFTER_DIR = FIXTURES / "after"

SID_PREFIX = "S-1-5-21-1111111111-2222222222-3333333333"
DA_SID = f"{SID_PREFIX}-512"
ALICE_SID = f"{SID_PREFIX}-1101"
BOB_SID = f"{SID_PREFIX}-1102"
CAROL_SID = f"{SID_PREFIX}-1103"
DAVE_SID = f"{SID_PREFIX}-1104"
ERIN_SID = f"{SID_PREFIX}-1105"
SERVICEDESK_SID = f"{SID_PREFIX}-1201"
HELPDESK_SID = f"{SID_PREFIX}-1202"
LEGACYOPS_SID = f"{SID_PREFIX}-1203"
PROJECT_SID = f"{SID_PREFIX}-1204"
SRV01_SID = f"{SID_PREFIX}-2102"


@pytest.fixture()
def before_collection():
    return parse_collection([BEFORE_DIR], "Before")


@pytest.fixture()
def after_collection():
    return parse_collection([AFTER_DIR], "After")
