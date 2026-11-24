from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


def _script() -> ScriptDirectory:
    config = Config(str(ALEMBIC_INI))
    # alembic.ini's script_location is relative; anchor it so the test runs from any cwd.
    config.set_main_option("script_location", str(ALEMBIC_INI.parent / "alembic"))
    return ScriptDirectory.from_config(config)


def test_alembic_has_one_linear_head():
    script = _script()
    assert script.get_heads() == ["0021"]
    revs = [r.revision for r in script.walk_revisions()]
    assert len(revs) == len(set(revs))


def test_lifecycle_revisions_follow_passkey_default():
    script = _script()
    assert script.get_revision("0018").down_revision == "0017"
