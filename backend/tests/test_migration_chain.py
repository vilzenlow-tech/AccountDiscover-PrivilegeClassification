from alembic.config import Config
from alembic.script import ScriptDirectory


def test_alembic_has_one_linear_head():
    script = ScriptDirectory.from_config(Config("alembic.ini"))
    assert script.get_heads() == ["0021"]
    revs = [r.revision for r in script.walk_revisions()]
    assert len(revs) == len(set(revs))


def test_lifecycle_revisions_follow_passkey_default():
    script = ScriptDirectory.from_config(Config("alembic.ini"))
    assert script.get_revision("0018").down_revision == "0017"
