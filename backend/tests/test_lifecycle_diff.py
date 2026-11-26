from app.models.enums import AuthSource
from app.services.lifecycle import diff_accounts

L = AuthSource.local


def test_new_key_is_created():
    d = diff_accounts({("alice", L): None}, {}, set())
    assert d.created == {("alice", L)}
    assert d.disappeared == set()
    assert d.reappeared == set()
    assert d.renamed == []


def test_missing_key_is_disappeared():
    d = diff_accounts({}, {("bob", L): None}, set())
    assert d.disappeared == {("bob", L)}
    assert d.created == set()


def test_known_and_observed_yields_nothing():
    d = diff_accounts({("carol", L): None}, {("carol", L): None}, set())
    assert d.created == set()
    assert d.disappeared == set()


def test_previously_gone_key_returning_is_reappeared_not_created():
    d = diff_accounts({("dave", L): None}, {("dave", L): None}, {("dave", L)})
    assert d.reappeared == {("dave", L)}
    assert d.created == set()


def test_previously_gone_key_still_absent_is_not_disappeared_again():
    d = diff_accounts({}, {("erin", L): None}, {("erin", L)})
    assert d.disappeared == set()


def test_empty_observed_and_known_is_all_empty():
    d = diff_accounts({}, {}, set())
    assert (d.created, d.disappeared, d.reappeared, d.renamed) == (set(), set(), set(), [])


def test_rename_consumes_created_and_disappeared_pair():
    d = diff_accounts(
        {("newname", L): "S-1-5-21-1"},
        {("oldname", L): "S-1-5-21-1"},
        set(),
        detect_renames=True,
    )
    assert d.renamed == [(('oldname', L), ('newname', L))]
    assert d.created == set()
    assert d.disappeared == set()


def test_rename_not_detected_when_disabled():
    d = diff_accounts(
        {("newname", L): "S-1-5-21-1"},
        {("oldname", L): "S-1-5-21-1"},
        set(),
        detect_renames=False,
    )
    assert d.renamed == []
    assert d.created == {("newname", L)}
    assert d.disappeared == {("oldname", L)}


def test_rename_ignores_null_native_ids():
    d = diff_accounts(
        {("newname", L): None}, {("oldname", L): None}, set(), detect_renames=True
    )
    assert d.renamed == []
    assert d.created == {("newname", L)}
    assert d.disappeared == {("oldname", L)}


def test_rename_leaves_unrelated_created_and_disappeared_alone():
    d = diff_accounts(
        {("newname", L): "SID-1", ("extra", L): "SID-9"},
        {("oldname", L): "SID-1", ("gone", L): "SID-8"},
        set(),
        detect_renames=True,
    )
    assert d.renamed == [(('oldname', L), ('newname', L))]
    assert d.created == {("extra", L)}
    assert d.disappeared == {("gone", L)}


def test_one_native_id_maps_to_at_most_one_rename():
    d = diff_accounts(
        {("n1", L): "SID-1", ("n2", L): "SID-1"},
        {("o1", L): "SID-1"},
        set(),
        detect_renames=True,
    )
    assert len(d.renamed) == 1
    assert len(d.created) == 1


def test_diff_does_not_mutate_inputs():
    observed = {("a", L): "SID-1"}
    known = {("b", L): "SID-1"}
    diff_accounts(observed, known, set(), detect_renames=True)
    assert observed == {("a", L): "SID-1"}
    assert known == {("b", L): "SID-1"}
