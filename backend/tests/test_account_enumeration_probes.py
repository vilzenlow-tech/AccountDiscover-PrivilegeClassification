"""Every collector must declare which probes make its account list complete.

Without this, the only safe assumption is that any narrowed profile might have
missed accounts — which is what forces full scans to be the only ones that can
detect disappearance.
"""
import pytest

from app.collectors import get_collector
from app.models.enums import Platform

PLATFORMS = [
    Platform.rhel, Platform.centos, Platform.ubuntu, Platform.sles,
    Platform.windows, Platform.oracle_db, Platform.mssql,
    Platform.mysql, Platform.postgresql, Platform.mongodb,
]


@pytest.mark.parametrize("platform", PLATFORMS, ids=[p.value for p in PLATFORMS])
def test_collector_declares_account_enumeration_probes(platform):
    collector = get_collector(platform)
    probes = collector.account_enumeration_probes
    assert isinstance(probes, tuple)
    assert probes, f"{platform.value} declares no account enumeration probes"


@pytest.mark.parametrize("platform", PLATFORMS, ids=[p.value for p in PLATFORMS])
def test_declared_probes_are_a_subset_of_the_collectors_probes(platform):
    collector = get_collector(platform)
    assert set(collector.account_enumeration_probes).issubset(set(collector.probes)), (
        f"{platform.value} declares enumeration probes it does not define"
    )


def test_base_default_is_empty_so_unknown_collectors_are_never_authoritative():
    from app.collectors.base import BaseCollector

    assert BaseCollector.account_enumeration_probes == ()
