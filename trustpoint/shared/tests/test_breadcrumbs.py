# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Breadcrumb trail generation from resolved routes."""

from django.test import RequestFactory
from django.urls import resolve, reverse

from shared.templatetags.breadcrumbs import breadcrumb_trail


def _crumbs(path: str) -> list[tuple[str, str | None]]:
    request = RequestFactory().get(path)
    request.resolver_match = resolve(path)
    return [(crumb.label, crumb.url) for crumb in breadcrumb_trail({'request': request})['crumbs']]


def test_management_page_includes_parent() -> None:
    """A management subpage links its logical parent and marks the current page."""
    crumbs = _crumbs('/management/settings/')
    assert crumbs[0] == ('Management', reverse('home:management'))
    assert crumbs[-1] == ('Settings', None)


def test_pki_list_page_is_current() -> None:
    """A section list page is the current breadcrumb without duplicating itself."""
    assert _crumbs('/pki/domains/') == [('Domains', None)]


def test_pki_detail_links_its_list_page() -> None:
    """A PKI detail page links back to its list page."""
    crumbs = _crumbs('/pki/domains/config/1/')
    assert crumbs[0] == ('Domains', reverse('pki:domains'))
    assert crumbs[-1] == ('Configuration', None)


def test_unlisted_route_falls_back_to_a_readable_label() -> None:
    """Routes without a curated label still get a non-empty current crumb."""
    request = RequestFactory().get('/')
    request.resolver_match = type('Match', (), {'namespace': '', 'url_name': 'unlisted-detail'})()
    crumbs = breadcrumb_trail({'request': request})['crumbs']
    assert len(crumbs) == 1
    assert crumbs[0].url is None
    assert crumbs[0].label
