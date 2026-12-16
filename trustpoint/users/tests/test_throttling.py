# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Rate-limit identity tests for the trusted-proxy address resolution."""

from __future__ import annotations

from django.test import RequestFactory, override_settings

from users.throttling import SafeAnonRateThrottle, SafeScopedRateThrottle, SafeUserRateThrottle


@override_settings(TRUSTPOINT_TRUSTED_PROXY_IPS=('127.0.0.1', '::1'))
def test_anonymous_throttle_uses_the_address_the_proxy_asserted() -> None:
    request = RequestFactory().get('/', REMOTE_ADDR='127.0.0.1', HTTP_X_REAL_IP='203.0.113.9')

    assert SafeAnonRateThrottle().get_ident(request) == '203.0.113.9'


@override_settings(TRUSTPOINT_TRUSTED_PROXY_IPS=('127.0.0.1', '::1'))
def test_anonymous_throttle_ignores_headers_from_an_untrusted_peer() -> None:
    request = RequestFactory().get(
        '/',
        REMOTE_ADDR='198.51.100.7',
        HTTP_X_REAL_IP='203.0.113.9',
        HTTP_X_FORWARDED_FOR='10.0.0.1',
    )

    assert SafeAnonRateThrottle().get_ident(request) == '198.51.100.7'


@override_settings(TRUSTPOINT_TRUSTED_PROXY_IPS=('127.0.0.1', '::1'))
def test_forwarded_for_cannot_move_a_client_to_a_new_bucket() -> None:
    """A changed X-Forwarded-For header must not produce a fresh throttle identity."""
    throttle = SafeAnonRateThrottle()

    def ident(forwarded_for: str) -> str:
        request = RequestFactory().get(
            '/',
            REMOTE_ADDR='127.0.0.1',
            HTTP_X_REAL_IP='203.0.113.9',
            HTTP_X_FORWARDED_FOR=forwarded_for,
        )
        return throttle.get_ident(request)

    assert ident('10.0.0.1') == ident('10.0.0.2')


def test_scoped_and_user_throttles_share_the_resolution() -> None:
    request = RequestFactory().get('/', REMOTE_ADDR='192.0.2.10')

    assert SafeUserRateThrottle().get_ident(request) == '192.0.2.10'
    assert SafeScopedRateThrottle().get_ident(request) == '192.0.2.10'


def test_atomic_counter_enforces_exact_limit_under_concurrency(tmp_path, settings) -> None:
    """Concurrent counter updates serialize so security limits cannot be overshot."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from django.core.cache import cache

    from util.rate_limit import increment_counter_below

    settings.CACHES = {
        **settings.CACHES,
        'default': {**settings.CACHES['default'], 'LOCATION': str(tmp_path / 'cache')},
    }
    barrier = Barrier(20)

    def attempt() -> bool:
        barrier.wait()
        return increment_counter_below('concurrency-test', 5, cache_backend=cache)

    with ThreadPoolExecutor(max_workers=20) as pool:
        allowed = sum(pool.map(lambda _index: attempt(), range(20)))

    assert allowed == 5
