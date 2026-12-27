# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the settings module."""

import importlib
import os
import sys
from pathlib import Path

import pytest
from django.apps import apps

# Import the settings module to test its attributes
from trustpoint import settings


@pytest.fixture(autouse=True)
def set_test_env(monkeypatch):
    """Set environment variables for tests."""
    monkeypatch.setenv('DATABASE_ENGINE', 'django.db.backends.postgresql')
    monkeypatch.setenv('DATABASE_USER', 'test_user')
    monkeypatch.setenv('DATABASE_PASSWORD', 'test_password')
    monkeypatch.delenv('DATABASE_PASSWORD_FILE', raising=False)
    monkeypatch.setenv('DATABASE_HOST', 'localhost')
    monkeypatch.setenv('DATABASE_PORT', '5432')
    monkeypatch.setenv('TRUSTPOINT_OPERATIONAL_DATABASE', 'postgresql')
    monkeypatch.delenv('TRUSTPOINT_PHASE', raising=False)
    yield
    monkeypatch.delenv('DATABASE_PASSWORD_FILE', raising=False)
    monkeypatch.delenv('TRUSTPOINT_PHASE', raising=False)
    monkeypatch.delenv('TRUSTPOINT_OPERATIONAL_DATABASE', raising=False)
    importlib.reload(settings)


def test_secure_cookie_defaults_follow_container_mode():
    """Docker UI cookies require TLS while direct native HTTP stays usable."""
    assert settings.SESSION_COOKIE_SECURE is settings.DOCKER_CONTAINER
    assert settings.CSRF_COOKIE_SECURE is settings.DOCKER_CONTAINER


def test_secure_cookies_can_be_forced_for_a_native_tls_deployment(monkeypatch):
    """A native install behind TLS can mark the cookies Secure."""
    monkeypatch.setenv('TRUSTPOINT_SECURE_COOKIES', '1')
    try:
        reloaded = importlib.reload(settings)
        assert reloaded.SESSION_COOKIE_SECURE is True
        assert reloaded.CSRF_COOKIE_SECURE is True
    finally:
        monkeypatch.delenv('TRUSTPOINT_SECURE_COOKIES', raising=False)
        importlib.reload(settings)


def test_debug_setting(monkeypatch):
    """Ensure DEBUG is off unless explicitly requested."""
    monkeypatch.delenv('TRUSTPOINT_DEBUG', raising=False)
    importlib.reload(settings)
    try:
        assert settings.DEBUG is False
        monkeypatch.setenv('TRUSTPOINT_DEBUG', '1')
        importlib.reload(settings)
        assert settings.DEBUG is True
    finally:
        monkeypatch.delenv('TRUSTPOINT_DEBUG', raising=False)
        importlib.reload(settings)


@pytest.mark.parametrize(
    ('command', 'worker', 'container', 'expected'),
    [
        ('runserver', False, False, True),
        ('runserver_plus', False, False, True),
        ('runserver_with_qcluster', False, False, True),
        ('qcluster', True, False, True),
        ('qcluster', False, False, False),
        ('check', True, False, False),
        ('runserver_plus', False, True, False),
        ('qcluster', True, True, False),
    ],
)
def test_development_server_key_context(  # noqa: PLR0913 - command and environment matrix
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    command: str,
    worker: bool,
    container: bool,
    expected: bool,
) -> None:
    """Only native servers and their workers gain local KEK access without debug pages."""
    secret_file = tmp_path / 'django_secret_key'
    secret_file.write_text('x' * 64, encoding='utf-8')
    try:
        with monkeypatch.context() as context:
            context.setattr(sys, 'argv', ['manage.py', command])
            context.setenv('TRUSTPOINT_CONTAINER', '1' if container else '0')
            context.setenv('DJANGO_SECRET_KEY_FILE', str(secret_file))
            context.setenv('_TRUSTPOINT_DEVELOPMENT_SERVER', '1' if worker else '0')
            context.delenv('TRUSTPOINT_DEBUG', raising=False)
            importlib.reload(settings)
            assert settings.TRUSTPOINT_DEVELOPMENT_SERVER is expected
            assert settings.DEBUG is False
    finally:
        importlib.reload(settings)


def test_container_mode_comes_from_environment(monkeypatch, tmp_path):
    """The image declares container mode instead of editing source at build time."""
    secret_file = tmp_path / 'django_secret_key'
    secret_file.write_text('x' * 64, encoding='utf-8')
    monkeypatch.setenv('TRUSTPOINT_CONTAINER', '1')
    monkeypatch.setenv('DJANGO_SECRET_KEY_FILE', str(secret_file))
    importlib.reload(settings)
    try:
        assert settings.DOCKER_CONTAINER is True
        assert settings.DEBUG is False
    finally:
        monkeypatch.delenv('TRUSTPOINT_CONTAINER', raising=False)
        monkeypatch.delenv('DJANGO_SECRET_KEY_FILE', raising=False)
        importlib.reload(settings)


def test_tls_addresses_not_set_keeps_default_hosts_and_origins(monkeypatch):
    """Ensure defaults remain unchanged when TLS address variables are not set."""
    monkeypatch.delenv('TP_TLS_IPV4_ADDRESSES', raising=False)
    monkeypatch.delenv('TP_TLS_IPV6_ADDRESSES', raising=False)
    monkeypatch.delenv('TP_TLS_DNS_NAMES', raising=False)

    importlib.reload(settings)

    assert 'localhost' in settings.ALLOWED_HOSTS
    assert '127.0.0.1' in settings.ALLOWED_HOSTS
    assert '[::1]' in settings.ALLOWED_HOSTS
    assert 'http://localhost:8000' in settings.CSRF_TRUSTED_ORIGINS
    assert 'http://127.0.0.1:8000' in settings.CSRF_TRUSTED_ORIGINS


def test_tls_ipv4_addresses_derives_allowed_hosts_and_csrf_origins(monkeypatch):
    """Ensure TP_TLS_IPV4_ADDRESSES entries are parsed into ALLOWED_HOSTS and CSRF_TRUSTED_ORIGINS."""
    monkeypatch.setenv('TP_TLS_IPV4_ADDRESSES', '10.10.0.2, 192.168.1.100')
    monkeypatch.setenv('TP_HTTP_PORT', '8080')
    monkeypatch.setenv('TP_HTTPS_PORT', '8443')

    importlib.reload(settings)

    assert '10.10.0.2' in settings.ALLOWED_HOSTS
    assert '192.168.1.100' in settings.ALLOWED_HOSTS

    assert 'http://10.10.0.2:8080' in settings.CSRF_TRUSTED_ORIGINS
    assert 'https://10.10.0.2:8443' in settings.CSRF_TRUSTED_ORIGINS
    assert 'http://192.168.1.100:8080' in settings.CSRF_TRUSTED_ORIGINS
    assert 'https://192.168.1.100:8443' in settings.CSRF_TRUSTED_ORIGINS


def test_tls_ipv6_addresses_derives_allowed_hosts_and_csrf_origins(monkeypatch):
    """Ensure TP_TLS_IPV6_ADDRESSES entries are parsed into ALLOWED_HOSTS and CSRF_TRUSTED_ORIGINS."""
    monkeypatch.setenv('TP_TLS_IPV6_ADDRESSES', 'fe80::1, 2001:db8::1')
    monkeypatch.setenv('TP_HTTP_PORT', '80')
    monkeypatch.setenv('TP_HTTPS_PORT', '443')

    importlib.reload(settings)

    assert 'fe80::1' in settings.ALLOWED_HOSTS
    assert '2001:db8::1' in settings.ALLOWED_HOSTS

    assert 'http://[fe80::1]' in settings.CSRF_TRUSTED_ORIGINS
    assert 'https://[fe80::1]' in settings.CSRF_TRUSTED_ORIGINS
    assert 'http://[2001:db8::1]' in settings.CSRF_TRUSTED_ORIGINS
    assert 'https://[2001:db8::1]' in settings.CSRF_TRUSTED_ORIGINS


def test_tls_dns_names_derives_allowed_hosts_and_csrf_origins(monkeypatch):
    """Ensure TP_TLS_DNS_NAMES entries are parsed into ALLOWED_HOSTS and CSRF_TRUSTED_ORIGINS."""
    monkeypatch.setenv('TP_TLS_DNS_NAMES', 'trustpoint.local, example.org')
    monkeypatch.setenv('TP_HTTP_PORT', '8080')
    monkeypatch.setenv('TP_HTTPS_PORT', '8443')

    importlib.reload(settings)

    assert 'trustpoint.local' in settings.ALLOWED_HOSTS
    assert '.trustpoint.local' in settings.ALLOWED_HOSTS
    assert 'example.org' in settings.ALLOWED_HOSTS

    assert 'http://trustpoint.local:8080' in settings.CSRF_TRUSTED_ORIGINS
    assert 'https://trustpoint.local:8443' in settings.CSRF_TRUSTED_ORIGINS
    assert 'http://example.org:8080' in settings.CSRF_TRUSTED_ORIGINS
    assert 'https://example.org:8443' in settings.CSRF_TRUSTED_ORIGINS


def test_tls_dns_names_adds_wildcard_for_local_domains(monkeypatch):
    """Ensure .local domains get wildcard subdomain entries in ALLOWED_HOSTS."""
    monkeypatch.setenv('TP_TLS_DNS_NAMES', 'trustpoint.local, other.local')

    importlib.reload(settings)

    assert 'trustpoint.local' in settings.ALLOWED_HOSTS
    assert '.trustpoint.local' in settings.ALLOWED_HOSTS
    assert 'other.local' in settings.ALLOWED_HOSTS
    assert '.other.local' in settings.ALLOWED_HOSTS


def test_tls_addresses_deduplicates_hosts_and_origins(monkeypatch):
    """Ensure repeated TLS address values do not create duplicate entries."""
    monkeypatch.setenv('TP_TLS_IPV4_ADDRESSES', '10.10.0.2, 10.10.0.2')
    monkeypatch.setenv('TP_TLS_DNS_NAMES', 'dup.local, dup.local')

    importlib.reload(settings)

    assert settings.ALLOWED_HOSTS.count('10.10.0.2') == 1
    assert settings.ALLOWED_HOSTS.count('dup.local') == 1
    assert settings.ALLOWED_HOSTS.count('.dup.local') == 1


def test_tls_addresses_handles_default_ports(monkeypatch):
    """Ensure default ports (80/443) are omitted from CSRF_TRUSTED_ORIGINS."""
    monkeypatch.setenv('TP_TLS_IPV4_ADDRESSES', '10.10.0.2')
    monkeypatch.setenv('TP_HTTP_PORT', '80')
    monkeypatch.setenv('TP_HTTPS_PORT', '443')

    importlib.reload(settings)

    assert 'http://10.10.0.2' in settings.CSRF_TRUSTED_ORIGINS
    assert 'https://10.10.0.2' in settings.CSRF_TRUSTED_ORIGINS
    assert 'http://10.10.0.2:80' not in settings.CSRF_TRUSTED_ORIGINS
    assert 'https://10.10.0.2:443' not in settings.CSRF_TRUSTED_ORIGINS


def test_env_bool_uses_default_when_variable_is_missing(monkeypatch):
    """Ensure boolean environment settings keep their default when unset."""
    monkeypatch.delenv('POSTGRESQL', raising=False)

    assert settings._env_bool('POSTGRESQL', default=True) is True
    assert settings._env_bool('POSTGRESQL', default=False) is False


def test_env_bool_uses_default_when_variable_is_blank(monkeypatch):
    """Ensure blank boolean environment settings keep their default."""
    monkeypatch.setenv('EMAIL_USE_TLS', '')

    assert settings._env_bool('EMAIL_USE_TLS', default=True) is True
    assert settings._env_bool('EMAIL_USE_TLS', default=False) is False


def test_env_bool_parses_truthy_values(monkeypatch):
    """Ensure common truthy strings enable boolean settings."""
    for value in ('1', 'true', 'yes', 'on', ' TRUE '):
        monkeypatch.setenv('POSTGRESQL', value)

        assert settings._env_bool('POSTGRESQL', default=False) is True


def test_env_bool_treats_other_values_as_false(monkeypatch):
    """Ensure non-truthy strings disable boolean settings."""
    for value in ('0', 'false', 'no', 'off', 'unexpected'):
        monkeypatch.setenv('POSTGRESQL', value)

        assert settings._env_bool('POSTGRESQL', default=True) is False


def test_database_settings(monkeypatch):
    """Ensure operational database settings are explicit and do not probe availability."""
    monkeypatch.setenv('TRUSTPOINT_PHASE', 'operational')
    monkeypatch.setenv('TRUSTPOINT_OPERATIONAL_DATABASE', 'postgresql')
    importlib.reload(settings)

    databases = settings.DATABASES

    assert settings.TRUSTPOINT_PHASE == 'operational'
    assert settings.ROOT_URLCONF == 'trustpoint.urls'
    assert databases['default']['ENGINE'] == 'django.db.backends.postgresql'
    assert databases['default']['USER'] == 'test_user'
    assert databases['default']['PASSWORD'] == 'test_password'
    assert databases['default']['HOST'] == 'localhost'
    assert databases['default']['PORT'] == '5432'


def test_local_development_defaults_to_sqlite(monkeypatch):
    """Ensure local development remains SQLite-backed unless explicitly overridden."""
    monkeypatch.delenv('TRUSTPOINT_PHASE', raising=False)
    monkeypatch.delenv('TRUSTPOINT_OPERATIONAL_DATABASE', raising=False)
    importlib.reload(settings)

    databases = settings.DATABASES

    assert settings.TRUSTPOINT_PHASE == 'operational'
    assert databases['default']['ENGINE'] == 'django.db.backends.sqlite3'
    assert str(databases['default']['NAME']).endswith('db.sqlite3')


def test_bootstrap_database_settings(monkeypatch, tmp_path):
    """Ensure bootstrap uses its own SQLite database and URL surface."""
    bootstrap_db = tmp_path / 'bootstrap.sqlite3'
    monkeypatch.setenv('TRUSTPOINT_PHASE', 'bootstrap')
    monkeypatch.setenv('TRUSTPOINT_BOOTSTRAP_DB_PATH', str(bootstrap_db))
    importlib.reload(settings)

    databases = settings.DATABASES

    assert settings.TRUSTPOINT_PHASE == 'bootstrap'
    assert settings.ROOT_URLCONF == 'trustpoint.urls_bootstrap'
    assert databases['default']['ENGINE'] == 'django.db.backends.sqlite3'
    assert databases['default']['NAME'] == str(bootstrap_db)
    assert 'trustpoint.middleware.Workflow2InlineDrainMiddleware' not in settings.MIDDLEWARE


def test_secret_key():
    """Ensure the secret key is defined."""
    assert settings.SECRET_KEY is not None, 'SECRET_KEY must be defined.'
    assert isinstance(settings.SECRET_KEY, str), 'SECRET_KEY must be a string.'


def test_installed_apps():
    """Check if critical apps are installed."""
    expected_apps = [
        'django.contrib.admin',
        'django.contrib.auth',
        'django.contrib.contenttypes',
        'django.contrib.sessions',
        'django.contrib.messages',
        'django.contrib.staticfiles',
        'setup_wizard',
        'users',
        'home',
        'devices',
        'pki',
        'cmp',
        'est',
        'crypto',
        'management',
    ]

    installed_app_labels = {app_config.name for app_config in apps.get_app_configs()}

    for app in expected_apps:
        assert app in installed_app_labels, f'App {app} should be in INSTALLED_APPS.'


def test_logging_configuration():
    """Ensure logging configuration is properly configured."""
    logging_config = settings.LOGGING

    assert 'handlers' in logging_config, 'Logging configuration must include handlers.'
    assert 'formatters' in logging_config, 'Logging configuration must include formatters.'

    expected_log_file_path = os.path.abspath(str(settings.LOG_FILE_PATH))
    actual_log_file_path = os.path.abspath(logging_config['handlers']['rotatingFile']['filename'])

    assert actual_log_file_path == expected_log_file_path, (
        f'Log file path should match the defined value in settings. '
        f'Expected: {expected_log_file_path}, Actual: {actual_log_file_path}'
    )


def test_static_and_media_settings():
    """Verify static and media file settings."""
    assert settings.STATIC_URL == 'static/', 'STATIC_URL is not correctly set.'
    assert isinstance(settings.MEDIA_ROOT, Path), 'MEDIA_ROOT should be a Path object.'
    assert str(settings.MEDIA_ROOT).endswith('media'), "MEDIA_ROOT should point to the 'media' directory."


def test_public_paths():
    """Ensure PUBLIC_PATHS is defined and contains expected values."""
    public_paths = settings.PUBLIC_PATHS
    expected_paths = [
        '/.well-known/cmp',
        '/.well-known/est',
        '/.well-known/margo',
        '/.well-known/scep',
        '/.well-known/spiffe/',
        '/rest',
        '/api',
        '/aoki',
        '/crl',
        '/setup-wizard',
        '/devices/browser',
        '/prometheus/',
        '/mcp',
        '/.well-known/oauth-authorization-server',
        '/.well-known/oauth-protected-resource',
        '/.well-known/oauth-registration',
        '/oauth/',
    ]
    assert isinstance(public_paths, list), 'PUBLIC_PATHS should be a list.'
    assert public_paths == expected_paths, 'PUBLIC_PATHS should match the defined values.'


def test_https_urls_are_origins_without_paths_or_fragments():
    """Public URLs are origins; only the MCP resource may carry the /mcp path."""
    settings._require_https_url('TEST_ORIGIN', 'https://example.com')
    settings._require_https_url('TEST_ORIGIN', 'https://example.com/')
    settings._require_https_url('TEST_RESOURCE', 'https://example.com/mcp', allow_path=True)

    for value in (
        'http://example.com',
        'https://example.com/trustpoint',
        'https://example.com/?query=1',
        'https://example.com/#fragment',
        'https:///missing-host',
    ):
        with pytest.raises(RuntimeError):
            settings._require_https_url('TEST_ORIGIN', value)


def test_public_origin_is_allowed_for_hosts_and_csrf(monkeypatch):
    """The documented external proxy origin must pass Django host and CSRF checks."""
    monkeypatch.setenv('TP_TLS_DNS_NAMES', 'localhost')
    monkeypatch.setenv('TRUSTPOINT_PUBLIC_ORIGIN', 'https://tp.example.com')
    importlib.reload(settings)

    assert 'tp.example.com' in settings.ALLOWED_HOSTS
    assert 'https://tp.example.com' in settings.CSRF_TRUSTED_ORIGINS


def test_template_context_processors_include_alerts_and_workflow_counts():
    """Global UI context processors must be registered for templates to receive them."""
    processors = settings.TEMPLATES[0]['OPTIONS']['context_processors']

    assert 'management.context_processors.ui_config' in processors
    assert 'workflows2.context_processors.waiting_counts' in processors


def test_hsm_paths():
    """Verify HSM path defaults are anchored correctly."""
    assert settings.HSM_ROOT == settings.REPO_ROOT / 'var' / 'hsm'
    assert settings.HSM_CONFIG_DIR == settings.HSM_ROOT / 'config'
    assert settings.HSM_LIB_DIR == settings.HSM_ROOT / 'lib'
    assert settings.HSM_TOKEN_DIR == settings.HSM_ROOT / 'tokens'


def test_language_settings():
    """Verify language and internationalization settings."""
    assert settings.LANGUAGE_CODE == 'en-us', "LANGUAGE_CODE should be 'en-us'."
    assert settings.USE_I18N is True, 'USE_I18N should be enabled.'
    assert settings.USE_TZ is True, 'USE_TZ should be enabled.'
    assert settings.TIME_ZONE == 'UTC', "TIME_ZONE should be set to 'UTC'."
    assert isinstance(settings.LANGUAGES, list), 'LANGUAGES should be a list.'


def test_mailers_defaults_to_console(monkeypatch: pytest.MonkeyPatch) -> None:
    """Email stays local when no SMTP host is configured."""
    monkeypatch.delenv('EMAIL_HOST', raising=False)
    importlib.reload(settings)

    assert settings.MAILERS == {'default': {'BACKEND': 'django.core.mail.backends.console.EmailBackend'}}


@pytest.mark.parametrize(('port', 'use_tls', 'use_ssl'), [(587, True, False), (465, False, True), (1025, False, False)])
def test_mailers_smtp_environment(
    monkeypatch: pytest.MonkeyPatch,
    port: int,
    use_tls: bool,
    use_ssl: bool,
) -> None:
    """SMTP environment variables retain their port-based security defaults."""
    monkeypatch.setenv('EMAIL_HOST', 'smtp.example.com')
    monkeypatch.setenv('EMAIL_PORT', str(port))
    monkeypatch.setenv('EMAIL_HOST_USER', 'mailer')
    monkeypatch.setenv('EMAIL_HOST_PASSWORD', 'secret')
    monkeypatch.setenv('EMAIL_TIMEOUT', '15')
    monkeypatch.delenv('EMAIL_USE_TLS', raising=False)
    monkeypatch.delenv('EMAIL_USE_SSL', raising=False)
    importlib.reload(settings)

    assert settings.MAILERS['default'] == {
        'BACKEND': 'django.core.mail.backends.smtp.EmailBackend',
        'OPTIONS': {
            'host': 'smtp.example.com',
            'port': port,
            'username': 'mailer',
            'password': 'secret',
            'use_tls': use_tls,
            'use_ssl': use_ssl,
            'timeout': 15,
        },
    }


def test_mailers_smtp_security_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    """Explicit environment flags override the SMTP port's TLS defaults."""
    monkeypatch.setenv('EMAIL_HOST', 'smtp.example.com')
    monkeypatch.setenv('EMAIL_PORT', '587')
    monkeypatch.setenv('EMAIL_USE_TLS', '0')
    monkeypatch.setenv('EMAIL_USE_SSL', 'yes')
    importlib.reload(settings)

    options = settings.MAILERS['default']['OPTIONS']
    assert options['use_tls'] is False
    assert options['use_ssl'] is True


def test_database_password_uses_mounted_secret_instead_of_inherited_default(monkeypatch, tmp_path):
    """An explicitly configured mounted secret wins over container defaults."""
    secret = tmp_path / 'mounted-db-password'
    secret.write_text('mounted-test-password\n', encoding='utf-8')
    monkeypatch.setenv('DATABASE_PASSWORD_FILE', str(secret))
    monkeypatch.setenv('DATABASE_PASSWORD', 'inherited-default')
    importlib.reload(settings)
    assert settings.DATABASE_PASSWORD == 'mounted-test-password'
    assert settings.DATABASES['default']['PASSWORD'] == 'mounted-test-password'


def test_missing_mounted_database_secret_fails_closed(monkeypatch, tmp_path):
    """A missing secret must not silently switch to an inherited password."""
    monkeypatch.setenv('DATABASE_PASSWORD_FILE', str(tmp_path / 'missing-secret'))
    with pytest.raises(FileNotFoundError):
        importlib.reload(settings)


@pytest.mark.parametrize('host', ['192.0.2.10', 'trustpoint.test'])
def test_csrf_accepts_configured_ip_or_hostname_on_rootless_https_port(monkeypatch, host):
    """A form posted through nginx succeeds with either configured public address."""
    from django.http import HttpResponse
    from django.middleware.csrf import CsrfViewMiddleware, get_token
    from django.test import RequestFactory, override_settings

    monkeypatch.setenv('TP_TLS_IPV4_ADDRESSES', '192.0.2.10')
    monkeypatch.setenv('TP_TLS_DNS_NAMES', 'trustpoint.test')
    monkeypatch.setenv('TP_HTTPS_PORT', '8443')
    importlib.reload(settings)
    with override_settings(
        ALLOWED_HOSTS=settings.ALLOWED_HOSTS,
        CSRF_TRUSTED_ORIGINS=settings.CSRF_TRUSTED_ORIGINS,
        SECURE_PROXY_SSL_HEADER=settings.SECURE_PROXY_SSL_HEADER,
    ):
        factory = RequestFactory()
        seed = factory.get('/')
        token = get_token(seed)
        request = factory.post(
            '/setup_wizard/',
            {'csrfmiddlewaretoken': token},
            HTTP_HOST=f'{host}:8443',
            HTTP_ORIGIN=f'https://{host}:8443',
            HTTP_X_FORWARDED_PROTO='https',
        )
        request.COOKIES['csrftoken'] = seed.META['CSRF_COOKIE']
        middleware = CsrfViewMiddleware(lambda _: HttpResponse())
        middleware.process_request(request)
        assert request.is_secure()
        assert middleware.process_view(request, lambda _: HttpResponse(), (), {}) is None
