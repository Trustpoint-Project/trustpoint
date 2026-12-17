# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the url module."""

import pytest
from django.contrib import admin
from django.http import Http404
from django.test import RequestFactory
from django.urls import resolve, reverse
from home.views import IndexView
from pki.views.issuing_cas import CrlDownloadView
from trustpoint.urls import _debug_media

# ruff: noqa: ANN201, ANN001


class TestUrls:
    """Test cases for the main `urls.py` of the project."""

    def test_admin_url_resolves(self, settings):
        """Test that the admin panel URL resolves correctly to the admin site."""
        if settings.DEBUG:
            url = reverse('admin:index')
            resolver = resolve(url)
            assert resolver.func == admin.site.index

    def test_users_url_included(self):
        """Test that the 'users/' URL pattern is included and resolves to the correct namespace."""
        url = reverse('users:login')
        assert resolve(url).namespace == 'users'

    def test_home_index_url_resolves(self):
        """Test that the home index URL resolves to the correct view."""
        url = reverse('home:index')
        resolver = resolve(url)
        assert resolver.func.view_class == IndexView

    def test_crl_download_url_resolves(self):
        """Test that the CRL download URL pattern resolves to `CrlDownloadView`."""
        url = reverse('crl-download', kwargs={'pk': 1})
        resolver = resolve(url)
        assert resolver.func.view_class == CrlDownloadView

    def test_devices_url_included(self):
        """Test that the 'devices/' URL pattern is included and resolves correctly."""
        url = reverse('devices:devices')
        assert resolve(url).namespace == 'devices'


    def test_est_url_included(self):
        """Test that the 'est/' URL pattern is included and resolves correctly."""
        url = reverse('est:ca-certs-post', kwargs={'domain': 'test-domain', 'cert_profile': 'template'})
        assert resolve(url).namespace == 'est'

    def test_cmp_url_included(self):
        """Test that the 'cmp/' URL pattern is included and resolves to the correct namespace."""
        url = reverse('cmp:req_op', kwargs={'operation': 'initialization'})
        assert resolve(url).namespace == 'cmp'

    def test_jsi18n_url_resolves(self):
        """Test that the JavaScript Catalog (jsi18n) URL resolves correctly."""
        url = reverse('javascript-catalog')
        resolver = resolve(url)
        assert resolver.func.view_class.__name__ == 'JavaScriptCatalog'

    def test_debug_media_blocks_backup_directory(self, settings, tmp_path):
        """Debug media serving must not expose private backup artifacts."""
        settings.MEDIA_ROOT = tmp_path
        (tmp_path / 'backups').mkdir()
        (tmp_path / 'backups' / 'backup_1.dump.gz').write_bytes(b'secret')
        request = RequestFactory().get('/media/backups/backup_1.dump.gz')

        with pytest.raises(Http404):
            _debug_media(request, 'backups/backup_1.dump.gz')
