# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the Organization management views."""

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.contrib.messages import get_messages
from django.core.management import call_command
from django.test import Client, TestCase
from django.urls import reverse

from management.models.organization import OrganizationModel
from pki.models import DomainModel
from users.models import GroupProfile

User = get_user_model()


class DefaultOrganizationTest(TestCase):
    """Tests for the default Trustpoint organization."""

    def test_create_command_preserves_existing_organization_attributes(self) -> None:
        """Rerunning the initializer preserves the operator's organization."""
        OrganizationModel.objects.create(
            pk=1, name='Site organization', organization='Site', organization_unit='Operations'
        )

        call_command('create_organization')

        organization = OrganizationModel.objects.get(pk=1)
        assert organization.name == 'Site organization'
        assert organization.organization == 'Site'
        assert organization.organization_unit == 'Operations'

    def test_user_creation_creates_default_organization_attributes(self) -> None:
        """User creation populates the default organization when it creates it."""
        user = User.objects.create_user(username='default-org-user')

        assert user.organization.organization_unit == 'Industrial Security'
        assert user.organization.state == 'BW'
        assert user.organization.locality == 'Freudenstadt'


def _create_admin_group() -> Group:
    group, _ = Group.objects.get_or_create(name='Admin')
    GroupProfile.objects.get_or_create(group=group, defaults={'grants_staff': True, 'grants_superuser': True})
    return group


class OrganizationTableViewTest(TestCase):
    """Tests for the organization list view."""

    def setUp(self) -> None:
        self.client = Client()
        self.url = reverse('management:organization')
        admin_group = _create_admin_group()
        self.admin_user = User.objects.create_user(username='admin', password='pass', role=admin_group)
        self.client.force_login(self.admin_user)

    def test_get_returns_200(self) -> None:
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)


class OrganizationCreateViewTest(TestCase):
    """Tests for organization creation."""

    def setUp(self) -> None:
        self.client = Client()
        self.url = reverse('management:add_organization')
        admin_group = _create_admin_group()
        self.admin_user = User.objects.create_user(username='admin', password='pass', role=admin_group)
        self.client.force_login(self.admin_user)

    def test_get_returns_200(self) -> None:
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)

    def test_create_organization_success(self) -> None:
        response = self.client.post(
            self.url,
            {
                'name': 'Example Org',
                'organization': 'Example Org',
                'organization_unit': 'Security',
                'country': 'DE',
                'state': 'Berlin',
                'locality': 'Berlin',
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(OrganizationModel.objects.filter(name='Example Org').exists())
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('Example Org' in str(m) for m in messages))


class OrganizationEditViewTest(TestCase):
    """Tests for organization editing."""

    def setUp(self) -> None:
        self.client = Client()
        admin_group = _create_admin_group()
        self.admin_user = User.objects.create_user(username='admin', password='pass', role=admin_group)
        self.organization = OrganizationModel.objects.create(
            name='Old Name',
            organization='Old Name',
            organization_unit='IT',
            country='DE',
            state='Berlin',
            locality='Berlin',
        )
        self.url = reverse('management:edit_organization', kwargs={'pk': self.organization.pk})
        self.client.force_login(self.admin_user)

    def test_get_returns_200(self) -> None:
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)

    def test_get_shows_hint_without_associated_domains(self) -> None:
        response = self.client.get(self.url)
        self.assertContains(response, 'Associated Domains')
        self.assertContains(response, 'No domains are associated with this organization.')

    def test_get_lists_associated_domains(self) -> None:
        domain = DomainModel.objects.create(unique_name='linked-domain', organization=self.organization)
        response = self.client.get(self.url)
        self.assertContains(response, 'linked-domain')
        self.assertContains(response, reverse('pki:domains-config', kwargs={'pk': domain.pk}))
        self.assertNotContains(response, 'No domains are associated with this organization.')

    def test_create_form_has_no_associated_domains_section(self) -> None:
        response = self.client.get(reverse('management:add_organization'))
        self.assertNotContains(response, 'Associated Domains')

    def test_edit_organization_success(self) -> None:
        response = self.client.post(
            self.url,
            {
                'name': 'New Name',
                'organization': 'New Name',
                'organization_unit': 'Ops',
                'country': 'DE',
                'state': 'Hamburg',
                'locality': 'Hamburg',
            },
        )
        self.assertEqual(response.status_code, 302)
        self.organization.refresh_from_db()
        self.assertEqual(self.organization.name, 'New Name')
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('New Name' in str(m) for m in messages))


class OrganizationDeleteViewTest(TestCase):
    """Tests for organization deletion."""

    def setUp(self) -> None:
        self.client = Client()
        admin_group = _create_admin_group()
        self.admin_user = User.objects.create_user(username='admin', password='pass', role=admin_group)
        self.organization = OrganizationModel.objects.create(
            name='Delete Me',
            organization='Delete Me',
            country='DE',
        )
        self.url = reverse('management:delete_organization', kwargs={'pk': self.organization.pk})
        self.client.force_login(self.admin_user)

    def test_delete_organization_success(self) -> None:
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, 302)
        self.assertFalse(OrganizationModel.objects.filter(pk=self.organization.pk).exists())
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('Delete Me' in str(m) for m in messages))
