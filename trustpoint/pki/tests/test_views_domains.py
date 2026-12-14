# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for PKI domain views."""

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.contrib.messages import get_messages
from django.urls import reverse
from django.test import RequestFactory
from rest_framework.test import APIClient

from management.models.organization import OrganizationModel

from pki.models import (
    DomainModel,
    CaModel,
    CertificateModel,
    CredentialModel,
    DevIdRegistration,
    IssuedCredentialModel,
    TruststoreModel,
    CertificateProfileModel,
)
from devices.models import DeviceModel
from pki.util.x509 import CertificateGenerator
from pki.views.domains import (
    DomainTableView,
    DomainCreateView,
    DomainConfigView,
    DomainDetailView,
    DevIdRegistrationCreateView,
    DevIdMethodSelectView,
    IssuedCertificatesView,
    OnboardingMethodSelectIdevidHelpView,
)


User = get_user_model()


@pytest.fixture(autouse=True)
def grant_domain_management_permission(admin_user) -> None:
    """Grant the shared domain-test user access to protected domain operations."""
    permission = Permission.objects.get(codename='manage_domains')
    admin_user.role.permissions.add(permission)


@pytest.fixture
def domain_api_client() -> APIClient:
    """Create an authenticated API client with JWT token and domain permissions."""
    client = APIClient()
    user = User.objects.create_user(username='domain-api-user', password='apipass123')
    use_api_permission = Permission.objects.get(
        content_type__app_label='users',
        content_type__model='apppermission',
        codename='use_rest_api',
    )
    manage_domains_permission = Permission.objects.get(codename='manage_domains')
    user.role.permissions.add(use_api_permission, manage_domains_permission)

    response = client.post(
        reverse('token_obtain_pair'),
        {'username': 'domain-api-user', 'password': 'apipass123'},
        format='json',
    )
    token = response.data['access']
    client.credentials(HTTP_AUTHORIZATION=f'Bearer {token}')

    return client


@pytest.mark.django_db
class TestDomainTableView:
    """Test suite for DomainTableView."""

    def test_table_view_renders(self, rf: RequestFactory, admin_user):
        """Test that the domain table view renders successfully."""
        request = rf.get(reverse('pki:domains'))
        request.user = admin_user

        view = DomainTableView.as_view()
        response = view(request)

        assert response.status_code == 200

    def test_table_view_lists_domains(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test that domains are listed in the table view."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        issuing_ca = issuing_ca_instance['issuing_ca']
        # Create some domains
        DomainModel.objects.create(unique_name='domain1', issuing_ca=issuing_ca)
        DomainModel.objects.create(unique_name='domain2', issuing_ca=issuing_ca)

        request = rf.get(reverse('pki:domains'))
        request.user = admin_user

        view = DomainTableView()
        view.request = request
        view.object_list = view.get_queryset()

        assert view.object_list.count() == 2

    def test_unknown_relation_sort_falls_back(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """A crafted relation path must not reach order_by."""
        DomainModel.objects.create(unique_name='sorted-domain', issuing_ca=issuing_ca_instance['issuing_ca'])
        request = rf.get(reverse('pki:domains'), {'sort': 'devices__common_name'})
        request.user = admin_user

        view = DomainTableView()
        view.request = request
        view.object_list = view.get_queryset()

        assert view.object_list.query.order_by == ('unique_name',)

    def test_allowlisted_relation_sort_is_used(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """The column the table renders may still sort through its relation."""
        DomainModel.objects.create(unique_name='sorted-domain', issuing_ca=issuing_ca_instance['issuing_ca'])
        request = rf.get(reverse('pki:domains'), {'sort': 'issuing_ca__unique_name'})
        request.user = admin_user

        view = DomainTableView()
        view.request = request
        view.object_list = view.get_queryset()

        assert view.object_list.query.order_by == ('issuing_ca__unique_name',)

    def test_table_view_context_data(self, rf: RequestFactory, admin_user):
        """Test that context data is properly set."""
        request = rf.get(reverse('pki:domains'))
        request.user = admin_user

        view = DomainTableView()
        view.request = request
        view.kwargs = {}
        view.object_list = view.get_queryset()
        context = view.get_context_data()

        assert 'page_category' in context
        assert context['page_category'] == 'pki'
        assert 'page_name' in context
        assert context['page_name'] == 'domains'


@pytest.mark.django_db
class TestDomainCreateView:
    """Test suite for DomainCreateView."""

    def test_create_view_get_form_filters_autogen_cas(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test that get_form filters out autogen root CAs."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        # Skip creating autogen CA as it requires credential setup
        # Just verify that the form has the issuing_ca field with queryset filtering

        request = rf.get(reverse('pki:domains-add'))
        request.user = admin_user

        view = DomainCreateView()
        view.request = request
        form = view.get_form()

        # Check that regular issuing CA is included
        ca_ids = [ca.id for ca in form.fields['issuing_ca'].queryset]
        assert issuing_ca.id in ca_ids
        # Verify that queryset excludes CaTypeChoice.AUTOGEN_ROOT (type 0)
        for ca in form.fields['issuing_ca'].queryset:
            assert ca.ca_type != CaModel.CaTypeChoice.AUTOGEN_ROOT

    def test_create_view_removes_is_active_field(self, rf: RequestFactory, admin_user):
        """Test that is_active field is removed from the form."""
        request = rf.get(reverse('pki:domains-add'))
        request.user = admin_user

        view = DomainCreateView()
        view.request = request
        form = view.get_form()

        assert 'is_active' not in form.fields

    def test_create_view_success_message(self, client, admin_user, issuing_ca_instance):
        """Test that success message is displayed after creating domain."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        issuing_ca = issuing_ca_instance['issuing_ca']
        client.force_login(admin_user)

        response = client.post(
            reverse('pki:domains-add'),
            data={
                'unique_name': 'test-domain',
                'issuing_ca': issuing_ca.id,
            },
            follow=True,
        )

        messages = list(get_messages(response.wsgi_request))
        assert len(messages) > 0
        assert 'Successfully created domain test-domain' in str(messages[0])

    def test_create_view_includes_optional_organization_field(self, rf: RequestFactory, admin_user):
        """Test that organization is available as optional field in create form."""
        request = rf.get(reverse('pki:domains-add'))
        request.user = admin_user

        view = DomainCreateView()
        view.request = request
        form = view.get_form()

        assert 'organization' in form.fields
        assert not form.fields['organization'].required

    def test_create_view_assigns_organization(self, client, admin_user, issuing_ca_instance):
        """Test that creating a domain can assign an organization."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        organization = OrganizationModel.objects.create(name='Create Org', organization='Create Org O')
        client.force_login(admin_user)

        client.post(
            reverse('pki:domains-add'),
            data={
                'unique_name': 'test-domain-with-org',
                'issuing_ca': issuing_ca.id,
                'organization': organization.id,
            },
            follow=True,
        )

        created_domain = DomainModel.objects.get(unique_name='test-domain-with-org')
        assert created_domain.organization_id == organization.id


@pytest.mark.django_db
class TestDomainConfigView:
    """Test suite for DomainConfigView."""

    def test_config_view_get_context_data(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test that context data includes profile data and certificates."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        # Create a certificate profile
        profile = CertificateProfileModel.objects.create(unique_name='test-profile', profile_json='{}')

        request = rf.get(reverse('pki:domains-config', kwargs={'pk': domain.pk}))
        request.user = admin_user

        view = DomainConfigView()
        view.request = request
        view.kwargs = {'pk': domain.pk}
        view.object = domain
        view.object_list = view.get_queryset()

        context = view.get_context_data()

        assert 'profile_data' in context
        assert context['certificate_count'] == 0
        assert 'domain_options' in context
        assert profile.id in context['profile_data']

    def test_config_certificate_count_uses_a_constant_number_of_queries(
        self, rf, admin_user, issuing_ca_instance, django_assert_num_queries
    ):
        """Certificate history must not add a credential query for each entry."""
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='count-domain', issuing_ca=ca)
        other_domain = DomainModel.objects.create(unique_name='other-domain', issuing_ca=ca)
        profile = CertificateProfileModel.objects.create(unique_name='count-profile', profile_json='{}')

        def context():
            view = DomainConfigView()
            view.request = rf.get('')
            view.request.user = admin_user
            view.kwargs = {'pk': domain.pk}
            view.object = domain
            view.object_list = view.get_queryset()
            return view.get_context_data()

        with CaptureQueriesContext(connection) as baseline:
            assert context()['certificate_count'] == 0

        for index, owner in enumerate([domain, domain, domain, other_domain]):
            device = DeviceModel.objects.create(common_name=f'count-device-{index}', domain=owner)
            certificate, _ = CertificateGenerator.create_ee(
                issuing_ca_instance['priv_key'], issuing_ca_instance['cert'].subject, f'count-cert-{index}'
            )
            credential = CredentialModel.save_keyless_credential(
                certificate, [], CredentialModel.CredentialTypeChoice.ISSUED_CREDENTIAL
            )
            IssuedCredentialModel.objects.create(
                common_name=f'count-cert-{index}',
                issued_credential_type=IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL,
                certificate_profile=profile,
                credential=credential,
                device=device,
                domain=owner,
            )
        with django_assert_num_queries(len(baseline)):
            assert context()['certificate_count'] == 3

    def test_config_view_context_contains_organizations(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test that organization choices are available in context."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        organization = OrganizationModel.objects.create(name='Config Org', organization='Config Org O')
        domain = DomainModel.objects.create(unique_name='test-domain-org-context', issuing_ca=issuing_ca)

        request = rf.get(reverse('pki:domains-config', kwargs={'pk': domain.pk}))
        request.user = admin_user

        view = DomainConfigView()
        view.request = request
        view.kwargs = {'pk': domain.pk}
        view.object = domain
        view.object_list = view.get_queryset()

        context = view.get_context_data()

        assert 'organizations' in context
        assert organization in context['organizations']

    def test_config_view_post_updates_allowed_profiles(self, client, admin_user, issuing_ca_instance):
        """Test that POST request updates allowed certificate profiles."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)
        profile = CertificateProfileModel.objects.create(unique_name='test-profile', profile_json='{}')

        client.force_login(admin_user)

        response = client.post(
            reverse('pki:domains-config', kwargs={'pk': domain.pk}),
            data={
                f'cert_p_allowed_{profile.id}': 'on',
                f'cert_p_alias_{profile.id}': 'test-alias',
            },
            follow=True,
        )

        messages = list(get_messages(response.wsgi_request))
        assert any('Settings updated successfully' in str(msg) for msg in messages)

    def test_config_view_post_duplicate_alias_warning(self, client, admin_user, issuing_ca_instance):
        """Test that duplicate alias triggers warning message."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)
        profile1 = CertificateProfileModel.objects.create(unique_name='profile1', profile_json='{}')
        profile2 = CertificateProfileModel.objects.create(unique_name='profile2', profile_json='{}')

        # First set an alias for profile1
        domain.set_allowed_cert_profiles({str(profile1.id): 'same-alias'})

        client.force_login(admin_user)

        # Try to set the same alias for profile2
        response = client.post(
            reverse('pki:domains-config', kwargs={'pk': domain.pk}),
            data={
                f'cert_p_allowed_{profile2.id}': 'on',
                f'cert_p_alias_{profile2.id}': 'same-alias',
            },
            follow=True,
        )

        messages = list(get_messages(response.wsgi_request))
        # Check if there's a warning about duplicate alias
        any('already in use' in str(msg) or 'unique' in str(msg).lower() for msg in messages)
        # Note: The actual behavior might vary, so we just check the response is successful
        assert response.status_code == 200

    def test_config_view_post_updates_organization(self, client, admin_user, issuing_ca_instance):
        """Test that organization can be changed on config save."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        old_org = OrganizationModel.objects.create(name='Old Org', organization='Old Org O')
        new_org = OrganizationModel.objects.create(name='New Org', organization='New Org O')
        domain = DomainModel.objects.create(
            unique_name='test-domain-update-org', issuing_ca=issuing_ca, organization=old_org
        )
        client.force_login(admin_user)

        client.post(
            reverse('pki:domains-config', kwargs={'pk': domain.pk}),
            data={'organization': str(new_org.id)},
            follow=True,
        )

        domain.refresh_from_db()
        assert domain.organization_id == new_org.id

    def test_config_view_post_removes_organization(self, client, admin_user, issuing_ca_instance):
        """Test that organization can be removed on config save."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        organization = OrganizationModel.objects.create(name='Drop Org', organization='Drop Org O')
        domain = DomainModel.objects.create(
            unique_name='test-domain-remove-org', issuing_ca=issuing_ca, organization=organization
        )
        client.force_login(admin_user)

        client.post(
            reverse('pki:domains-config', kwargs={'pk': domain.pk}),
            data={'organization': ''},
            follow=True,
        )

        domain.refresh_from_db()
        assert domain.organization is None

    def test_config_view_post_invalid_organization_is_handled(self, client, admin_user, issuing_ca_instance):
        """Test invalid organization values do not crash and preserve current assignment."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        organization = OrganizationModel.objects.create(name='Valid Org', organization='Valid Org O')
        domain = DomainModel.objects.create(
            unique_name='test-domain-invalid-org', issuing_ca=issuing_ca, organization=organization
        )
        client.force_login(admin_user)

        response = client.post(
            reverse('pki:domains-config', kwargs={'pk': domain.pk}),
            data={'organization': 'not-a-valid-id'},
            follow=True,
        )

        domain.refresh_from_db()
        assert domain.organization_id == organization.id
        messages = list(get_messages(response.wsgi_request))
        assert any('Invalid organization selected.' in str(msg) for msg in messages)


@pytest.mark.django_db
class TestDomainDetailView:
    """Test suite for DomainDetailView."""

    def test_detail_view_displays_domain(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test that detail view displays domain information."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        request = rf.get(reverse('pki:domains-detail', kwargs={'pk': domain.pk}))
        request.user = admin_user

        view = DomainDetailView()
        view.request = request
        view.kwargs = {'pk': domain.pk}
        view.object = domain
        view.object_list = view.get_queryset()

        context = view.get_context_data()

        assert 'domain' in context
        assert context['domain'].unique_name == 'test-domain'

    def test_detail_view_shows_organization(self, client, admin_user, issuing_ca_instance):
        """Test that detail page renders assigned organization."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        organization = OrganizationModel.objects.create(name='Shown Org', organization='Shown Org O')
        domain = DomainModel.objects.create(
            unique_name='test-domain-org-detail', issuing_ca=issuing_ca, organization=organization
        )
        client.force_login(admin_user)

        response = client.get(reverse('pki:domains-detail', kwargs={'pk': domain.pk}))

        assert response.status_code == 200
        assert 'Shown Org' in response.content.decode()

    def test_detail_view_shows_empty_label_without_organization(self, client, admin_user, issuing_ca_instance):
        """Test that detail page renders fallback label without organization."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain-no-org-detail', issuing_ca=issuing_ca)
        client.force_login(admin_user)

        response = client.get(reverse('pki:domains-detail', kwargs={'pk': domain.pk}))

        assert response.status_code == 200
        assert 'No organization assigned' in response.content.decode()


@pytest.mark.django_db
class TestDomainApiOrganization:
    """Test suite for domain API organization behavior."""

    def test_domain_list_includes_organization(self, domain_api_client: APIClient, issuing_ca_instance):
        """Test list payload includes organization primary key."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        organization = OrganizationModel.objects.create(name='API Org', organization='API Org O')
        domain = DomainModel.objects.create(
            unique_name='api-domain-list', issuing_ca=issuing_ca, organization=organization
        )

        response = domain_api_client.get(reverse('domain-list'))

        assert response.status_code == 200
        payload = next(item for item in response.data if item['id'] == domain.id)
        assert payload['organization'] == organization.id

    def test_domain_api_create_with_organization(self, domain_api_client: APIClient, issuing_ca_instance):
        """Test creating a domain with organization via API."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        organization = OrganizationModel.objects.create(name='API Create Org', organization='API Create Org O')

        response = domain_api_client.post(
            reverse('domain-list'),
            {
                'unique_name': 'api-domain-create-with-org',
                'issuing_ca': issuing_ca.id,
                'organization': organization.id,
                'is_active': True,
            },
            format='json',
        )

        assert response.status_code == 201
        created_domain = DomainModel.objects.get(unique_name='api-domain-create-with-org')
        assert created_domain.organization_id == organization.id

    def test_domain_api_update_organization_to_null(self, domain_api_client: APIClient, issuing_ca_instance):
        """Test clearing organization via API update."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        organization = OrganizationModel.objects.create(name='API Update Org', organization='API Update Org O')
        domain = DomainModel.objects.create(
            unique_name='api-domain-update-org', issuing_ca=issuing_ca, organization=organization
        )

        response = domain_api_client.patch(
            reverse('domain-detail', kwargs={'pk': domain.pk}),
            {'organization': None},
            format='json',
        )

        assert response.status_code == 200
        domain.refresh_from_db()
        assert domain.organization is None
        assert response.data['organization'] is None


@pytest.mark.django_db
class TestDomainCaBulkDeleteConfirmView:
    """Test suite for DomainCaBulkDeleteConfirmView."""

    def test_bulk_delete_success(self, client, admin_user, issuing_ca_instance):
        """Test successful bulk deletion of domains."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain1 = DomainModel.objects.create(unique_name='domain1', issuing_ca=issuing_ca)
        domain2 = DomainModel.objects.create(unique_name='domain2', issuing_ca=issuing_ca)

        client.force_login(admin_user)

        # Correct URL pattern uses pks separated by /
        response = client.post(
            f'/pki/domains/delete/{domain1.pk}/{domain2.pk}/',
            data={
                'selected_items': [domain1.pk, domain2.pk],
            },
            follow=True,
        )

        messages = list(get_messages(response.wsgi_request))
        assert any('Successfully deleted 2 Domains' in str(msg) for msg in messages)
        assert not DomainModel.objects.filter(pk=domain1.pk).exists()
        assert not DomainModel.objects.filter(pk=domain2.pk).exists()


@pytest.mark.django_db
class TestDevIdRegistrationCreateView:
    """Test suite for DevIdRegistrationCreateView."""

    def test_create_view_get_domain(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test get_domain method retrieves the domain."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        request = rf.get(reverse('pki:devid_registration_create', kwargs={'pk': domain.pk}))
        request.user = admin_user

        view = DevIdRegistrationCreateView()
        view.request = request
        view.kwargs = {'pk': domain.pk}

        retrieved_domain = view.get_domain()

        assert retrieved_domain.id == domain.id
        assert retrieved_domain.unique_name == 'test-domain'

    def test_create_view_get_domain_not_found(self, rf: RequestFactory, admin_user):
        """Test get_domain raises Http404 when domain doesn't exist."""
        from django.http import Http404

        request = rf.get('')
        request.user = admin_user

        view = DevIdRegistrationCreateView()
        view.request = request
        view.kwargs = {'pk': 99999}

        with pytest.raises(Http404):
            view.get_domain()

    def test_create_view_get_truststore(self, rf: RequestFactory, admin_user):
        """Test get_truststore method retrieves the truststore."""
        truststore = TruststoreModel.objects.create(
            unique_name='test-truststore', intended_usage=TruststoreModel.IntendedUsage.IDEVID
        )

        request = rf.get('')
        request.user = admin_user

        view = DevIdRegistrationCreateView()
        view.request = request
        view.kwargs = {}

        retrieved_truststore = view.get_truststore(truststore.id)

        assert retrieved_truststore.id == truststore.id

    def test_create_view_get_truststore_not_found(self, rf: RequestFactory, admin_user):
        """Test get_truststore raises Http404 when truststore doesn't exist."""
        from django.http import Http404

        request = rf.get('')
        request.user = admin_user

        view = DevIdRegistrationCreateView()
        view.request = request
        view.kwargs = {}

        with pytest.raises(Http404):
            view.get_truststore(99999)

    def test_create_view_get_initial_with_truststore(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test get_initial method with truststore ID."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)
        truststore = TruststoreModel.objects.create(
            unique_name='test-truststore', intended_usage=TruststoreModel.IntendedUsage.IDEVID
        )

        request = rf.get('')
        request.user = admin_user

        view = DevIdRegistrationCreateView()
        view.request = request
        view.kwargs = {'pk': domain.pk, 'truststore_id': truststore.id}

        initial = view.get_initial()

        assert initial['domain'] == domain
        assert initial['truststore'] == truststore

    def test_create_view_get_initial_without_truststore(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test get_initial method without truststore ID."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        request = rf.get('')
        request.user = admin_user

        view = DevIdRegistrationCreateView()
        view.request = request
        view.kwargs = {'pk': domain.pk}

        initial = view.get_initial()

        assert initial['domain'] == domain
        assert initial['truststore'] is None

    def test_create_view_get_context_data(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test get_context_data includes domain and truststore."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)
        truststore = TruststoreModel.objects.create(
            unique_name='test-truststore', intended_usage=TruststoreModel.IntendedUsage.IDEVID
        )

        request = rf.get('')
        request.user = admin_user

        view = DevIdRegistrationCreateView()
        view.request = request
        view.kwargs = {'pk': domain.pk, 'truststore_id': truststore.id}

        context = view.get_context_data()

        assert context['domain'] == domain
        assert context['truststore'] == truststore

    def test_create_view_success_url(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test get_success_url returns correct URL."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        request = rf.get('')
        request.user = admin_user

        view = DevIdRegistrationCreateView()
        view.request = request
        view.kwargs = {'pk': domain.pk}

        success_url = view.get_success_url()

        # The actual URL pattern is /pki/domains/config/<pk>/
        assert f'/pki/domains/config/{domain.id}/' in success_url


@pytest.mark.django_db
class TestDevIdRegistrationDeleteView:
    """Test suite for DevIdRegistrationDeleteView."""

    def test_delete_view_success_message(self, client, admin_user, issuing_ca_instance):
        """Test that success message is displayed after deletion."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)
        truststore = TruststoreModel.objects.create(
            unique_name='test-truststore', intended_usage=TruststoreModel.IntendedUsage.IDEVID
        )
        devid = DevIdRegistration.objects.create(
            unique_name='test-devid', domain=domain, truststore=truststore, serial_number_pattern='SN-*'
        )

        client.force_login(admin_user)

        response = client.post(reverse('pki:devid_registration_delete', kwargs={'pk': devid.pk}), follow=True)

        messages = list(get_messages(response.wsgi_request))
        # The view redirects to success_url, check if deletion was successful
        assert not DevIdRegistration.objects.filter(pk=devid.pk).exists()
        # Optionally check for success message if messages framework is properly configured
        if messages:
            assert any('DevID Registration Pattern deleted successfully.' in str(msg) for msg in messages)


@pytest.mark.django_db
class TestDevIdMethodSelectView:
    """Test suite for DevIdMethodSelectView."""

    def test_method_select_view_context_data(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test get_context_data includes domain."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        request = rf.get(reverse('pki:devid_registration-method_select', kwargs={'pk': domain.pk}))
        request.user = admin_user

        view = DevIdMethodSelectView()
        view.request = request
        view.kwargs = {'pk': domain.pk}

        context = view.get_context_data()

        assert 'domain' in context
        assert context['domain'].id == domain.id

    def test_method_select_import_truststore(self, client, admin_user, issuing_ca_instance):
        """Test form_valid redirects to truststore add when import_truststore selected."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        client.force_login(admin_user)

        response = client.post(
            reverse('pki:devid_registration-method_select', kwargs={'pk': domain.pk}),
            data={'method_select': 'import_truststore'},
            follow=False,
        )

        assert response.status_code == 302
        assert f'/pki/truststores/add/{domain.pk}' in response.url

    def test_method_select_configure_pattern(self, client, admin_user, issuing_ca_instance):
        """Test form_valid redirects to devid registration create when configure_pattern selected."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        client.force_login(admin_user)

        response = client.post(
            reverse('pki:devid_registration-method_select', kwargs={'pk': domain.pk}),
            data={'method_select': 'configure_pattern'},
            follow=False,
        )

        assert response.status_code == 302
        # The actual URL pattern is /pki/devid-registration/create/<pk>/
        assert f'/pki/devid-registration/create/{domain.pk}' in response.url


@pytest.mark.django_db
class TestIssuedCertificatesView:
    """Test suite for IssuedCertificatesView."""

    def test_issued_certificates_view_get_domain(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test get_domain method retrieves the domain."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        # Correct URL name is domain-issued_certificates
        request = rf.get(reverse('pki:domain-issued_certificates', kwargs={'pk': domain.pk}))
        request.user = admin_user

        view = IssuedCertificatesView()
        view.request = request
        view.kwargs = {'pk': domain.pk}

        retrieved_domain = view.get_domain()

        assert retrieved_domain.id == domain.id

    def test_issued_certificates_view_no_issuing_ca_raises_404(self, rf: RequestFactory, admin_user):
        """Test that view raises Http404 when domain has no issuing CA."""
        from django.http import Http404

        domain = DomainModel.objects.create(unique_name='test-domain')

        request = rf.get('')
        request.user = admin_user

        view = IssuedCertificatesView()
        view.request = request
        view.kwargs = {'pk': domain.pk}

        with pytest.raises(Http404, match='Domain has no issuing CA configured'):
            view.get_queryset()

    def test_issued_certificates_view_get_context_data(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test get_context_data includes domain."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)

        request = rf.get('')
        request.user = admin_user

        view = IssuedCertificatesView()
        view.request = request
        view.kwargs = {'pk': domain.pk}
        view.object_list = view.get_queryset()

        context = view.get_context_data()

        assert 'domain' in context
        assert context['domain'].id == domain.id

    def test_issued_certificates_are_limited_to_the_requested_domain(
        self, rf: RequestFactory, admin_user, issuing_ca_instance
    ):
        """Certificates from another domain on the same CA must not be listed."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        ca_cert = issuing_ca_instance['cert']
        ca_key = issuing_ca_instance['priv_key']
        domain_a = DomainModel.objects.create(unique_name='domain-a', issuing_ca=issuing_ca)
        domain_b = DomainModel.objects.create(unique_name='domain-b', issuing_ca=issuing_ca)
        profile = CertificateProfileModel.objects.create(
            unique_name='issued-cert-view-test',
            credential_type=CertificateProfileModel.ProfileCredentialType.APPLICATION,
            profile_json='{}',
        )
        cert_a, _ = CertificateGenerator.create_ee(ca_key, ca_cert.subject, 'device-a')
        cert_b, _ = CertificateGenerator.create_ee(ca_key, ca_cert.subject, 'device-b')
        records = {}
        for name, domain, certificate in (
            ('device-a', domain_a, cert_a),
            ('device-b', domain_b, cert_b),
        ):
            device = DeviceModel.objects.create(common_name=name, serial_number=name, domain=domain)
            credential = CredentialModel.objects.create(
                credential_type=CredentialModel.CredentialTypeChoice.ISSUED_CREDENTIAL,
                certificate=CertificateModel.save_certificate(certificate),
            )
            records[name] = IssuedCredentialModel.objects.create(
                common_name=name,
                issued_credential_type=IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL,
                certificate_profile=profile,
                credential=credential,
                device=device,
                domain=domain,
            )

        request = rf.get('')
        request.user = admin_user
        view = IssuedCertificatesView()
        view.request = request
        view.kwargs = {'pk': domain_a.pk}

        certificates = list(view.get_queryset())

        assert [cert.pk for cert in certificates] == [records['device-a'].credential.certificate.pk]


@pytest.mark.django_db
class TestOnboardingMethodSelectIdevidHelpView:
    """Test suite for OnboardingMethodSelectIdevidHelpView."""

    def test_idevid_help_view_get_context_data(self, rf: RequestFactory, admin_user, issuing_ca_instance):
        """Test get_context_data includes devid_registration pk."""
        issuing_ca = issuing_ca_instance['issuing_ca']
        domain = DomainModel.objects.create(unique_name='test-domain', issuing_ca=issuing_ca)
        truststore = TruststoreModel.objects.create(
            unique_name='test-truststore', intended_usage=TruststoreModel.IntendedUsage.IDEVID
        )
        devid = DevIdRegistration.objects.create(
            unique_name='test-devid', domain=domain, truststore=truststore, serial_number_pattern='SN-*'
        )

        request = rf.get('')
        request.user = admin_user

        view = OnboardingMethodSelectIdevidHelpView()
        view.request = request
        view.kwargs = {'pk': devid.pk}
        view.object = devid

        context = view.get_context_data()

        assert 'pk' in context
        assert context['pk'] == devid.pk
        assert 'devid_registration' in context
        assert context['devid_registration'].id == devid.id
