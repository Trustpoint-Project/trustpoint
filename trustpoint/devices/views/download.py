# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for downloading device credentials and certificates."""

import io
import logging
from typing import Any, cast
from urllib.parse import urlencode

from cryptography import x509
from django.contrib import messages
from django.contrib.auth.decorators import login_not_required
from django.core.exceptions import PermissionDenied
from django.db import DataError, transaction
from django.http import FileResponse, Http404, HttpResponse, HttpResponseBase
from django.http.request import HttpRequest
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.decorators import method_decorator
from django.utils.translation import gettext_lazy
from django.views.generic.base import RedirectView
from django.views.generic.detail import DetailView
from trustpoint_core.archiver import Archiver
from trustpoint_core.serializer import CertificateCollectionSerializer, CredentialFileFormat

from devices.forms import (
    CredentialDownloadForm,
)

# noinspection PyUnresolvedReferences
from devices.models import RemoteDeviceCredentialDownloadModel
from pki.models import CaModel, IssuedCredentialModel
from pki.models.certificate import CertificateModel
from pki.models.credential import CredentialModel
from pki.services.certificate_download import certificate_chain, certificate_filename
from pki.views.certificates import CertificateViewPermissionMixin
from trustpoint.page_context import (
    DEVICES_PAGE_CATEGORY,
    DEVICES_PAGE_DEVICES_SUBCATEGORY,
    PageContextMixin,
)
from trustpoint.views.base import UserPermissionRequiredMixin, safe_next_url
from users.permissions import AppPermissions

logger = logging.getLogger(__name__)

DeviceWithoutDomainErrorMsg = gettext_lazy('Device does not have an associated domain.')
NamedCurveMissingForEccErrorMsg = gettext_lazy('Failed to retrieve named curve for ECC algorithm.')
ActiveTrustpointTlsServerCredentialModelMissingErrorMsg = gettext_lazy(
    'No active trustpoint TLS server credential found.'
)

# This only occurs if no domain is configured
PublicKeyInfoMissingErrorMsg = DeviceWithoutDomainErrorMsg

DEPLOYMENT_DELETE_WARNING = b"""The files in this archive contain private key material and must be handled as secrets.

1. Deploy the credential on the target endpoint.
2. Verify that the endpoint works with the new credential.
3. Delete this archive and the extracted files from this system, including copies in download folders or backups.

Do not store the private key and its password together. The download password is not included in this archive.
"""

README_TEMPLATE = """# Trustpoint credential bundle: {common_name}

## Credential

| Field | Value |
| --- | --- |
{metadata}

> **Delete this archive and all extracted files after the credential has been deployed and verified.**
> Do not leave private key material in download folders, shared drives, or backups.

## Contents

| File | Description |
| --- | --- |
| `credential_bundle.pem` | Private key, end-entity certificate and full chain in one PEM file. |
| `private_key.pem` | Private key in encrypted PKCS#8 PEM format. |
| `private_key.der` | Private key in encrypted PKCS#8 DER format. |
| `certificate.pem` | End-entity certificate in PEM format. |
| `certificate.der` | End-entity certificate in DER format. |
| `full_chain.pem` | End-entity certificate and issuer chain, root CA last when complete. |
| `full_chain.p7b` | Same certificates as PKCS#7 DER. The order is not guaranteed. |
| `certificate_chain.pem` | Issuer chain only, root CA last when complete. |
| `certificate_chain.p7b` | Issuer chain only as PKCS#7 DER. The order is not guaranteed. |
| `crls/*.pem` | Active CRLs of the issuing CAs, when available. |

Bundled CRLs are the CAs' current active CRLs. They can be expired; check their `nextUpdate` before deployment.

The private key is encrypted with the password chosen during download. The password is not part of this archive.

## Import examples

Create a PKCS#12 file from the PEM files with OpenSSL:

```sh
openssl pkcs12 -export -out credential.p12 \\
  -inkey private_key.pem -in certificate.pem -certfile certificate_chain.pem
```

For Windows, use the separate `.p12` or `.pfx` download from Trustpoint with the password chosen during download.
"""


class DownloadTokenRequiredAuthenticationMixin:
    """Mixin which checks the token included in the URL for browser download views."""

    credential_download: RemoteDeviceCredentialDownloadModel

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        """Checks the validity of the token included in the URL for browser download views and redirects if invalid.

        Args:
            request: The django request object.
            *args: Positional arguments passed to super().dispatch().
            **kwargs: Keyword arguments passed to super().dispatch().

        Returns:
            A Django HttpResponseBase object.
        """
        super_dispatch = getattr(super(), 'dispatch', None)
        if not callable(super_dispatch):
            err_msg = 'Internal server error. Failed to get super().dispatch().'
            raise Http404(err_msg)

        credential_id = kwargs.get('pk')
        if not isinstance(credential_id, int) or not 1 <= credential_id <= 2**31 - 1:
            messages.warning(request, 'Invalid download token.')
            return redirect('devices:browser_login')
        try:
            self.credential_download = RemoteDeviceCredentialDownloadModel.objects.get(
                issued_credential_model=credential_id
            )
        except (RemoteDeviceCredentialDownloadModel.DoesNotExist, DataError, OverflowError):
            messages.warning(request, 'Invalid download token.')
            return redirect('devices:browser_login')

        token = request.GET.get('token') or request.session.get(
            RemoteDeviceCredentialDownloadModel.download_token_session_key(
                self.credential_download.issued_credential_model_id
            )
        )
        if not token or not self.credential_download.check_token(token):
            messages.warning(request, 'Invalid download token.')
            return redirect('devices:browser_login')

        return cast('HttpResponseBase', super_dispatch(request, *args, **kwargs))


class AbstractDeviceBaseCredentialDownloadView(PageContextMixin, DetailView[IssuedCredentialModel]):
    """View to download a password protected application credential in the desired format.

    Inherited by the domain and application credential download views. It is not intended for direct use.
    """

    http_method_names = ('get', 'post')

    model = IssuedCredentialModel
    queryset = IssuedCredentialModel.objects.select_related('certificate_profile')
    template_name = 'devices/credentials/credential_download.html'
    context_object_name = 'credential'

    form_class = CredentialDownloadForm

    is_browser_download = False

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds information about the credential to the context.

        Args:
            **kwargs: Keyword arguments are passed to super().get_context_data(**kwargs).

        Returns:
            The context data for the view.
        """
        context = super().get_context_data(**kwargs)
        issued_credential = self.object
        credential = issued_credential.credential

        if credential.credential_type != CredentialModel.CredentialTypeChoice.ISSUED_CREDENTIAL:  # sanity check
            err_msg = 'Credential is not an issued credential.'
            raise Http404(err_msg)

        cert_profile_name = issued_credential.issued_using_cert_profile

        domain_credential_value = IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL.value
        application_credential_value = IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL.value

        if issued_credential.issued_credential_type == domain_credential_value:
            context['credential_type'] = cert_profile_name

        elif issued_credential.issued_credential_type == application_credential_value:
            context['credential_type'] = cert_profile_name + ' Credential'

        else:
            err_msg = 'Unknown IssuedCredentialType'
            raise Http404(err_msg)

        context['FileFormat'] = CredentialFileFormat.__members__
        context['is_browser_dl'] = self.is_browser_download
        context['show_browser_dl'] = not self.is_browser_download
        context['issued_credential'] = issued_credential
        context['suggested_password'] = CredentialDownloadForm.get_suggested_password()

        if 'form' not in kwargs:
            context['form'] = self.form_class()
        else:
            context['form'] = kwargs['form']

        context['browser_otp_url'] = f'devices:{self.page_name}_browser_otp_view'
        next_url = safe_next_url(self.request)
        if not next_url and issued_credential.device_id:
            next_url = reverse('home:device', kwargs={'pk': issued_credential.device_id})
        context['back_url'] = next_url or reverse('devices:devices')

        return context

    def _readme(self, certificate: x509.Certificate) -> bytes:
        """Build a README with the credential-specific metadata."""
        device = self.object.device
        domain = self.object.domain
        rows = {
            'Common name': self.object.common_name,
            'Credential type': self.object.get_issued_credential_type_display(),
            'Certificate profile': self.object.issued_using_cert_profile,
            'Device': device.common_name,
            'Device serial number': device.serial_number,
            'Domain': domain.unique_name if domain is not None else '-',
            'Certificate serial number': f'{certificate.serial_number:X}',
            'Valid from': certificate.not_valid_before_utc.isoformat(),
            'Valid until': certificate.not_valid_after_utc.isoformat(),
        }

        def cell(value: object) -> str:
            return str(value).replace('|', r'\|').replace('\n', ' ')

        metadata = '\n'.join(f'| {cell(label)} | {cell(value)} |' for label, value in rows.items())
        return README_TEMPLATE.format(common_name=cell(self.object.common_name), metadata=metadata).encode()

    @staticmethod
    def _crl_files(issuer_models: list[CertificateModel]) -> dict[str, bytes]:
        """Return the active CRL of every CA in the issuer chain, if one exists."""
        crl_files = {}
        for issuer in issuer_models:
            ca = (
                CaModel.objects.filter(credential__certificate=issuer).first()
                or CaModel.objects.filter(certificate=issuer).first()
            )
            crl = ca.get_active_crl() if ca else None
            if crl is not None:
                crl_files[f'crls/crl-{certificate_filename(issuer, ".pem")}'] = crl.crl_pem.encode()
        return crl_files

    def post(self, _request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Processing the valid form data.

        This will use the contained form data to start the download process of the desired file.

        Args:
            _request: The django request object.
            *_args: Positional arguments are discarded.
            **_kwargs: Keyword arguments are discarded.

        Returns:
            If successful, this will start the file download. Otherwise, a Http404 will be raised and displayed.
        """
        self.object = self.get_object()
        form = self.form_class(self.request.POST)

        if form.is_valid():
            password = form.cleaned_data['password'].encode()
            requested_format = self.request.POST.get('file_format')

            # PFX is PKCS#12 with the Windows file extension.
            if requested_format == 'pfx':
                file_format = CredentialFileFormat.PKCS12
                file_extension = '.pfx'
            else:
                try:
                    file_format = CredentialFileFormat(requested_format)
                except ValueError as exception:
                    err_msg = gettext_lazy('Unknown file format.')
                    raise Http404(err_msg) from exception
                file_extension = file_format.file_extension

            credential_model = self.object.credential
            credential_serializer = credential_model.get_credential_serializer()

            private_key_serializer = credential_serializer.get_private_key_serializer()
            certificate_serializer = credential_serializer.get_certificate_serializer()
            certificate_model = credential_model.certificate
            if not private_key_serializer or not certificate_serializer or certificate_model is None:
                raise Http404

            credential_type_name = (
                self.object.issued_using_cert_profile.replace(' ', '-').lower().replace('-credential', '')
            )

            if file_format == CredentialFileFormat.PKCS12:
                file_stream_data = io.BytesIO(
                    credential_serializer.as_pkcs12(
                        password=password,
                        friendly_name=self.object.common_name.encode(),
                    )
                )

            elif file_format in (CredentialFileFormat.PEM_ZIP, CredentialFileFormat.PEM_TAR_GZ):
                # Follow issuer links so the exported chain always ends with the root CA. Stored chains are the
                # fallback and are kept issuer-first like the issuer links.
                try:
                    issuer_models = list(certificate_chain(certificate_model))
                except ValueError:
                    # A broken or cyclic issuer link must not block the download.
                    logger.warning(
                        'Falling back to the stored certificate chain for credential %s.',
                        self.object.pk,
                        exc_info=True,
                    )
                    issuer_models = []
                issuer_certificates = [
                    issuer.get_certificate_serializer().as_crypto() for issuer in issuer_models
                ] or list(credential_serializer.additional_certificates)
                full_chain = [certificate_serializer.as_crypto(), *issuer_certificates]
                chain_collection = CertificateCollectionSerializer(full_chain[1:])
                full_chain_collection = CertificateCollectionSerializer(full_chain)

                data_to_archive = {
                    'Please delete files after deployment.txt': DEPLOYMENT_DELETE_WARNING,
                    'README.md': self._readme(certificate_serializer.as_crypto()),
                    'credential_bundle.pem': (
                        private_key_serializer.as_pkcs8_pem(password=password) + full_chain_collection.as_pem()
                    ),
                    'private_key.pem': private_key_serializer.as_pkcs8_pem(password=password),
                    'private_key.der': private_key_serializer.as_pkcs8_der(password=password),
                    'certificate.pem': certificate_serializer.as_pem(),
                    'certificate.der': certificate_serializer.as_der(),
                    'full_chain.pem': full_chain_collection.as_pem(),
                    'full_chain.p7b': full_chain_collection.as_pkcs7_der(),
                    'certificate_chain.pem': chain_collection.as_pem(),
                    'certificate_chain.p7b': chain_collection.as_pkcs7_der(),
                }
                data_to_archive.update(self._crl_files(issuer_models))

                if file_format == CredentialFileFormat.PEM_ZIP:
                    file_data = Archiver.archive_zip(data_to_archive=data_to_archive)
                else:
                    file_data = Archiver.archive_tar_gz(data_to_archive=data_to_archive)
                file_stream_data = io.BytesIO(file_data)

            else:
                err_msg = gettext_lazy('Unknown file format.')
                raise Http404(err_msg)

            response = FileResponse(
                file_stream_data,
                content_type=file_format.mime_type,
                as_attachment=True,
                filename=f'trustpoint-{credential_type_name}-credential{file_extension}',
            )
            response['Cache-Control'] = 'no-store'
            if self.is_browser_download and hasattr(self, 'credential_download'):
                # The URL token must not be usable for a second private-key download.
                self.credential_download.consume_token()

            return cast('HttpResponse', response)

        return self.render_to_response(self.get_context_data(form=form))


class DeviceManualCredentialDownloadView(UserPermissionRequiredMixin, AbstractDeviceBaseCredentialDownloadView):
    """View to download a password protected domain or application credential in the desired format."""

    permission_required = AppPermissions.DOWNLOAD_CREDENTIALS
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def post(self, _request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Handle POST requests for manual credential download."""
        if not _request.user.has_perm(AppPermissions.DOWNLOAD_CREDENTIALS):
            raise PermissionDenied

        return super().post(_request, *_args, **_kwargs)


@method_decorator(login_not_required, name='dispatch')
class DeviceBrowserCredentialDownloadView(
    DownloadTokenRequiredAuthenticationMixin, AbstractDeviceBaseCredentialDownloadView
):
    """View to download a password protected domain or app credential in the desired format from a remote client."""

    is_browser_download = True

    @transaction.atomic
    def post(self, _request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Serialize token validation and the private-key response for one-time delivery."""
        session_key = RemoteDeviceCredentialDownloadModel.download_token_session_key(
            self.credential_download.issued_credential_model_id
        )
        token = _request.GET.get('token') or _request.session.get(session_key, '')
        locked = (
            RemoteDeviceCredentialDownloadModel.objects.select_for_update()
            .filter(pk=self.credential_download.pk)
            .first()
        )
        if locked is None or not locked.check_token(token):
            messages.warning(_request, 'Invalid download token.')
            return redirect('devices:browser_login')

        self.credential_download = locked
        response = super().post(_request, *args, **kwargs)
        if isinstance(response, FileResponse):
            # Keep the token in the session while the password form is re-rendered.
            _request.session.pop(session_key, None)
        return response


#  ----------------------------------- Certificate Lifecycle Management - Downloads ------------------------------------


class AbstractDownloadPageDispatcherView(PageContextMixin, RedirectView):
    """Redirects depending on the type of credential, that is if a private key is available or not."""

    http_method_names = ('get',)

    model: type[IssuedCredentialModel] = IssuedCredentialModel
    permanent = False

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_redirect_url(self, *_args: Any, **kwargs: Any) -> str:
        """Gets the redirection URL depending on the type credential, that is if a private key is available or not.

        Args:
            *_args: Positional arguments are discarded.
            **kwargs: The pk parameter is retrieved and expected to be there.

        Returns:
            The redirect URL.
        """
        pk = kwargs.get('pk')

        # This can only happen if the path for the URL defined in urls.py does not contain <int:pk>.
        # This would mean we, the dev team, introduced a bug.
        if pk is None or not isinstance(pk, int):
            err_msg = 'An unexpected error occurred. Please see logs for more information.'
            raise Http404(err_msg)

        issued_credential = IssuedCredentialModel.objects.filter(pk=pk).first()
        if issued_credential is None:
            messages.error(
                self.request, 'No credential found for the given primary key. See logs for more information.'
            )
            return reverse(f'devices:{self.page_name}_certificate_lifecycle_management', kwargs={'pk': pk})

        if issued_credential.credential.private_key:
            url = reverse(f'devices:{self.page_name}_credential-download', kwargs={'pk': pk})
        else:
            url = reverse(f'devices:{self.page_name}_certificate-download', kwargs={'pk': pk})
        next_url = safe_next_url(self.request)
        return f'{url}?{urlencode({"next": next_url})}' if next_url else url


class DeviceDownloadPageDispatcherView(AbstractDownloadPageDispatcherView):
    """Download dispatcher view for the device pages."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


# --------------------------------------------- Certificate Download Help ----------------------------------------------


class AbstractCertificateDownloadView(
    CertificateViewPermissionMixin, PageContextMixin, DetailView[IssuedCredentialModel]
):
    """View for downloading certificates."""

    http_method_names = ('get',)

    model: type[IssuedCredentialModel] = IssuedCredentialModel
    template_name = 'devices/credentials/certificate_download.html'
    context_object_name = 'issued_credential'

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the clm_url to the context.

        Args:
            **kwargs: Keyword arguments are passed to super().get_context_data(**kwargs).

        Returns:
            The context data for the view.
        """
        context = super().get_context_data(**kwargs)
        next_url = safe_next_url(self.request)
        if not next_url and self.object.device_id:
            next_url = reverse('home:device', kwargs={'pk': self.object.device_id})
        context['back_url'] = next_url or reverse('devices:devices')
        return context


class DeviceCertificateDownloadView(AbstractCertificateDownloadView):
    """Certificate download view for the device pages."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
