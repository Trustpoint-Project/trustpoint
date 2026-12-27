# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""DRF API views for the Trustpoint agent job-polling endpoint."""

from __future__ import annotations

import copy
import json
import re
import urllib.parse
import uuid
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from cryptography import x509
from django.conf import settings
from django.db import transaction
from django.db.models import DurationField, ExpressionWrapper, F, IntegerField, Q, Value
from django.db.models.functions import Cast, Coalesce
from django.shortcuts import get_object_or_404
from django.utils import timezone
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from drf_spectacular.utils import OpenApiExample, OpenApiParameter, OpenApiResponse, extend_schema
from rest_framework import mixins, serializers, status, viewsets
from rest_framework.authentication import BaseAuthentication
from rest_framework.decorators import action
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import BasePermission
from rest_framework.response import Response
from rest_framework.views import APIView

from agents.models import AgentAssignedProfile, TrustpointAgent
from agents.security import AgentSecurity
from devices.models import DeviceModel
from devices.views.device_api import CanManageDevices
from management.models import AuditLog
from pki.util.spiffe import SPIFFE_ID_MAX_LENGTH, validate_trust_domain
from request.request_validator.http_req import TrustedProxyHeadersValidation
from trustpoint.logger import LoggerMixin

if TYPE_CHECKING:
    from collections.abc import Callable

    from rest_framework.request import Request

JOB_LEASE_SECONDS = 1800
MAX_ERROR_LENGTH = 2000


class AgentCertificateAuthenticationScheme(OpenApiAuthenticationExtension):  # type: ignore[no-untyped-call]
    """Describe the proxy-forwarded agent client certificate in the generated schema."""

    target_class = 'agents.api_views.AgentCertificateAuthentication'
    name = 'agentProxyCertificate'

    def get_security_definition(self, auto_schema: object) -> dict[str, str]:  # noqa: ARG002
        """Return the forwarded client-certificate security scheme."""
        return {
            'type': 'apiKey',
            'in': 'header',
            'name': 'SSL-Client-Cert',
            'description': (
                'mTLS client certificate added by the trusted TLS proxy after validating the client. '
                'Clients must not send this header directly.'
            ),
        }


_SECRET_PLACEHOLDER = re.compile(r'\{\{\s*secret:([A-Za-z0-9_.-]+)\s*\}\}')
_PLACEHOLDER = re.compile(r'\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}')
_FINGERPRINT_RE = re.compile(r'[0-9A-Fa-f]{64}')


def _resolve_success(
    profile: AgentAssignedProfile,
    data: dict[str, Any],
    *,
    success: bool,
    error_message: str,
) -> tuple[bool, str]:
    if not success:
        return False, error_message
    if data.get('reload_verified') is False:
        return False, 'Job success cannot be recorded when reload verification failed.'
    observed_error = _validate_observed_success(profile, data)
    if observed_error is None:
        return True, ''
    return False, observed_error


def _validate_observed_success(profile: AgentAssignedProfile, data: dict[str, Any]) -> str | None:
    """Return an error when a reported success does not match the issued certificate."""
    certificate = profile.latest_issued_certificate()
    if certificate is None:
        required = profile.workflow_definition.certificate_profile_name() == 'spiffe_x509_svid'
        return 'No issued SPIFFE certificate found for this device and profile.' if required else None
    x509_certificate = certificate.get_certificate_serializer().as_crypto()
    try:
        san = x509_certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        uris = []
    if not any(uri.lower().startswith('spiffe:') for uri in uris):
        return None
    fingerprint = str(data.get('observed_certificate_sha256', '')).strip().upper()
    observed_id = str(data.get('observed_spiffe_id', '')).strip()
    if not fingerprint or not observed_id:
        return 'SPIFFE job success requires observed_certificate_sha256 and observed_spiffe_id.'
    if fingerprint != certificate.sha256_fingerprint.upper():
        return 'Observed certificate fingerprint does not match the issued certificate.'
    if len(uris) != 1 or observed_id != uris[0]:
        return 'Observed SPIFFE ID does not match the issued certificate.'
    return None


def _parse_client_cert(request: Request) -> x509.Certificate | None:
    """Extract and parse the client certificate from the Django request META."""
    raw: str | None = request.META.get('HTTP_SSL_CLIENT_CERT')
    if not raw or not raw.strip():
        return None

    try:
        TrustedProxyHeadersValidation().validate_request_peer(request)
        pem_bytes = urllib.parse.unquote(raw).encode('utf-8')
        return x509.load_pem_x509_certificate(pem_bytes)
    except Exception as exc:
        msg = 'Invalid HTTP_SSL_CLIENT_CERT header.'
        raise AuthenticationFailed(msg) from exc


class AgentCertificateAuthentication(LoggerMixin, BaseAuthentication):
    """Authenticate an agent via its mTLS client certificate (domain credential)."""

    def authenticate(self, request: Request) -> tuple[TrustpointAgent, None] | None:
        """The agent authenticates using its domain credential certificate issued during onboarding."""
        cert = _parse_client_cert(request)
        if cert is None:
            return None

        try:
            from pki.models import IssuedCredentialModel  # noqa: PLC0415

            issued_credential = IssuedCredentialModel.get_credential_for_certificate(cert)

            is_valid, reason = issued_credential.is_valid_domain_credential()
            if not is_valid:
                self._raise_auth_failed(f'Invalid domain credential: {reason}')

            device = issued_credential.device
            if device is None:
                self._raise_auth_failed('No device associated with the client certificate.')

            agent: TrustpointAgent | None = (
                TrustpointAgent.objects.select_related('device__domain').filter(device=device, is_active=True).first()
            )
            if agent is None:
                self._raise_auth_failed('No active agent found for the device associated with the client certificate.')

        except IssuedCredentialModel.DoesNotExist as exc:
            msg = 'Client certificate not found in issued credentials.'
            raise AuthenticationFailed(msg) from exc
        except AuthenticationFailed:
            raise
        except Exception as exc:
            self.logger.exception('Certificate authentication failed due to an internal error.')
            msg = 'Certificate authentication failed.'
            raise AuthenticationFailed(msg) from exc

        if agent is None:
            msg = 'Authentication failed: agent not found.'
            raise AuthenticationFailed(msg)
        return (agent, None)

    @staticmethod
    def _raise_auth_failed(msg: str) -> None:
        """Raise an AuthenticationFailed exception with the given message."""
        raise AuthenticationFailed(msg)

    def authenticate_header(self, request: Request) -> str:  # noqa: ARG002
        """Return the ``WWW-Authenticate`` challenge value for 401 responses."""
        return 'mTLS realm="Trustpoint Agent API"'


def _resolve_enrollment_url(agent: TrustpointAgent, cert_profile: str) -> str | None:
    """Return the server-side enrollment *path* for a 1-to-1 agent, or ``None`` for other types."""
    device = agent.device
    if device is None:
        return None
    if device.device_type != DeviceModel.DeviceType.AGENT_ONE_TO_ONE:
        return None
    domain = device.domain
    if domain is None:
        return None

    return f'/rest/{domain.unique_name}/{cert_profile}/enroll/'


def _map_strings(value: Any, mapper: Callable[[str], str]) -> Any:
    """Recursively apply *mapper* to every string in a JSON-like value."""
    if isinstance(value, str):
        return mapper(value)
    if isinstance(value, list):
        return [_map_strings(item, mapper) for item in value]
    if isinstance(value, dict):
        return {key: _map_strings(item, mapper) for key, item in value.items()}
    return value


def _resolve_named_placeholders(value: Any, mapping: dict[str, Any]) -> Any:
    """Recursively replace known ``{{ name }}`` placeholders."""
    return _map_strings(
        value,
        lambda text: _PLACEHOLDER.sub(lambda match: str(mapping.get(match.group(1), match.group(0))), text),
    )


def _resolve_secrets(value: Any, secrets: dict[str, str]) -> Any:
    """Recursively replace ``{{ secret:name }}`` references with decrypted values."""
    return _map_strings(
        value,
        lambda text: _SECRET_PLACEHOLDER.sub(lambda match: str(secrets.get(match.group(1), '')), text),
    )


def _resolve_spiffe_profile(
    agent: TrustpointAgent,
    profile: dict[str, Any],
    cert_profile: str,
    mapping: dict[str, Any],
) -> None:
    """Add resolved SPIFFE delivery settings when the profile or domain uses SPIFFE."""
    domain_name = str(mapping.get('domain', ''))
    bundle_url = str(mapping.get('bundle_url', ''))
    credential_folder = str(mapping.get('credential_folder', ''))
    spiffe_enabled = bool(
        (agent.device is not None and agent.device.domain is not None and agent.device.domain.spiffe_enabled)
        or cert_profile in {'spiffe_x509_svid', 'margo_wfm', 'margo_wfm_client'}
        or isinstance(profile.get('spiffe'), dict)
    )
    if not spiffe_enabled or not domain_name:
        return
    raw_spiffe = profile.get('spiffe')
    resolved_spiffe = _resolve_named_placeholders(raw_spiffe if isinstance(raw_spiffe, dict) else {}, mapping)
    resolved_spiffe.setdefault('trust_domain', domain_name)
    resolved_spiffe.setdefault('credential_folder', credential_folder)
    if bundle_url:
        resolved_spiffe.setdefault('bundle_url', bundle_url)
    profile['spiffe'] = resolved_spiffe


def _build_resolved_profile(  # noqa: C901, PLR0912 - one pass over the profile's known fields.
    agent: TrustpointAgent,
    raw_profile: dict[str, Any],
    assigned_profile: AgentAssignedProfile,
) -> dict[str, Any]:
    """Return a deep copy of *raw_profile* with placeholders and secrets resolved.

    Resolves:
    - ``certificate_request.path`` → enrollment endpoint path
    - ``certificate_request.subject`` → subject DN from assigned_profile
    - ``certificate_request.subject_alt_name`` → SAN extension from assigned_profile
    - ``certificate_request.public_key_algorithm_oid`` → OID from domain's issuing CA
    - ``certificate_request.key_parameter`` → RSA key size or ECC curve name
    - ``local_storage`` paths → ``os_path``, ``certificate_profile``, and ``profile_id``
    - ``{{ secret:name }}`` → decrypted value from the profile's encrypted secrets
    """
    profile = copy.deepcopy(raw_profile) if isinstance(raw_profile, dict) else {}
    raw_cert_req = profile.get('certificate_request')
    cert_req: dict[str, Any] = raw_cert_req if isinstance(raw_cert_req, dict) else {}
    cert_profile_value = cert_req.get('certificate_profile', 'domain_credential')
    cert_profile: str = cert_profile_value if isinstance(cert_profile_value, str) else 'domain_credential'

    enrollment_path = _resolve_enrollment_url(agent, cert_profile)
    if enrollment_path is not None:
        cert_req['path'] = enrollment_path

    if assigned_profile.subject and assigned_profile.subject.strip():
        cert_req['subject'] = assigned_profile.subject
    else:
        cert_req.pop('subject', None)

    if assigned_profile.subject_alt_name and assigned_profile.subject_alt_name.strip():
        cert_req['subject_alt_name'] = assigned_profile.subject_alt_name
    else:
        cert_req.pop('subject_alt_name', None)

    public_key_info = None
    if agent.device and agent.device.domain:
        public_key_info = agent.device.domain.public_key_info

    if public_key_info:
        cert_req['public_key_algorithm_oid'] = str(public_key_info.public_key_algorithm_oid.dotted_string)
        if public_key_info.key_size:
            cert_req['key_parameter'] = str(public_key_info.key_size)
        elif public_key_info.named_curve:
            cert_req['key_parameter'] = public_key_info.named_curve.name
        else:
            cert_req.pop('key_parameter', None)
    else:
        for key in ('public_key_algorithm_oid', 'key_parameter'):
            cert_req.pop(key, None)

    domain_name = agent.device.domain.unique_name if agent.device and agent.device.domain else ''
    credential_folder = f'{agent.os_path}/spiffe/{cert_profile}-{assigned_profile.pk}'
    origin = str(getattr(settings, 'TRUSTPOINT_PUBLIC_ORIGIN', '') or '').rstrip('/')
    bundle_url = ''
    if origin and domain_name and agent.device and agent.device.domain and agent.device.domain.spiffe_bundle_enabled:
        bundle_url = f'{origin}/.well-known/spiffe/{domain_name}/bundle.json'
    mapping = {
        'os_path': agent.os_path,
        'certificate_profile': cert_profile,
        'profile_id': assigned_profile.pk,
        'agent_id': agent.agent_id,
        'domain': domain_name,
        'trust_domain': domain_name,
        'bundle_url': bundle_url,
        'credential_folder': credential_folder,
    }
    if isinstance(cert_req.get('url'), str) and '{{' in cert_req['url']:
        cert_req.pop('url', None)
    profile['certificate_request'] = _resolve_named_placeholders(cert_req, mapping)

    local_storage = profile.get('local_storage')
    if isinstance(local_storage, dict):
        resolved_storage = _resolve_named_placeholders(local_storage, mapping)
        profile['local_storage'] = {
            key: value for key, value in resolved_storage.items() if not (isinstance(value, str) and '{{' in value)
        }

    _resolve_spiffe_profile(agent, profile, cert_profile, mapping)

    workflow_definition = getattr(assigned_profile, 'workflow_definition', None)
    secrets = getattr(workflow_definition, 'secrets', None) if workflow_definition is not None else None
    if not isinstance(secrets, dict):
        secrets = {}
    resolved = _resolve_secrets(profile, secrets)
    return resolved if isinstance(resolved, dict) else {}


def next_update_after_success(
    assigned_profile: AgentAssignedProfile,
    now: datetime,
) -> datetime:
    """Schedule the next renewal from certificate expiry, with a safe fallback."""
    next_update = assigned_profile.next_update_from_certificate(now)
    if next_update is not None:
        return next_update
    return now + timedelta(days=max(int(assigned_profile.renewal_threshold_days), 1))


def _failure_backoff_seconds(assigned_profile: AgentAssignedProfile) -> int:
    """Return an increasing retry delay capped at one hour."""
    poll_interval = max(int(assigned_profile.agent.poll_interval_seconds), 60)
    return int(min(2 ** min(assigned_profile.failure_count, 6) * poll_interval, 3600))


class IsAuthenticatedAgent(BasePermission):
    """Allow access only to requests authenticated as a :class:`~agents.models.TrustpointAgent`."""

    def has_permission(self, request: Request, view: Any) -> bool:  # noqa: ARG002
        """Return ``True`` iff the request was authenticated as a ``TrustpointAgent``."""
        return isinstance(request.user, TrustpointAgent)


class AgentJobSerializer(serializers.Serializer):  # type: ignore[type-arg]
    """Serializer for a single pending job entry returned by the jobs endpoint."""

    profile_id = serializers.IntegerField(
        help_text='Primary key of the AgentAssignedProfile record.',
    )
    workflow_definition_id = serializers.IntegerField(
        help_text='Primary key of the linked AgentProfileDefinition.',
    )
    workflow_definition_name = serializers.CharField(
        help_text='Human-readable name of the workflow definition.',
    )
    workflow_profile = serializers.DictField(
        child=serializers.JSONField(),
        help_text='Full profile JSON from the AgentProfileDefinition (metadata, device, certificate_request, steps).',
    )
    next_certificate_update = serializers.DateTimeField(
        help_text='ISO-8601 datetime at which renewal was / is due.',
    )
    job_token = serializers.UUIDField(
        required=False,
        allow_null=True,
        help_text='Return this token in the job-result request to acknowledge this claim.',
    )


class AgentJobsResponseSerializer(serializers.Serializer):  # type: ignore[type-arg]
    """Response envelope returned by :class:`AgentJobsView`."""

    agent_id = serializers.CharField(
        help_text='Stable identifier of the authenticated agent.',
    )
    poll_interval_seconds = serializers.IntegerField(
        help_text='How many seconds the agent should wait before the next poll.',
    )
    jobs = AgentJobSerializer(
        many=True,
        help_text='List of AgentAssignedProfile records that are currently due for renewal.',
    )


def _validate_sequences(value: object) -> None:
    if not isinstance(value, dict):
        msg = 'Expected a mapping of trust domains to sequences.'
        raise serializers.ValidationError(msg)
    for domain, sequence in value.items():
        try:
            validate_trust_domain(domain)
        except ValueError as exc:
            raise serializers.ValidationError(str(exc)) from exc
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
            msg = 'Bundle sequences must be non-negative integers.'
            raise serializers.ValidationError(msg)


@transaction.atomic
def _merge_bundle_sequences(agent: TrustpointAgent, reports: dict[int, dict[str, int]]) -> None:
    """Merge reports under row locks, keeping other domains and avoiding unchanged writes."""
    assignments = (
        AgentAssignedProfile.objects.select_for_update()
        .filter(agent=agent, pk__in=reports)
        .only('last_trust_bundle_sequences')
        .order_by('pk')
    )
    changed = []
    for assignment in assignments:
        merged = {**assignment.last_trust_bundle_sequences, **reports[assignment.pk]}
        if merged != assignment.last_trust_bundle_sequences:
            assignment.last_trust_bundle_sequences = merged
            changed.append(assignment)
    if changed:
        AgentAssignedProfile.objects.bulk_update(changed, ['last_trust_bundle_sequences'])


def _record_reported_bundle_sequences(request: Request, agent: TrustpointAgent) -> None:
    """Only credit the assignments whose folders the agent actually refreshed."""
    raw = getattr(request, 'query_params', {}).get('bundle_sequences')
    if not raw:
        return
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError) as exc:
        msg = 'Invalid bundle_sequences JSON.'
        raise serializers.ValidationError(msg) from exc
    if not isinstance(parsed, dict) or any(not re.fullmatch(r'[1-9][0-9]{0,17}', key) for key in parsed):
        msg = 'bundle_sequences must map assignment IDs to trust domain sequences.'
        raise serializers.ValidationError(msg)
    for sequences in parsed.values():
        _validate_sequences(sequences)
    _merge_bundle_sequences(agent, {int(key): value for key, value in parsed.items()})


@extend_schema(tags=['Agents'])
class AgentJobsView(LoggerMixin, APIView):
    """Return the list of pending renewal jobs for the authenticated agent."""

    authentication_classes = (AgentCertificateAuthentication,)
    permission_classes = (IsAuthenticatedAgent,)

    @extend_schema(
        summary='Poll for pending certificate-renewal jobs',
        parameters=[
            OpenApiParameter(
                'bundle_sequences',
                description='Installed sequences by assignment ID as JSON, e.g. {"42":{"plant.example":3}}.',
            )
        ],
        description=(
            'Returns all enabled AgentAssignedProfile records that are due for renewal '
            '(next_certificate_update ≤ now).  The agent authenticates with its '
            'domain credential using mutual TLS.  The trusted TLS terminator must forward '
            'the URL-encoded client certificate PEM in the SSL-Client-Cert header, and '
            'the direct peer must be listed in TRUSTPOINT_TRUSTED_PROXY_IPS.\n\n'
            'Each returned job is claimed by the agent.  After processing it, call the '
            'job-acknowledgement endpoint with the returned job_token so that '
            'last_certificate_update is updated and the job leaves the pending queue.'
        ),
        responses={
            200: AgentJobsResponseSerializer,
            401: OpenApiResponse(description='Unauthenticated - missing or unknown client certificate'),
            403: OpenApiResponse(description='Forbidden - principal is not an active agent'),
        },
        examples=[
            OpenApiExample(
                name='Pending job',
                value={
                    'agent_id': 'cell-a-agent-1',
                    'poll_interval_seconds': 300,
                    'jobs': [
                        {
                            'profile_id': 42,
                            'workflow_definition_id': 7,
                            'workflow_definition_name': 'Domain Credential Update',
                            'workflow_profile': {
                                'metadata': {'agent_type': 'wbm_cert_push', 'version': '1.0.0'},
                                'device': {'vendor': 'Siemens', 'device_family': 'S7-1500'},
                                'certificate_request': {
                                    'certificate_profile': 'tls_client',
                                    'url': 'https://trustpoint.local/api/pki/enroll/',
                                    'path': '/certs/client.pem',
                                },
                                'steps': [],
                            },
                            'next_certificate_update': '2024-01-15T10:00:00Z',
                            'job_token': '6f3f1e0e-5b8a-4c1f-9f3a-3f1c2b7a9d10',
                        }
                    ],
                },
                response_only=True,
            ),
        ],
    )
    def get(self, request: Request) -> Response:
        """Return pending renewal jobs for the authenticated agent."""
        if not AgentSecurity.is_agent_protocol_permitted():
            return Response(
                {'detail': 'Agent functionality is disabled by the current security configuration.'},
                status=status.HTTP_403_FORBIDDEN,
            )

        agent: TrustpointAgent = request.user  # type: ignore[assignment]

        TrustpointAgent.objects.filter(pk=agent.pk).update(last_seen_at=timezone.now())
        _record_reported_bundle_sequences(request, agent)

        now = timezone.now()

        renewal_delay = ExpressionWrapper(
            Value(timedelta(days=1)) * Cast('renewal_threshold_days', IntegerField()),
            output_field=DurationField(),
        )
        lease_cutoff = now - timedelta(seconds=JOB_LEASE_SECONDS)
        assigned_profiles = (
            AgentAssignedProfile.objects.filter(
                agent=agent,
                enabled=True,
                workflow_definition__is_active=True,
            )
            .filter(Q(claimed_at__isnull=True) | Q(claimed_at__lt=lease_cutoff))
            .alias(
                due_at=Coalesce(
                    'next_certificate_update_scheduled',
                    F('last_certificate_update') + renewal_delay,
                    'created_at',
                )
            )
            .filter(due_at__lte=now)
            .order_by('due_at', 'pk')
            .select_related('workflow_definition', 'agent__device__domain')
            .defer('workflow_definition__secrets')
        )

        pending_jobs: list[dict[str, Any]] = []
        for profile in assigned_profiles.iterator(chunk_size=30):
            due_at = (
                profile.next_certificate_update
                if profile.last_certificate_update or profile.next_certificate_update_scheduled
                else profile.created_at
            )
            claim_token = uuid.uuid4()
            claimed = (
                AgentAssignedProfile.objects.filter(
                    pk=profile.pk,
                    enabled=True,
                    workflow_definition__is_active=True,
                    next_certificate_update_scheduled=profile.next_certificate_update_scheduled,
                    last_certificate_update=profile.last_certificate_update,
                    renewal_threshold_days=profile.renewal_threshold_days,
                )
                .filter(Q(claimed_at__isnull=True) | Q(claimed_at__lt=lease_cutoff))
                .update(claimed_at=now, claim_token=claim_token)
            )
            if not claimed:
                continue

            self.logger.debug(
                'Agent %s: profile %d (%s) is due since %s',
                agent.agent_id,
                profile.pk,
                profile.workflow_definition.name,
                due_at.isoformat(),
            )
            try:
                resolved_profile = _build_resolved_profile(agent, profile.workflow_definition.profile, profile)
            except Exception:
                profile.failure_count += 1
                AgentAssignedProfile.objects.filter(pk=profile.pk, claim_token=claim_token).update(
                    last_attempt_at=now,
                    last_error='Could not prepare the workflow profile.',
                    failure_count=profile.failure_count,
                    next_certificate_update_scheduled=now + timedelta(seconds=_failure_backoff_seconds(profile)),
                    claimed_at=None,
                    claim_token=None,
                )
                self.logger.exception('Agent %s: could not build profile %d', agent.agent_id, profile.pk)
                continue

            pending_jobs.append(
                {
                    'profile_id': profile.pk,
                    'workflow_definition_id': profile.workflow_definition.pk,
                    'workflow_definition_name': profile.workflow_definition.name,
                    'workflow_profile': resolved_profile,
                    'next_certificate_update': due_at,
                    'job_token': claim_token,
                }
            )
            # One claim per poll: a slow first job must not let later claims expire.
            break

        self.logger.info(
            'Agent %s checked in: %d pending job(s)',
            agent.agent_id,
            len(pending_jobs),
        )

        response_data = {
            'agent_id': agent.agent_id,
            'poll_interval_seconds': agent.poll_interval_seconds,
            'jobs': pending_jobs,
        }
        serializer = AgentJobsResponseSerializer(response_data)
        return Response(serializer.data, status=status.HTTP_200_OK)


class AgentJobResultRequestSerializer(serializers.Serializer):  # type: ignore[type-arg]
    """Request body for :class:`AgentJobResultView`."""

    profile_id = serializers.IntegerField(
        help_text='Primary key of the AgentAssignedProfile that was executed.',
    )
    success = serializers.BooleanField(
        help_text=(
            'True when the job completed successfully (certificate was renewed). '
            'False when the job failed and should remain in the pending queue.'
        ),
    )
    error_message = serializers.CharField(
        required=False,
        allow_blank=True,
        default='',
        help_text='Human-readable error description. Only relevant when success is False.',
    )
    job_token = serializers.UUIDField(
        required=False,
        allow_null=True,
        help_text='Claim token returned by the jobs endpoint. Required; the result is refused without it.',
    )
    observed_certificate_sha256 = serializers.CharField(
        required=False,
        allow_blank=True,
        default='',
        max_length=64,
        help_text='SHA-256 fingerprint of the installed or served certificate.',
    )
    observed_spiffe_id = serializers.CharField(
        required=False,
        allow_blank=True,
        default='',
        max_length=SPIFFE_ID_MAX_LENGTH,
        help_text='SPIFFE ID from the installed or served certificate.',
    )
    reload_verified = serializers.BooleanField(
        required=False,
        allow_null=True,
        default=None,
        help_text='Whether the service serves the renewed certificate. Leave unset if the reload was not checked.',
    )
    trust_bundle_sequences = serializers.DictField(
        required=False,
        default=dict,
        validators=[_validate_sequences],
        help_text='Installed trust bundle sequence per trust domain.',
    )

    def validate_observed_certificate_sha256(self, value: str) -> str:
        """Normalize and validate a SHA-256 fingerprint when supplied."""
        normalized = value.strip().upper()
        if normalized and not _FINGERPRINT_RE.fullmatch(normalized):
            msg = 'observed_certificate_sha256 must be 64 hexadecimal characters.'
            raise serializers.ValidationError(msg)
        return normalized


class AgentJobResultResponseSerializer(serializers.Serializer):  # type: ignore[type-arg]
    """Response body returned by :class:`AgentJobResultView`."""

    profile_id = serializers.IntegerField(
        help_text='Primary key of the AgentAssignedProfile that was updated.',
    )
    last_certificate_update = serializers.DateTimeField(
        allow_null=True,
        help_text='Timestamp of the most recent successful certificate update, or null if none yet.',
    )
    next_certificate_update = serializers.DateTimeField(
        help_text='Computed datetime at which the next renewal will be triggered.',
    )


@extend_schema(tags=['Agents'])
class AgentJobResultView(LoggerMixin, APIView):
    """Accept the outcome of a job execution from an authenticated agent."""

    authentication_classes = (AgentCertificateAuthentication,)
    permission_classes = (IsAuthenticatedAgent,)

    @extend_schema(
        summary='Report the result of a job execution',
        description=(
            'The agent calls this endpoint after attempting to execute a claimed job. '
            'On success Trustpoint stamps last_certificate_update, clears the claim, and '
            'schedules the next renewal from the certificate expiry minus the threshold. '
            'On failure the claim is cleared, the error is stored, and the job is retried '
            'with exponential backoff.'
        ),
        request=AgentJobResultRequestSerializer,
        responses={
            200: AgentJobResultResponseSerializer,
            400: OpenApiResponse(description='Bad Request - validation error in request body'),
            401: OpenApiResponse(description='Unauthenticated - missing or unrecognised client certificate'),
            403: OpenApiResponse(description='Forbidden - profile does not belong to this agent'),
            404: OpenApiResponse(description='Not Found - profile_id does not exist'),
            409: OpenApiResponse(description='Conflict - the job claim token is stale'),
        },
        examples=[
            OpenApiExample(
                name='Successful job result',
                value={
                    'profile_id': 42,
                    'success': True,
                    'job_token': '6f3f1e0e-5b8a-4c1f-9f3a-3f1c2b7a9d10',
                },
                request_only=True,
            ),
            OpenApiExample(
                name='Failed job result',
                value={
                    'profile_id': 42,
                    'success': False,
                    'error_message': 'WBM login timed out after 30 s',
                    'job_token': '6f3f1e0e-5b8a-4c1f-9f3a-3f1c2b7a9d10',
                },
                request_only=True,
            ),
            OpenApiExample(
                name='Acknowledgement response',
                value={
                    'profile_id': 42,
                    'last_certificate_update': '2026-03-25T10:00:00Z',
                    'next_certificate_update': '2026-04-24T10:00:00Z',
                },
                response_only=True,
            ),
        ],
    )
    @transaction.atomic
    def post(self, request: Request) -> Response:  # noqa: PLR0911 - explicit HTTP error responses.
        """Process a job result posted by the authenticated agent."""
        if not AgentSecurity.is_agent_protocol_permitted():
            return Response(
                {'detail': 'Agent functionality is disabled by the current security configuration.'},
                status=status.HTTP_403_FORBIDDEN,
            )

        agent: TrustpointAgent = request.user  # type: ignore[assignment]

        TrustpointAgent.objects.filter(pk=agent.pk).update(last_seen_at=timezone.now())

        serializer = AgentJobResultRequestSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        profile_id: int = serializer.validated_data['profile_id']
        success: bool = serializer.validated_data['success']
        error_message: str = serializer.validated_data.get('error_message', '')
        job_token = serializer.validated_data.get('job_token')
        observed_fingerprint: str = serializer.validated_data.get('observed_certificate_sha256', '')
        observed_spiffe_id: str = serializer.validated_data.get('observed_spiffe_id', '')
        reload_verified = serializer.validated_data.get('reload_verified')
        trust_bundle_sequences: dict[str, int] = serializer.validated_data.get('trust_bundle_sequences', {})

        profile: AgentAssignedProfile | None = (
            AgentAssignedProfile.objects.filter(pk=profile_id)
            .select_related('workflow_definition', 'agent__device__domain')
            .defer('workflow_definition__secrets')
            .first()
        )

        if profile is None:
            return Response(
                {'detail': f'AgentAssignedProfile {profile_id} not found.'},
                status=status.HTTP_404_NOT_FOUND,
            )

        if profile.agent_id != agent.pk:
            self.logger.warning(
                'Agent %s attempted to report result for profile %d owned by agent %d',
                agent.agent_id,
                profile_id,
                profile.agent_id,
            )
            return Response(
                {'detail': 'This profile does not belong to the authenticated agent.'},
                status=status.HTTP_403_FORBIDDEN,
            )

        if profile.claim_token is None or job_token != profile.claim_token:
            self.logger.warning(
                'Agent %s reported a stale or invalid claim token for profile %d',
                agent.agent_id,
                profile_id,
            )
            return Response(
                {'detail': 'The job claim is no longer valid. Poll again for the current job.'},
                status=status.HTTP_409_CONFLICT,
            )

        success, error_message = _resolve_success(
            profile,
            serializer.validated_data,
            success=success,
            error_message=error_message,
        )
        now = timezone.now()
        if success:
            profile.last_certificate_update = now
            profile.last_attempt_at = now
            profile.last_error = ''
            profile.failure_count = 0
            profile.last_observed_certificate_fingerprint = observed_fingerprint
            profile.last_observed_spiffe_id = observed_spiffe_id
            profile.last_reload_verified = reload_verified
            next_update = next_update_after_success(profile, now)
            profile.next_certificate_update_scheduled = next_update
        else:
            profile.last_attempt_at = now
            profile.last_error = error_message[:MAX_ERROR_LENGTH]
            profile.failure_count += 1
            next_update = now + timedelta(seconds=_failure_backoff_seconds(profile))
            profile.next_certificate_update_scheduled = next_update

        updated = AgentAssignedProfile.objects.filter(pk=profile.pk, claim_token=profile.claim_token).update(
            last_certificate_update=profile.last_certificate_update,
            last_attempt_at=profile.last_attempt_at,
            last_error=profile.last_error,
            failure_count=profile.failure_count,
            last_observed_certificate_fingerprint=profile.last_observed_certificate_fingerprint,
            last_observed_spiffe_id=profile.last_observed_spiffe_id,
            last_reload_verified=profile.last_reload_verified,
            next_certificate_update_scheduled=profile.next_certificate_update_scheduled,
            claimed_at=None,
            claim_token=None,
        )
        if not updated:
            return Response(
                {'detail': 'The job claim is no longer valid. Poll again for the current job.'},
                status=status.HTTP_409_CONFLICT,
            )

        if success:
            if trust_bundle_sequences:
                _merge_bundle_sequences(agent, {profile.pk: trust_bundle_sequences})
            self.logger.info(
                'Agent %s: profile %d (%s) completed successfully at %s, next update: %s',
                agent.agent_id,
                profile_id,
                profile.workflow_definition.name,
                now.isoformat(),
                next_update.isoformat(),
            )
        else:
            self.logger.warning(
                'Agent %s: profile %d (%s) reported failure: %s (retry after %s)',
                agent.agent_id,
                profile_id,
                profile.workflow_definition.name,
                error_message or '(no message)',
                next_update.isoformat(),
            )

        response_data = {
            'profile_id': profile.pk,
            'last_certificate_update': profile.last_certificate_update,
            'next_certificate_update': profile.next_certificate_update,
        }
        return Response(
            AgentJobResultResponseSerializer(response_data).data,
            status=status.HTTP_200_OK,
        )


class AgentAssignedProfileSerializer(serializers.ModelSerializer[AgentAssignedProfile]):
    """Read-only view of one agent profile assignment and its renewal state."""

    profile_name = serializers.CharField(source='workflow_definition.name', read_only=True)
    next_certificate_update = serializers.DateTimeField(read_only=True)

    class Meta:
        """Expose scheduling and last-result fields; never the claim token."""

        model = AgentAssignedProfile
        fields = (
            'id',
            'agent',
            'workflow_definition',
            'profile_name',
            'renewal_threshold_days',
            'subject',
            'subject_alt_name',
            'enabled',
            'last_certificate_update',
            'next_certificate_update',
            'claimed_at',
            'last_attempt_at',
            'last_error',
            'failure_count',
            'last_observed_certificate_fingerprint',
            'last_observed_spiffe_id',
            'last_trust_bundle_sequences',
            'last_reload_verified',
            'created_at',
            'updated_at',
        )
        read_only_fields = fields


class TrustpointAgentSerializer(serializers.ModelSerializer[TrustpointAgent]):
    """Read-only view of one registered agent and its last contact time."""

    class Meta:
        """Expose identity, liveness and configuration fields."""

        model = TrustpointAgent
        fields = (
            'id',
            'agent_id',
            'name',
            'device',
            'capabilities',
            'cell_location',
            'is_active',
            'poll_interval_seconds',
            'os_path',
            'last_seen_at',
            'created_at',
            'updated_at',
        )
        read_only_fields = fields


@extend_schema(tags=['Agents'])
class TrustpointAgentViewSet(
    mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet[TrustpointAgent]
):
    """List and inspect registered agents with their profile assignments."""

    queryset = TrustpointAgent.objects.select_related('device').order_by('pk')
    serializer_class = TrustpointAgentSerializer
    permission_classes = (CanManageDevices,)
    pagination_class = PageNumberPagination

    @extend_schema(
        responses=AgentAssignedProfileSerializer(many=True),
        description='Return every profile assignment of this agent, including the next scheduled renewal.',
    )
    @action(detail=True, methods=['get'], url_path='assignments')
    def assignments(self, _request: Request, pk: str | None = None) -> Response:
        """Return the profile assignments of one agent."""
        del pk
        agent = self.get_object()
        queryset = agent.assigned_profiles.select_related('workflow_definition').order_by('pk')
        return Response(AgentAssignedProfileSerializer(queryset, many=True).data)

    @extend_schema(
        request=None,
        responses={202: None, 404: None, 409: None},
        description=(
            'Schedule an immediate certificate update for one assignment.\n\n'
            'The agent claims the job on its next poll. This mirrors the browser view: it sets the due '
            'time to now and clears any outstanding claim. Returns `409` when the assignment is disabled, '
            'its profile is inactive or its agent is inactive, because the agent poll would never deliver '
            'such a job.'
        ),
    )
    @action(
        detail=True,
        methods=['post'],
        url_path=r'assignments/(?P<assignment_id>[0-9]+)/force-update',
        url_name='force-update',
    )
    def force_update(self, request: Request, pk: str | None = None, assignment_id: str | None = None) -> Response:
        """Set one assignment's next update to now and clear any claim."""
        del pk
        agent = self.get_object()
        assignment = get_object_or_404(
            AgentAssignedProfile.objects.select_related('workflow_definition').defer('workflow_definition__secrets'),
            pk=assignment_id,
            agent=agent,
        )
        if not assignment.enabled or not assignment.workflow_definition.is_active or not agent.is_active:
            return Response(
                {
                    'detail': (
                        'The assignment is disabled, its profile is inactive or its agent is inactive; '
                        'nothing was scheduled.'
                    )
                },
                status=status.HTTP_409_CONFLICT,
            )
        assignment.next_certificate_update_scheduled = timezone.now()
        # Clearing an active claim invalidates a renewal already running on the device; the agent
        # redoes it. That is the point of "force", not an oversight.
        assignment.claimed_at = None
        assignment.claim_token = None
        with transaction.atomic():
            assignment.save(update_fields=['next_certificate_update_scheduled', 'claimed_at', 'claim_token'])
            AuditLog.create_entry(
                operation_type=AuditLog.OperationType.MODEL_UPDATED,
                target=assignment,
                target_display=(f'Agent Assignment: {assignment.agent.name} / {assignment.workflow_definition.name}'),
                actor=request.user if request.user.is_authenticated else None,
                details={'action': 'force_renewal'},
            )
        return Response(
            {'agent': agent.pk, 'assignment': assignment.pk, 'status': 'scheduled'},
            status=status.HTTP_202_ACCEPTED,
        )
