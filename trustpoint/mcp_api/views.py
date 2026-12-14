# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""HTTP views for the MCP endpoint and OAuth discovery."""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.core.cache import cache
from django.http import HttpResponse, HttpResponseBase, JsonResponse
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt

from mcp_api.audit import record_mcp_event_safely
from mcp_api.auth import (
    McpAuthenticationError,
    authenticate_mcp_request,
    authentication_challenge,
    origin_allowed,
)
from mcp_api.config import (
    authorization_endpoint,
    enabled_categories,
    enabled_config,
    mcp_resource_url,
    oauth_issuer,
    registration_endpoint,
    token_endpoint,
)
from mcp_api.constants import MAX_REQUEST_BYTES, MCP_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS
from mcp_api.protocol import INVALID_REQUEST, PARSE_ERROR, error_response, handle_message
from util.client_address import client_address

if TYPE_CHECKING:
    from django.http import HttpRequest

logger = logging.getLogger(__name__)
MAX_TOOL_NAME_LENGTH = 100
MAX_TOOL_FAILURE_AUDITS_PER_MINUTE = 10


def _json(payload: object, *, status: int = 200, headers: dict[str, str] | None = None) -> JsonResponse:
    response = JsonResponse(payload, status=status, safe=False)
    response['Cache-Control'] = 'no-store'
    response['Pragma'] = 'no-cache'
    for key, value in (headers or {}).items():
        response[key] = value
    return response


def _json_rpc_error(status: int, code: int, message: str, headers: dict[str, str] | None = None) -> JsonResponse:
    response_headers = {'MCP-Protocol-Version': MCP_PROTOCOL_VERSION}
    response_headers.update(headers or {})
    return _json(error_response(None, code, message), status=status, headers=response_headers)


def _reject_json_constant(value: str) -> None:
    """Reject NaN/Infinity, which are not valid JSON."""
    raise ValueError(value)


def _counter_below(key: str, limit: int, *, timeout: int = 70) -> bool:
    """Increment a shared fixed-window counter and report whether it is under the limit.

    Fails closed: if the cache cannot count, the caller must not treat the action as allowed.
    """
    # shortcut: FileBasedCache increments are not atomic across workers, so the
    # budget is approximate; use a shared atomic backend if it must be exact.
    for _attempt in range(2):
        try:
            count = 1 if cache.add(key, 1, timeout=timeout) else int(cache.incr(key))
        except ValueError:  # key expired between add and incr
            continue
        except Exception:  # noqa: BLE001 - a cache outage must not remove the limit
            return False
        return count <= limit
    return False


def _auth_failure_allowed(source: str) -> bool:
    """Bound failed-auth audit writes per source address.

    The per-account budget runs after authentication, so it cannot protect the
    audit log from unauthenticated garbage tokens. If the cache cannot count,
    skip the audit write rather than fill the permanent log without a bound.
    """
    limit = int(getattr(settings, 'TRUSTPOINT_MCP_AUTH_FAILURE_RATE_PER_MINUTE', 30))
    minute = int(time.time()) // 60
    return _counter_below(f'mcp-auth-fail:{source}:{minute}', limit)


def _authenticate(request: HttpRequest, correlation_id: str) -> Any:
    try:
        return authenticate_mcp_request(request)
    except McpAuthenticationError as exception:
        if _auth_failure_allowed(client_address(request)):
            record_mcp_event_safely(
                event='mcp.authentication',
                outcome='denied',
                details={
                    'reason': exception.code,
                    'correlation_id': correlation_id,
                    'source': client_address(request),
                },
            )
        raise
    except Exception:  # noqa: BLE001 - convert unexpected auth failures into a safe challenge
        if _auth_failure_allowed(client_address(request)):
            record_mcp_event_safely(
                event='mcp.authentication',
                outcome='failed',
                details={'reason': 'internal_error', 'correlation_id': correlation_id},
            )
        raise McpAuthenticationError from None


def _tool_name(payload: object) -> str | None:
    if not isinstance(payload, dict) or payload.get('method') != 'tools/call':
        return None
    params = payload.get('params')
    name = params.get('name') if isinstance(params, dict) else None
    return name[:MAX_TOOL_NAME_LENGTH] if isinstance(name, str) else None


def _rate_limited(user: Any) -> bool:
    """Apply a shared fixed-window per-request budget using the existing cache."""
    limit = int(getattr(settings, 'TRUSTPOINT_MCP_RATE_PER_MINUTE', 300))
    minute = int(time.time()) // 60
    return not _counter_below(f'mcp-rate:{user.pk}:{minute}', limit)


def _audit_tool_call(
    *,
    user: Any,
    payload: object,
    response: dict[str, Any] | None,
    correlation_id: str,
    request_id: object,
) -> None:
    name = _tool_name(payload)
    if name is None or response is None:
        return
    if 'error' in response:
        outcome = 'denied'
    else:
        result = response.get('result')
        outcome = 'error' if isinstance(result, dict) and result.get('isError') else 'success'
    minute = int(time.time()) // 60
    if outcome == 'success':
        # shortcut: successful read calls are sampled once per account and tool per
        # minute; add a dedicated audit stream if every read must be recorded.
        allowed = _counter_below(f'mcp-audit-ok:{user.pk}:{name}:{minute}', 1)
    else:
        allowed = _counter_below(f'mcp-audit-fail:{user.pk}:{minute}', MAX_TOOL_FAILURE_AUDITS_PER_MINUTE)
    if not allowed:
        return
    record_mcp_event_safely(
        event='mcp.tool.call',
        outcome=outcome,
        actor=user,
        details={
            'tool': name,
            'request_id': request_id,
            'correlation_id': correlation_id,
        },
    )


@method_decorator(csrf_exempt, name='dispatch')
class McpView(View):
    """Stateless Streamable HTTP MCP endpoint using synchronous JSON responses."""

    http_method_names = ('post', 'get', 'delete', 'options')

    def dispatch(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponseBase:
        """Check the disabled state before every other MCP operation."""
        self.config = enabled_config()
        return super().dispatch(request, *_args, **_kwargs)

    def get(self, _request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponseBase:
        """Do not offer the optional SSE stream."""
        return _json_rpc_error(405, INVALID_REQUEST, 'Use POST for MCP requests.', {'Allow': 'POST'})

    def delete(self, _request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponseBase:
        """Stateless servers have no MCP session to terminate."""
        return _json_rpc_error(405, INVALID_REQUEST, 'MCP sessions are not supported.', {'Allow': 'POST'})

    def post(  # noqa: C901, PLR0911, PLR0912 - explicit HTTP/protocol checks
        self, request: HttpRequest, *_args: Any, **_kwargs: Any
    ) -> HttpResponseBase:
        """Process one JSON-RPC message."""
        if not origin_allowed(request.META.get('HTTP_ORIGIN')):
            return _json_rpc_error(403, INVALID_REQUEST, 'Origin is not allowed.')

        content_type = request.content_type or ''
        if content_type.split(';', 1)[0].strip().lower() != 'application/json':
            return _json_rpc_error(415, INVALID_REQUEST, 'Content-Type must be application/json.')

        requested_version = request.META.get('HTTP_MCP_PROTOCOL_VERSION')
        if requested_version and requested_version not in SUPPORTED_PROTOCOL_VERSIONS:
            return _json_rpc_error(400, INVALID_REQUEST, 'Unsupported MCP protocol version.')

        accept = request.META.get('HTTP_ACCEPT', '')
        if accept and not any(allowed in accept for allowed in ('application/json', 'application/*', '*/*')):
            return _json_rpc_error(406, INVALID_REQUEST, 'Client must accept application/json.')

        content_length = request.META.get('CONTENT_LENGTH')
        try:
            if content_length and int(content_length) > MAX_REQUEST_BYTES:
                return _json_rpc_error(413, INVALID_REQUEST, 'Request body is too large.')
        except ValueError:
            return _json_rpc_error(400, INVALID_REQUEST, 'Invalid Content-Length.')

        correlation_id = uuid.uuid4().hex
        try:
            user = _authenticate(request, correlation_id)
        except McpAuthenticationError as exception:
            insufficient_scope = exception.code == 'insufficient_scope'
            return _json_rpc_error(
                403 if insufficient_scope else 401,
                INVALID_REQUEST,
                exception.description,
                {'WWW-Authenticate': authentication_challenge(exception.code if insufficient_scope else None)},
            )
        except Exception:  # noqa: BLE001 - never expose authentication internals
            return _json_rpc_error(401, INVALID_REQUEST, 'Authentication failed.')

        if _rate_limited(user):
            return _json_rpc_error(429, INVALID_REQUEST, 'Too many requests.', {'Retry-After': '60'})

        try:
            body = request.body
        except Exception:  # noqa: BLE001 - oversized uploads are client errors
            return _json_rpc_error(413, INVALID_REQUEST, 'Request body is too large.')
        if len(body) > MAX_REQUEST_BYTES:
            return _json_rpc_error(413, INVALID_REQUEST, 'Request body is too large.')
        try:
            payload = json.loads(body.decode('utf-8'), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, ValueError, RecursionError):
            return _json_rpc_error(400, PARSE_ERROR, 'Parse error.')

        request_id = payload.get('id') if isinstance(payload, dict) else None
        response, status = handle_message(payload, user, enabled_categories(self.config))
        _audit_tool_call(
            user=user,
            payload=payload,
            response=response,
            correlation_id=correlation_id,
            request_id=request_id,
        )
        if response is None:
            http_response = HttpResponse(status=202)
            http_response['Cache-Control'] = 'no-store'
            http_response['MCP-Protocol-Version'] = MCP_PROTOCOL_VERSION
            http_response['X-Request-ID'] = correlation_id
            return http_response
        return _json(
            response,
            status=status,
            headers={'MCP-Protocol-Version': MCP_PROTOCOL_VERSION, 'X-Request-ID': correlation_id},
        )


class _DiscoveryView(View):
    """Shared fail-closed and JSON response behavior for metadata documents."""

    def dispatch(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponseBase:
        """Hide discovery documents while MCP is disabled."""
        self.config = enabled_config()
        return super().dispatch(request, *_args, **_kwargs)

    def metadata(self) -> dict[str, Any]:
        """Return the metadata document."""
        raise NotImplementedError

    def get(self, _request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponseBase:
        """Return the metadata document as JSON."""
        return _json(self.metadata())


class AuthorizationServerMetadataView(_DiscoveryView):
    """RFC 8414 metadata for the existing token endpoint."""

    def metadata(self) -> dict[str, Any]:
        """Advertise only implemented OAuth capabilities."""
        return {
            'issuer': oauth_issuer(),
            'authorization_endpoint': authorization_endpoint(),
            'token_endpoint': token_endpoint(),
            'registration_endpoint': registration_endpoint(),
            'grant_types_supported': ['authorization_code', 'refresh_token', 'client_credentials'],
            'response_types_supported': ['code'],
            'code_challenge_methods_supported': ['S256'],
            'token_endpoint_auth_methods_supported': ['none', 'client_secret_basic', 'client_secret_post'],
        }


class ProtectedResourceMetadataView(_DiscoveryView):
    """RFC 9728 metadata for the protected MCP resource."""

    def metadata(self) -> dict[str, Any]:
        """Advertise the MCP resource and its existing authorization server."""
        return {
            'resource': mcp_resource_url(),
            'authorization_servers': [oauth_issuer()],
            'bearer_methods_supported': ['header'],
            'resource_name': 'Trustpoint MCP Server',
        }
