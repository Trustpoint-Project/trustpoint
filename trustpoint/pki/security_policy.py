# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Cryptographic policy snapshots, normalized material facts and shared evaluation.

Policy retrieval, certificate-chain validation, issuance permissions and user-facing
context belong to callers. Evaluation here does not query or modify the database.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Protocol, cast

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.x509.oid import SignatureAlgorithmOID
from trustpoint_core.oid import AlgorithmIdentifier, HashAlgorithm, NamedCurve, PublicKeyAlgorithmOid

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from cryptography import x509

    from pki.models.ca import CaModel
    from pki.models.certificate import CertificateModel


class CryptographicPolicySource(Protocol):
    """Configuration fields needed to construct a cryptographic policy snapshot."""

    rsa_minimum_key_size: int | None
    not_permitted_ecc_curve_oids: list[str]
    not_permitted_mldsa_variant_oids: list[str]
    not_permitted_signature_algorithm_oids: list[str]

    @property
    def enforce_miaf_cryptography(self) -> bool:
        """Whether this policy enforces MIAF cryptographic requirements."""
        ...


MIAF_MIN_RSA_KEY_SIZE = 3072
MIAF_MIN_RSA_EXPONENT = 65537
_MIAF_ECC_CURVES = frozenset({NamedCurve.SECP256R1.dotted_string, NamedCurve.SECP384R1.dotted_string})
_MIAF_SIGNATURE_OIDS = frozenset(
    {
        SignatureAlgorithmOID.RSA_WITH_SHA256.dotted_string,
        SignatureAlgorithmOID.RSASSA_PSS.dotted_string,
        SignatureAlgorithmOID.ECDSA_WITH_SHA256.dotted_string,
        SignatureAlgorithmOID.ECDSA_WITH_SHA384.dotted_string,
        SignatureAlgorithmOID.ED25519.dotted_string,
    }
)


@dataclass(frozen=True)
class CryptographicPolicy:
    """Immutable constraints for one operation, independent of later config changes."""

    rsa_minimum_key_size: int | None = 0
    blocked_curve_oids: frozenset[str] = frozenset()
    blocked_mldsa_oids: frozenset[str] = frozenset()
    blocked_signature_oids: frozenset[str] = frozenset()
    enforce_miaf: bool = False

    @classmethod
    def from_config(cls, config: CryptographicPolicySource) -> CryptographicPolicy:
        """Copy the active configuration without retaining mutable JSON lists."""
        return cls(
            rsa_minimum_key_size=config.rsa_minimum_key_size,
            blocked_curve_oids=frozenset(config.not_permitted_ecc_curve_oids or []),
            blocked_mldsa_oids=frozenset(config.not_permitted_mldsa_variant_oids or []),
            blocked_signature_oids=frozenset(config.not_permitted_signature_algorithm_oids or []),
            enforce_miaf=config.enforce_miaf_cryptography,
        )

    @classmethod
    def from_mapping(cls, policy: Mapping[str, object], *, enforce_miaf: bool = False) -> CryptographicPolicy:
        """Copy an explicitly requested policy, including deployment restrictions."""
        return cls(
            rsa_minimum_key_size=cast('int | None', policy['rsa_minimum_key_size']),
            blocked_curve_oids=frozenset(cast('list[str]', policy['not_permitted_ecc_curve_oids'])),
            blocked_mldsa_oids=frozenset(cast('list[str]', policy['not_permitted_mldsa_variant_oids'])),
            blocked_signature_oids=frozenset(cast('list[str]', policy['not_permitted_signature_algorithm_oids'])),
            enforce_miaf=enforce_miaf,
        )


@dataclass(frozen=True)
class PublicKeyFacts:
    """Public-key properties shared by crypto objects and persisted certificates."""

    algorithm_oid: str
    key_size: int | None = None
    curve_oid: str | None = None
    public_exponent: int | None = None


@dataclass(frozen=True)
class SignatureFacts:
    """Signature identifier and its digest, including parameterized RSA-PSS digests."""

    algorithm_oid: str
    hash_oid: str | None = None
    hash_name: str | None = None


class PolicyViolationCode(StrEnum):
    """Stable identifiers allowing callers to select and present policy violations."""

    RSA_FORBIDDEN = 'rsa_forbidden'
    RSA_KEY_TOO_SMALL = 'rsa_key_too_small'
    RSA_EXPONENT_TOO_SMALL = 'rsa_exponent_too_small'
    ECC_CURVE_UNKNOWN = 'ecc_curve_unknown'
    ECC_CURVE_BLOCKED = 'ecc_curve_blocked'
    MLDSA_VARIANT_BLOCKED = 'mldsa_variant_blocked'
    PUBLIC_KEY_UNKNOWN = 'public_key_unknown'
    SIGNATURE_UNKNOWN = 'signature_unknown'
    SIGNATURE_BLOCKED = 'signature_blocked'
    SIGNATURE_HASH_BLOCKED = 'signature_hash_blocked'
    SIGNER_UNAVAILABLE = 'signer_unavailable'


@dataclass(frozen=True)
class PolicyViolation:
    """A policy failure independent of protocol, view, or model exceptions."""

    code: PolicyViolationCode
    message: str


class CryptographicPolicyError(ValueError):
    """A material's normalized properties violate the supplied policy snapshot."""

    def __init__(self, violations: tuple[PolicyViolation, ...]) -> None:
        """Retain structured failures for callers that need more than the first message."""
        self.violations = violations
        super().__init__(' '.join(violation.message for violation in violations))


def curve_oid_for_key(key: ec.EllipticCurvePublicKey) -> str | None:
    """Resolve the named curve using Core's canonical OID registry."""
    try:
        return NamedCurve.from_curve(type(key.curve)).dotted_string
    except ValueError:
        return None


def _normalize_hash_name(name: str) -> str:
    return name.lower().replace('-', '').replace('_', '')


def hash_oid_for_name(name: str) -> str | None:
    """Resolve digest names consistently, including SHA-3 and SHAKE names."""
    normalized = _normalize_hash_name(name)
    return next(
        (
            algorithm.dotted_string
            for algorithm in HashAlgorithm
            if _normalize_hash_name(algorithm.verbose_name) == normalized
        ),
        None,
    )


_MLDSA_PUBLIC_KEY_OIDS = {
    mldsa.MLDSA44PublicKey: PublicKeyAlgorithmOid.ML_DSA_44.dotted_string,
    mldsa.MLDSA65PublicKey: PublicKeyAlgorithmOid.ML_DSA_65.dotted_string,
    mldsa.MLDSA87PublicKey: PublicKeyAlgorithmOid.ML_DSA_87.dotted_string,
}
_MLDSA_OIDS = frozenset(_MLDSA_PUBLIC_KEY_OIDS.values())


def public_key_facts(key: object) -> PublicKeyFacts:
    """Normalize a public key without exposing or loading private key material."""
    if isinstance(key, rsa.RSAPublicKey):
        return PublicKeyFacts(
            PublicKeyAlgorithmOid.RSA.dotted_string,
            key_size=key.key_size,
            public_exponent=key.public_numbers().e,
        )
    if isinstance(key, ec.EllipticCurvePublicKey):
        return PublicKeyFacts(PublicKeyAlgorithmOid.ECC.dotted_string, curve_oid=curve_oid_for_key(key))
    for key_type, oid in _MLDSA_PUBLIC_KEY_OIDS.items():
        if isinstance(key, key_type):
            return PublicKeyFacts(oid)
    return PublicKeyFacts(f'unsupported:{type(key).__name__}')


def stored_public_key_facts(
    certificate: CertificateModel,
    *,
    include_rsa_exponent: bool = True,
) -> PublicKeyFacts:
    """Normalize indexed certificate metadata, optionally reading the RSA exponent."""
    algorithm = certificate.spki_algorithm_oid
    exponent: int | None = None
    if include_rsa_exponent and algorithm == PublicKeyAlgorithmOid.RSA.dotted_string:
        try:
            public_key = certificate.get_certificate_serializer().as_crypto().public_key()
            if isinstance(public_key, rsa.RSAPublicKey):
                exponent = public_key.public_numbers().e
        except (ValueError, TypeError, UnsupportedAlgorithm):
            pass
    return PublicKeyFacts(
        algorithm,
        key_size=certificate.spki_key_size if algorithm == PublicKeyAlgorithmOid.RSA.dotted_string else None,
        curve_oid=certificate.spki_ec_curve_oid if algorithm == PublicKeyAlgorithmOid.ECC.dotted_string else None,
        public_exponent=exponent,
    )


def signature_facts(signed: x509.Certificate | x509.CertificateSigningRequest) -> SignatureFacts:
    """Read the actual digest, including RSA-PSS parameters; ML-DSA has no digest."""
    try:
        digest = signed.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return SignatureFacts(signed.signature_algorithm_oid.dotted_string)
    return SignatureFacts(
        signed.signature_algorithm_oid.dotted_string,
        hash_oid=hash_oid_for_name(digest.name) if digest is not None else None,
        hash_name=_normalize_hash_name(digest.name) if digest is not None else None,
    )


def stored_signature_facts(certificate: CertificateModel) -> SignatureFacts:
    """Use signature metadata, parsing parameters only for RSA-PSS certificates."""
    oid = certificate.signature_algorithm_oid
    if oid == SignatureAlgorithmOID.RSASSA_PSS.dotted_string:
        try:
            return signature_facts(certificate.get_certificate_serializer().as_crypto())
        except (ValueError, TypeError, UnsupportedAlgorithm):
            return SignatureFacts(oid)
    try:
        digest = AlgorithmIdentifier.from_dotted_string(oid).hash_algorithm
    except ValueError:
        digest = None
    return SignatureFacts(
        oid,
        hash_oid=digest.dotted_string if digest else None,
        hash_name=_normalize_hash_name(digest.verbose_name) if digest else None,
    )


def evaluate_public_key(  # noqa: C901, PLR0911 - One result per independent key policy rule.
    policy: CryptographicPolicy,
    key: PublicKeyFacts,
) -> tuple[PolicyViolation, ...]:
    """Evaluate RSA sentinel/minimum values, ECC curves and ML-DSA variants."""
    code = PolicyViolationCode
    if key.algorithm_oid == PublicKeyAlgorithmOid.RSA.dotted_string:
        minimum = policy.rsa_minimum_key_size
        if minimum is None:
            return (PolicyViolation(code.RSA_FORBIDDEN, 'RSA keys are not permitted by the active security policy.'),)
        if policy.enforce_miaf:
            minimum = max(minimum, MIAF_MIN_RSA_KEY_SIZE)
        if minimum > 0 and (key.key_size is None or key.key_size < minimum):
            return (
                PolicyViolation(
                    code.RSA_KEY_TOO_SMALL,
                    f'RSA key size {key.key_size} bits is below the minimum of {minimum} bits '
                    'required by the active security policy.',
                ),
            )
        if policy.enforce_miaf and (key.public_exponent is None or key.public_exponent < MIAF_MIN_RSA_EXPONENT):
            return (
                PolicyViolation(
                    code.RSA_EXPONENT_TOO_SMALL,
                    f'RSA public exponent {key.public_exponent} is below the MIAF minimum of {MIAF_MIN_RSA_EXPONENT}.',
                ),
            )
    elif key.algorithm_oid == PublicKeyAlgorithmOid.ECC.dotted_string:
        if not key.curve_oid:
            return (
                PolicyViolation(
                    code.ECC_CURVE_UNKNOWN,
                    'ECC key has no curve OID. The active security policy cannot be evaluated safely.',
                ),
            )
        if key.curve_oid in policy.blocked_curve_oids or (
            policy.enforce_miaf and key.curve_oid not in _MIAF_ECC_CURVES
        ):
            return (
                PolicyViolation(
                    code.ECC_CURVE_BLOCKED,
                    f'ECC curve OID {key.curve_oid!r} is not permitted by the active security policy.',
                ),
            )
    elif key.algorithm_oid in _MLDSA_OIDS:
        if policy.enforce_miaf or key.algorithm_oid in policy.blocked_mldsa_oids:
            return (
                PolicyViolation(
                    code.MLDSA_VARIANT_BLOCKED,
                    f'ML-DSA variant {key.algorithm_oid!r} is not permitted by the active security policy.',
                ),
            )
    else:
        return (
            PolicyViolation(
                code.PUBLIC_KEY_UNKNOWN,
                f'Unknown public key algorithm {key.algorithm_oid!r}. '
                'The active security policy cannot be evaluated safely.',
            ),
        )
    return ()


def evaluate_signature(policy: CryptographicPolicy, signature: SignatureFacts) -> tuple[PolicyViolation, ...]:
    """Compare hash restrictions with hash OIDs and explicit signature restrictions with signature OIDs."""
    if signature.algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS.dotted_string:
        known = signature.hash_oid is not None
    else:
        try:
            algorithm = AlgorithmIdentifier.from_dotted_string(signature.algorithm_oid)
            known = algorithm.public_key_algo_oid is not None and (
                algorithm.hash_algorithm is None or signature.hash_oid is not None
            )
        except ValueError:
            known = False
    if not known:
        return (
            PolicyViolation(
                PolicyViolationCode.SIGNATURE_UNKNOWN,
                f'Certificate uses unknown signature algorithm OID {signature.algorithm_oid!r}. '
                'The active security policy cannot be evaluated safely.',
            ),
        )
    if signature.algorithm_oid in policy.blocked_signature_oids:
        return (
            PolicyViolation(
                PolicyViolationCode.SIGNATURE_BLOCKED,
                f'Signature algorithm OID {signature.algorithm_oid!r} is not permitted by the active security policy.',
            ),
        )
    if signature.hash_oid is not None and signature.hash_oid in policy.blocked_signature_oids:
        return (
            PolicyViolation(
                PolicyViolationCode.SIGNATURE_HASH_BLOCKED,
                f'Signature hash algorithm {signature.hash_name!r} is not permitted by the active security policy.',
            ),
        )
    if policy.enforce_miaf:
        oid = signature.algorithm_oid
        expected_hash = {
            SignatureAlgorithmOID.RSA_WITH_SHA256.dotted_string: HashAlgorithm.SHA256.dotted_string,
            SignatureAlgorithmOID.RSASSA_PSS.dotted_string: HashAlgorithm.SHA256.dotted_string,
            SignatureAlgorithmOID.ECDSA_WITH_SHA256.dotted_string: HashAlgorithm.SHA256.dotted_string,
            SignatureAlgorithmOID.ECDSA_WITH_SHA384.dotted_string: HashAlgorithm.SHA384.dotted_string,
            SignatureAlgorithmOID.ED25519.dotted_string: None,
        }.get(oid)
        if oid not in _MIAF_SIGNATURE_OIDS or (expected_hash is not None and signature.hash_oid != expected_hash):
            return (
                PolicyViolation(
                    PolicyViolationCode.SIGNATURE_BLOCKED,
                    f'Signature algorithm OID {oid!r} with hash {signature.hash_name!r} is not permitted by MIAF.',
                ),
            )
        if oid == SignatureAlgorithmOID.ED25519.dotted_string and signature.hash_oid is not None:
            return (
                PolicyViolation(
                    PolicyViolationCode.SIGNATURE_BLOCKED,
                    'Ed25519 signatures must not use a separate hash algorithm.',
                ),
            )
    return ()


def evaluate_cryptographic_policy(
    policy: CryptographicPolicy,
    *,
    key: PublicKeyFacts | None = None,
    signature: SignatureFacts | None = None,
) -> tuple[PolicyViolation, ...]:
    """Evaluate available facts; unsigned builders deliberately have no signature facts."""
    return (evaluate_public_key(policy, key) if key is not None else ()) + (
        evaluate_signature(policy, signature) if signature is not None else ()
    )


def evaluate_miaf_key_signature_pair(  # noqa: PLR0911 - One result per key family.
    policy: CryptographicPolicy,
    key: PublicKeyFacts,
    signature: SignatureFacts,
) -> tuple[PolicyViolation, ...]:
    """Require a signing key's JOSE-style hash pairing under the MIAF profile."""
    if not policy.enforce_miaf:
        return ()
    expected: str | None
    if key.algorithm_oid == PublicKeyAlgorithmOid.ECC.dotted_string:
        if key.curve_oid == NamedCurve.SECP256R1.dotted_string:
            expected = SignatureAlgorithmOID.ECDSA_WITH_SHA256.dotted_string
        elif key.curve_oid == NamedCurve.SECP384R1.dotted_string:
            expected = SignatureAlgorithmOID.ECDSA_WITH_SHA384.dotted_string
        else:
            return ()
    elif key.algorithm_oid == PublicKeyAlgorithmOid.RSA.dotted_string:
        if signature.algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS.dotted_string:
            allowed = signature.hash_oid == HashAlgorithm.SHA256.dotted_string
        else:
            allowed = signature.algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256.dotted_string
        if not allowed:
            return (
                PolicyViolation(
                    PolicyViolationCode.SIGNATURE_BLOCKED,
                    'RSA signatures must use SHA-256 with RSASSA-PSS or RSASSA-PKCS1-v1_5 under MIAF.',
                ),
            )
        return ()
    else:
        return ()
    if signature.algorithm_oid != expected:
        return (
            PolicyViolation(
                PolicyViolationCode.SIGNATURE_BLOCKED,
                f'MIAF requires {expected} for this ECC curve, got {signature.algorithm_oid!r}.',
            ),
        )
    return ()


def evaluate_miaf_certificate_pair(
    policy: CryptographicPolicy,
    certificate: x509.Certificate,
    issuer_public_key: object,
) -> tuple[PolicyViolation, ...]:
    """Check a certificate signature against its signer key under MIAF."""
    return evaluate_miaf_key_signature_pair(
        policy,
        public_key_facts(issuer_public_key),
        signature_facts(certificate),
    )


def find_certificate_signer(
    certificate: x509.Certificate,
    candidates: Iterable[x509.Certificate],
) -> x509.Certificate | None:
    """Find a certificate that actually signed the given certificate."""
    for candidate in candidates:
        if candidate.subject != certificate.issuer:
            continue
        try:
            certificate.verify_directly_issued_by(candidate)
        except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
            continue
        return candidate
    return None


def evaluate_miaf_ca_certificate_pair(
    policy: CryptographicPolicy,
    ca: CaModel,
    certificate: x509.Certificate,
) -> tuple[PolicyViolation, ...]:
    """Check a configured CA using its verified signer from the stored chain."""
    signer = find_certificate_signer(certificate, (certificate,))
    if signer is None:
        credential = ca.get_credential()
        if credential is not None:
            signer = find_certificate_signer(certificate, credential.get_certificate_chain())
    if signer is None and ca.chain_truststore is not None:
        chain = ca.chain_truststore.get_certificate_collection_serializer().as_crypto()
        signer = find_certificate_signer(certificate, chain)
    if signer is None and ca.parent_ca is not None:
        parent = ca.parent_ca.get_certificate()
        if parent is not None:
            signer = find_certificate_signer(certificate, (parent,))
    if signer is None:
        return (
            PolicyViolation(
                PolicyViolationCode.SIGNER_UNAVAILABLE,
                'MIAF requires the issuing certificate of this CA to verify its signature algorithm.',
            ),
        )
    signer_key = signer.public_key()
    violations = evaluate_public_key(policy, public_key_facts(signer_key)) if signer != certificate else ()
    return violations + evaluate_miaf_certificate_pair(policy, certificate, signer_key)


def resolve_issuer_signing_hash(ca: CaModel, issuer_certificate: x509.Certificate, fallback: Any) -> Any:
    """Select the issuer signing hash and enforce MIAF CA key rules when active."""
    from management.models import SecurityConfig  # noqa: PLC0415 - avoid import cycle

    try:
        config = SecurityConfig.get_single()
    except (SecurityConfig.DoesNotExist, SecurityConfig.MultipleObjectsReturned):
        return fallback
    if not config.enforce_miaf_cryptography:
        return fallback
    policy = CryptographicPolicy.from_config(config)
    issuer_public_key = issuer_certificate.public_key()
    violations = evaluate_cryptographic_policy(
        policy, key=public_key_facts(issuer_public_key), signature=signature_facts(issuer_certificate)
    )
    if violations:
        raise CryptographicPolicyError(violations)
    pair_violations = evaluate_miaf_ca_certificate_pair(policy, ca, issuer_certificate)
    if pair_violations:
        raise CryptographicPolicyError(pair_violations)
    if isinstance(issuer_public_key, rsa.RSAPublicKey):
        return hashes.SHA256()
    if isinstance(issuer_public_key, ec.EllipticCurvePublicKey):
        if isinstance(issuer_public_key.curve, ec.SECP384R1):
            return hashes.SHA384()
        if isinstance(issuer_public_key.curve, ec.SECP256R1):
            return hashes.SHA256()
    msg = 'MIAF requires an RSA, P-256, or P-384 issuing CA key.'
    raise CryptographicPolicyError(
        (PolicyViolation(PolicyViolationCode.PUBLIC_KEY_UNKNOWN, msg),),
    )


def enforce_cryptographic_policy(
    policy: CryptographicPolicy,
    *,
    key: PublicKeyFacts | None = None,
    signature: SignatureFacts | None = None,
) -> None:
    """Raise a ValueError-compatible exception if any shared rule is violated."""
    violations = evaluate_cryptographic_policy(policy, key=key, signature=signature)
    if violations:
        raise CryptographicPolicyError(violations)
