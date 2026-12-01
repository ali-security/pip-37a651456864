"""Tests for the CA bundle shipped with pip's vendored certifi."""

import hashlib
import io
import os
import ssl

from pip._vendor import certifi

# SHA-256 fingerprint of "emSign ECC Root CA - G3", distrusted (CVE-2026-133949).
EMSIGN_ECC_ROOT_CA_G3_SHA256 = (
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
)

# Number of certificates in the pip 20.3.4 bundle, minus the removed root.
EXPECTED_CERT_COUNT = 138 - 1


def _read_bundle():
    # Read through where(): the vendored certifi's contents() looks the
    # bundle up under the unvendored "certifi" package name.
    with io.open(certifi.where(), encoding="ascii") as f:
        return f.read()


def _bundle_der_certs():
    # Python 2.7 has no ssl.PROTOCOL_TLS_CLIENT.
    ctx = ssl.create_default_context(cafile=certifi.where())
    return ctx.get_ca_certs(binary_form=True)


def test_emsign_ecc_root_ca_g3_removed():
    fingerprints = set(
        hashlib.sha256(der).hexdigest() for der in _bundle_der_certs()
    )
    assert EMSIGN_ECC_ROOT_CA_G3_SHA256 not in fingerprints


def test_bundle_loads_with_expected_cert_count():
    assert len(_bundle_der_certs()) == EXPECTED_CERT_COUNT


def test_pem_cert_count_matches_loaded_count():
    content = _read_bundle()
    assert "emSign ECC Root CA - G3" not in content
    assert content.count("-----BEGIN CERTIFICATE-----") == EXPECTED_CERT_COUNT


# Ported from upstream certifi/tests/test_certify.py (pip does not vendor
# certifi's tests).
def test_cabundle_exists():
    assert os.path.exists(certifi.where())


def test_read_contents():
    content = _read_bundle()
    assert "-----BEGIN CERTIFICATE-----" in content
