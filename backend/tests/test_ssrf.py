import pytest

from app.scanner.common import TargetError
from app.scanner.ssrf import validate_target


def test_rejects_non_http_scheme():
    with pytest.raises(TargetError):
        validate_target("ftp://example.com", allow_private=True)


def test_rejects_url_with_credentials():
    with pytest.raises(TargetError):
        validate_target("http://user:pass@127.0.0.1/", allow_private=True)


def test_rejects_unresolvable_host():
    with pytest.raises(TargetError):
        validate_target("http://this-host-does-not-exist.invalid/", allow_private=True)


def test_allows_loopback_when_explicitly_allowed():
    target = validate_target("http://127.0.0.1:8090/", allow_private=True)
    assert target.is_private is True
    assert target.host == "127.0.0.1"


def test_blocks_loopback_by_default():
    with pytest.raises(TargetError, match="private"):
        validate_target("http://127.0.0.1:8090/", allow_private=False)


def test_blocks_link_local_even_when_private_allowed():
    # 169.254.169.254 is the cloud-metadata address — never allowed, even in dev mode.
    with pytest.raises(TargetError):
        validate_target("http://169.254.169.254/", allow_private=True)
