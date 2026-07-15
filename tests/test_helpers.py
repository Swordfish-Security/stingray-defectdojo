import pytest

from helpers import get_localization, get_scan_creation_date, severity


class FakeResponse:
    def __init__(self, payload, status_code=200, text=''):
        self._payload = payload
        self.status_code = status_code
        self.text = text

    def json(self):
        return self._payload


class FakeStingray:
    def __init__(self, scan_info, status_code=200):
        self._scan_info = scan_info
        self._status_code = status_code

    def get_scan_info(self, scan_id):
        return FakeResponse(self._scan_info, status_code=self._status_code)


def test_severity_mapping_covers_all_levels():
    assert severity == {0: 'Info', 1: 'Info', 2: 'Low', 3: 'Medium', 4: 'High', 5: 'Critical'}


def test_get_scan_creation_date_cuts_date_part():
    stingray = FakeStingray({'created_at': '2026-07-15T08:17:57.000000Z'})
    assert get_scan_creation_date(stingray, 14005) == '2026-07-15'


def test_get_scan_creation_date_fails_clearly_on_http_error():
    stingray = FakeStingray({'detail': 'Not found.'}, status_code=404)
    with pytest.raises(RuntimeError, match='HTTP 404'):
        get_scan_creation_date(stingray, 14005)


def test_get_scan_creation_date_fails_clearly_on_unexpected_payload():
    stingray = FakeStingray({'detail': 'no created_at here'})
    with pytest.raises(RuntimeError, match='unexpected response'):
        get_scan_creation_date(stingray, 14005)


def test_get_localization_translates_known_keys():
    keys = {'file_path': 'File path'}
    result = get_localization(keys, {'file_path': '/data/app', 'raw_key': 'value'})
    assert 'File path: /data/app' in result
    assert 'raw_key: value' in result


def test_get_localization_empty_details():
    assert get_localization({'k': 'v'}, {}) == ''
