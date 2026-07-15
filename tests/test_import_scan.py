import json
from types import SimpleNamespace

import pytest

import import_scan


class FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


class FakeStingray:
    def __init__(self, report, issue_data_keys=None, scan_info=None):
        self._report = report
        self._issue_data_keys = issue_data_keys or {}
        self._scan_info = scan_info or {'created_at': '2026-07-15T08:17:57.000000Z'}
        self.requested_scan_ids = []

    def get_localization_issue_data_keys(self):
        return FakeResponse(self._issue_data_keys)

    def download_scan_json_result(self, scan_id):
        self.requested_scan_ids.append(scan_id)
        return FakeResponse(self._report)

    def get_scan_info(self, scan_id):
        return FakeResponse(self._scan_info)


def make_defect(**overrides):
    """Defect object as produced by the Stingray JSON report (2025-04-28+ format)."""
    defect = {
        'name': 'STG-777. Insecure Data Storage',
        'severity': 4,
        'state': 'NEW',
        'status': 'NOT_SET',
        'description': 'Sensitive data is stored unencrypted.',
        'requirement': 'Encrypt sensitive data at rest.',
        'cwe': ['CWE-312', 'CWE-200'],
        'project_issue_id': 777,
        'recommendations': 'https://docs.example/guide',
        'details': [{'file_path': '/data/app/db.sqlite'}],
    }
    defect.update(overrides)
    return defect


@pytest.fixture
def use_stingray(monkeypatch):
    """Install a FakeStingray into import_scan module globals (set by __main__ in prod)."""
    def _install(report, **kwargs):
        fake = FakeStingray(report, **kwargs)
        monkeypatch.setattr(import_scan, 'stingray', fake, raising=False)
        monkeypatch.setattr(import_scan, 'url', 'https://saas.stingray.example/rest', raising=False)
        return fake
    return _install


def test_get_scan_new_report_format(use_stingray):
    use_stingray({'defects': [make_defect()]}, issue_data_keys={'file_path': 'File path'})

    findings = import_scan.get_scan(14005)['findings']

    assert len(findings) == 1
    finding = findings[0]
    assert finding['vuln_id_from_tool'] == '777'
    assert finding['cve'] == '777'
    assert finding['cwe'] == '312'
    assert finding['title'] == 'Insecure Data Storage'
    assert finding['severity'] == 'High'
    assert finding['mitigation'] == 'Encrypt sensitive data at rest.'
    assert 'Sensitive data is stored unencrypted.' in finding['description']
    assert 'File path: /data/app/db.sqlite' in finding['description']
    # defect name with the STG-... id must not leak into description:
    # DefectDojo hashes description for deduplication (see PR #4)
    assert 'STG-777' not in finding['description']
    assert 'https://saas.stingray.example/scans/14005/defects?defect=777' in finding['references']
    assert 'CWE list:CWE-312  CWE-200' in finding['references']


def test_get_scan_old_report_without_project_issue_id_falls_back_to_name(use_stingray):
    defect = make_defect()
    del defect['project_issue_id']
    del defect['cwe']
    use_stingray({'defects': [defect]})

    finding = import_scan.get_scan(14005)['findings'][0]

    assert finding['vuln_id_from_tool'] == '777'
    assert finding['cve'] == '777'
    assert finding['cwe'] == 0
    assert 'defect=777' in finding['references']


def test_get_scan_cwe_none_is_treated_as_empty(use_stingray):
    use_stingray({'defects': [make_defect(cwe=None)]})

    finding = import_scan.get_scan(14005)['findings'][0]

    assert finding['cwe'] == 0
    assert finding['references'].endswith('CWE list:')


def test_get_scan_title_is_cut_to_50_chars(use_stingray):
    long_title = 'A' * 80
    use_stingray({'defects': [make_defect(name=f'STG-1. {long_title}')]})

    finding = import_scan.get_scan(1)['findings'][0]

    assert finding['title'] == 'A' * 50


@pytest.mark.parametrize('level,expected', [
    (0, 'Info'), (1, 'Info'), (2, 'Low'), (3, 'Medium'), (4, 'High'), (5, 'Critical'),
])
def test_get_scan_severity_mapping(use_stingray, level, expected):
    use_stingray({'defects': [make_defect(severity=level)]})

    assert import_scan.get_scan(1)['findings'][0]['severity'] == expected


def test_get_scan_empty_report(use_stingray):
    use_stingray({'defects': []})

    assert import_scan.get_scan(1) == {'findings': []}


def test_get_scan_multiple_defects_and_requested_id(use_stingray):
    fake = use_stingray({'defects': [
        make_defect(),
        make_defect(name='STG-778. Weak Crypto', project_issue_id=778, severity=2),
    ]})

    findings = import_scan.get_scan(14005)['findings']

    assert fake.requested_scan_ids == [14005]
    assert [f['vuln_id_from_tool'] for f in findings] == ['777', '778']


def test_get_scan_result_is_json_serializable(use_stingray):
    use_stingray({'defects': [make_defect()]})

    scan_info = import_scan.get_scan(14005)

    json.dumps(scan_info, ensure_ascii=False)


def test_import_scan_to_dojo_sends_expected_request(monkeypatch, tmp_path, use_stingray):
    use_stingray({'defects': []})
    monkeypatch.setattr(import_scan, 'scan_id', 14005, raising=False)
    monkeypatch.setattr(import_scan, 'dojo_url', 'https://dojo.example', raising=False)
    monkeypatch.setattr(import_scan, 'dojo_api_key', 'secret-token', raising=False)
    monkeypatch.setattr(import_scan, 'engagement_id', 42, raising=False)
    monkeypatch.setattr(import_scan, 'dojo_environment', 'Test', raising=False)
    monkeypatch.setattr(import_scan, 'dojo_min_severity', 'Info', raising=False)

    captured = {}

    def fake_post(url, data=None, files=None, headers=None, verify=None):
        captured.update(url=url, data=data, files=files, headers=headers, verify=verify)
        return SimpleNamespace(status_code=201)

    monkeypatch.setattr(import_scan.requests, 'post', fake_post)

    report_file = tmp_path / 'stingray_scan_14005_defectDojo_format.json'
    report_file.write_text('{"findings": []}')

    response = import_scan.import_scan_to_dojo(str(report_file))

    assert response.status_code == 201
    assert captured['url'] == 'https://dojo.example/api/v2/import-scan/'
    assert captured['headers'] == {'Authorization': 'Token secret-token'}
    assert captured['data']['engagement'] == 42
    assert captured['data']['scan_type'] == 'Generic Findings Import'
    assert captured['data']['scan_date'] == '2026-07-15'
    assert captured['data']['test_title'] == 'Stingray'
    assert captured['files']['file'].read() == b'{"findings": []}'
    captured['files']['file'].close()
