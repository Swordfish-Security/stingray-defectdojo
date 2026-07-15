import json
import sys
from types import SimpleNamespace

import pytest

import import_scan


class FakeResponse:
    def __init__(self, payload=None, status_code=200, text=None):
        self._payload = payload
        self.status_code = status_code
        self.text = text if text is not None else json.dumps(payload)

    def json(self):
        if self._payload is None:
            raise ValueError('No JSON object could be decoded')
        return self._payload


class FakeStingray:
    def __init__(self, report=None, issue_data_keys=None, scan_info=None,
                 report_response=None, issues_listing=None):
        self._report = report
        self._report_response = report_response
        self._issue_data_keys = issue_data_keys or {}
        self._scan_info = scan_info or {'created_at': '2026-07-15T08:17:57.000000Z'}
        self._issues_listing = issues_listing
        self.requested_scan_ids = []
        self.issues_listing_requests = []

    def get_localization_issue_data_keys(self):
        return FakeResponse(self._issue_data_keys)

    def download_scan_json_result(self, scan_id):
        self.requested_scan_ids.append(scan_id)
        if self._report_response is not None:
            return self._report_response
        return FakeResponse(self._report)

    def get_dast_issues(self, dast_id):
        self.issues_listing_requests.append(dast_id)
        if self._issues_listing is not None:
            return FakeResponse(self._issues_listing)
        return FakeResponse({'count': 0, 'next': None, 'previous': None, 'results': []})

    def get_scan_info(self, scan_id):
        return FakeResponse(self._scan_info)


def make_defect(**overrides):
    """Defect object as produced by the Stingray JSON report (2025.5+ format)."""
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


def make_old_defect(**overrides):
    """Defect object as produced by Stingray before 2025.5: no project_issue_id/cwe,
    the STG-... number in the name is the internal dast issue id."""
    defect = make_defect(name='STG-555. Insecure Data Storage')
    del defect['project_issue_id']
    del defect['cwe']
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


# --- happy path, new report format ---

def test_get_scan_new_report_format(use_stingray):
    fake = use_stingray({'defects': [make_defect()]}, issue_data_keys={'file_path': 'File path'})

    findings = import_scan.get_scan(14005)['findings']

    assert len(findings) == 1
    finding = findings[0]
    assert finding['vuln_id_from_tool'] == '777'
    assert finding['cwe'] == 312
    assert finding['title'] == 'Insecure Data Storage'
    assert finding['severity'] == 'High'
    assert finding['mitigation'] == 'Encrypt sensitive data at rest.'
    assert 'https://saas.stingray.example/scans/14005/defects?defect=777' in finding['references']
    assert 'CWE list:CWE-312  CWE-200' in finding['references']
    # no extra API calls when the report already has everything
    assert fake.issues_listing_requests == []
    # deprecated in DefectDojo, the id is passed in vuln_id_from_tool
    assert 'cve' not in finding


def test_description_layout_is_stable(use_stingray):
    """Description participates in the DefectDojo dedup hash: the layout must not change
    (defect name was removed from it on purpose in PR #4)."""
    use_stingray({'defects': [make_defect()]}, issue_data_keys={'file_path': 'File path'})

    finding = import_scan.get_scan(14005)['findings'][0]

    assert finding['description'] == ('Sensitive data is stored unencrypted.\n'
                                      '\nFile path: /data/app/db.sqlite\n\n')
    assert 'STG-777' not in finding['description']


# --- old report format: bulk id resolution ---

OLD_SCAN_LISTING = {'count': 1, 'next': None, 'previous': None,
                    'results': [{'id': 555, 'project_issue': {'id': 999}}]}


def test_old_report_resolves_project_issue_id_via_bulk_listing(use_stingray):
    fake = use_stingray({'defects': [make_old_defect()]}, issues_listing=OLD_SCAN_LISTING)

    finding = import_scan.get_scan(14005)['findings'][0]

    # a single bulk request, not one per defect
    assert fake.issues_listing_requests == [14005]
    assert finding['vuln_id_from_tool'] == '999'
    assert 'defect=999' in finding['references']
    assert finding['cwe'] == 0


def test_old_report_unresolvable_defect_is_skipped(use_stingray, caplog):
    defects = [make_old_defect(), make_old_defect(name='STG-556. Weak Crypto')]
    use_stingray({'defects': defects}, issues_listing=OLD_SCAN_LISTING)

    findings = import_scan.get_scan(14005)['findings']

    assert [f['vuln_id_from_tool'] for f in findings] == ['999']
    assert 'cannot resolve project issue id for defect 556' in caplog.text


def test_old_report_listing_entry_without_project_issue_is_ignored(use_stingray):
    listing = {'count': 1, 'next': None, 'previous': None,
               'results': [{'id': 555, 'project_issue': None}]}
    use_stingray({'defects': [make_old_defect(), make_defect()]}, issues_listing=listing)

    findings = import_scan.get_scan(14005)['findings']

    # the unresolvable old defect is skipped, the new-format one survives
    assert [f['vuln_id_from_tool'] for f in findings] == ['777']


def test_old_report_paginated_listing_warns(use_stingray, caplog):
    listing = {'count': 1500, 'next': 'https://x/rest/dasts/1/issues/?page=2',
               'previous': None, 'results': [{'id': 555, 'project_issue': {'id': 999}}]}
    use_stingray({'defects': [make_old_defect()]}, issues_listing=listing)

    import_scan.get_scan(14005)

    assert 'paginated beyond 1000 items' in caplog.text


# --- defensive parsing ---

def test_cwe_none_is_treated_as_empty(use_stingray):
    use_stingray({'defects': [make_defect(cwe=None)]})

    finding = import_scan.get_scan(14005)['findings'][0]

    assert finding['cwe'] == 0
    assert finding['references'].endswith('CWE list:')


def test_cwe_without_digits_becomes_zero(use_stingray):
    use_stingray({'defects': [make_defect(cwe=['CWE-'])]})

    assert import_scan.get_scan(1)['findings'][0]['cwe'] == 0


def test_cwe_numeric_entries_are_supported(use_stingray):
    use_stingray({'defects': [make_defect(cwe=[312, 200])]})

    finding = import_scan.get_scan(1)['findings'][0]

    assert finding['cwe'] == 312
    assert 'CWE list:312  200' in finding['references']


def test_title_is_cut_to_50_chars(use_stingray):
    use_stingray({'defects': [make_defect(name=f"STG-1. {'A' * 80}")]})

    assert import_scan.get_scan(1)['findings'][0]['title'] == 'A' * 50


def test_title_without_space_falls_back_to_full_name(use_stingray):
    use_stingray({'defects': [make_defect(name='STG-1.NoSpace')]})

    assert import_scan.get_scan(1)['findings'][0]['title'] == 'STG-1.NoSpace'


def test_empty_details_do_not_crash(use_stingray):
    use_stingray({'defects': [make_defect(details=[])]})

    finding = import_scan.get_scan(1)['findings'][0]

    assert finding['description'] == 'Sensitive data is stored unencrypted.\n\n\n'


def test_broken_defect_is_skipped_others_are_imported(use_stingray, caplog):
    use_stingray({'defects': [{'garbage': True, 'project_issue_id': 1}, make_defect()]})

    findings = import_scan.get_scan(1)['findings']

    assert len(findings) == 1
    assert findings[0]['vuln_id_from_tool'] == '777'
    assert 'Skipping defect' in caplog.text
    assert '1 of 2 defects were skipped' in caplog.text


def test_non_dict_defect_entry_is_skipped_without_crash(use_stingray, caplog):
    use_stingray({'defects': ['STG-1. Truncated garbage', None, make_defect()]})

    findings = import_scan.get_scan(1)['findings']

    assert [f['vuln_id_from_tool'] for f in findings] == ['777']
    assert '2 of 3 defects were skipped' in caplog.text


def test_all_defects_broken_aborts_instead_of_empty_import(use_stingray):
    use_stingray({'defects': [{'garbage': True, 'project_issue_id': 1}]})

    with pytest.raises(RuntimeError, match='Every defect of the scan failed to parse'):
        import_scan.get_scan(1)


@pytest.mark.parametrize('level,expected', [
    (0, 'Info'), (1, 'Info'), (2, 'Low'), (3, 'Medium'), (4, 'High'), (5, 'Critical'),
])
def test_severity_mapping(use_stingray, level, expected):
    use_stingray({'defects': [make_defect(severity=level)]})

    assert import_scan.get_scan(1)['findings'][0]['severity'] == expected


def test_unknown_severity_imports_as_info_with_warning(use_stingray, caplog):
    use_stingray({'defects': [make_defect(severity=42)]})

    finding = import_scan.get_scan(1)['findings'][0]

    assert finding['severity'] == 'Info'
    assert 'Unknown severity 42' in caplog.text


# --- link building ---

def test_issue_link_strips_only_trailing_rest_suffix(use_stingray, monkeypatch):
    use_stingray({'defects': [make_defect()]})
    # 'rest' inside the hostname must survive
    monkeypatch.setattr(import_scan, 'url', 'https://fortress.example/rest/', raising=False)

    finding = import_scan.get_scan(14005)['findings'][0]

    assert 'https://fortress.example/scans/14005/defects?defect=777' in finding['references']


# --- API error handling ---

def test_get_scan_fails_clearly_on_http_error(use_stingray):
    error = FakeResponse({'detail': 'Not found.'}, status_code=404)
    use_stingray(None, report_response=error)

    with pytest.raises(RuntimeError, match=r'download scan 14005 json report: HTTP 404'):
        import_scan.get_scan(14005)


def test_get_scan_fails_clearly_on_non_json_response(use_stingray):
    error = FakeResponse(None, status_code=200, text='<html>proxy error</html>')
    use_stingray(None, report_response=error)

    with pytest.raises(RuntimeError, match='response is not JSON'):
        import_scan.get_scan(14005)


def test_get_scan_fails_clearly_when_defects_section_is_missing(use_stingray):
    use_stingray({'detail': 'unexpected payload'})

    with pytest.raises(RuntimeError, match='has no defects section'):
        import_scan.get_scan(14005)


# --- misc ---

def test_get_scan_empty_report(use_stingray):
    use_stingray({'defects': []})

    assert import_scan.get_scan(1) == {'findings': []}


def test_get_scan_result_is_json_serializable(use_stingray):
    fake = use_stingray({'defects': [make_defect()]})

    scan_info = import_scan.get_scan(14005)

    json.dumps(scan_info, ensure_ascii=False)
    assert fake.requested_scan_ids == [14005]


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
        captured.update(url=url, data=data, headers=headers,
                        file_content=files['file'].read())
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
    assert captured['file_content'] == b'{"findings": []}'


# --- CLI arguments ---

BASE_ARGV = ['import_scan.py', '-u', 'https://saas.stingray.example/rest', '-l', 'user',
             '-id', '1', '-dojo', 'https://dojo.example', '-e', '2']


def test_parse_args_reads_secrets_from_env(monkeypatch):
    monkeypatch.setattr(sys, 'argv', BASE_ARGV)
    monkeypatch.setenv('STINGRAY_PASSWORD', 'env-pass')
    monkeypatch.setenv('DOJO_API_KEY', 'env-key')

    args = import_scan.parse_args()

    assert args.password == 'env-pass'
    assert args.dojo_key == 'env-key'


def test_parse_args_cli_secrets_still_work(monkeypatch):
    monkeypatch.setattr(sys, 'argv', BASE_ARGV + ['-p', 'cli-pass', '-key', 'cli-key'])
    monkeypatch.delenv('STINGRAY_PASSWORD', raising=False)
    monkeypatch.delenv('DOJO_API_KEY', raising=False)

    args = import_scan.parse_args()

    assert args.password == 'cli-pass'
    assert args.dojo_key == 'cli-key'


def test_parse_args_requires_password(monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', BASE_ARGV + ['-key', 'cli-key'])
    monkeypatch.delenv('STINGRAY_PASSWORD', raising=False)

    with pytest.raises(SystemExit):
        import_scan.parse_args()
    assert 'STINGRAY_PASSWORD' in capsys.readouterr().err


def test_parse_args_requires_dojo_key(monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', BASE_ARGV + ['-p', 'cli-pass'])
    monkeypatch.delenv('DOJO_API_KEY', raising=False)

    with pytest.raises(SystemExit):
        import_scan.parse_args()
    assert 'DOJO_API_KEY' in capsys.readouterr().err
