import argparse
import json
import logging
import os
import sys

import requests
import urllib3
from mdast_cli_core.api import mDastAPI as mDast

from helpers import get_localization, get_scan_creation_date, severity


def parse_args():
    parser = argparse.ArgumentParser(
        description='get stingray scan results as generic DefectDojo json and import them.')
    parser.add_argument('--url', '-u', type=str, help='System url, should be with /rest,'
                                                      ' example: https://saas.stingray/rest', required=True)
    parser.add_argument('--login', '-l', type=str, help='System login', required=True)
    parser.add_argument('--password', '-p', type=str, default=os.environ.get('STINGRAY_PASSWORD'),
                        help='System password (can also be set via the STINGRAY_PASSWORD env variable)')
    parser.add_argument('--scan_id', '-id', type=int, help='Scan id', required=True)
    parser.add_argument('--file_name', '-file', type=str, help='Custom file name', default='stingray_scan')
    parser.add_argument('--dojo_url', '-dojo', type=str, help='Url to DefectDojo', required=True)
    parser.add_argument('--dojo_key', '-key', type=str, default=os.environ.get('DOJO_API_KEY'),
                        help='DefectDojo api v2 key (can also be set via the DOJO_API_KEY env variable)')
    parser.add_argument('--engagement_id', '-e', type=int, help='DefectDojo engagement id', required=True)
    parser.add_argument('--dojo_environment', '-env', type=str, help='DefectDojo environment', default='',
                        choices=['Default', 'Development', 'Lab', 'Pre-prod', 'Production', 'Staging', 'Test'])
    parser.add_argument('--dojo_min_severity', '-min', type=str, help='DefectDojo minimal severity', default='Info',
                        choices=['Info', 'Low', 'Medium', 'High', 'Critical'])

    arguments = parser.parse_args()

    if not arguments.password:
        parser.error('--password is required (or set the STINGRAY_PASSWORD env variable)')
    if not arguments.dojo_key:
        parser.error('--dojo_key is required (or set the DOJO_API_KEY env variable)')

    return arguments


def api_json(response, action):
    """Fail with a readable message instead of a KeyError deep inside parsing when the API
    returns an error (wrong scan id, no access, expired session) or a non-JSON body."""
    if response.status_code != 200:
        raise RuntimeError(f'Failed to {action}: HTTP {response.status_code} - {response.text[:200]}')
    try:
        return response.json()
    except ValueError:
        raise RuntimeError(f'Failed to {action}: response is not JSON - {response.text[:200]}')


def make_num(value):
    return ''.join([c for c in str(value) if c.isdigit()])


def get_project_issue_id_map(import_scan_id):
    """Map internal dast issue ids to the project issue ids shown in the Stingray UI.

    Needed only for reports of Stingray versions before 2025.5, which do not carry
    the 'project_issue_id' field per defect: there the STG-... number in the defect
    name is the internal dast issue id. One bulk request covers the whole scan.
    """
    listing = api_json(stingray.get_dast_issues(import_scan_id),
                       f'list scan {import_scan_id} issues')
    if listing.get('next'):
        logging.warning('Scan issues listing is paginated beyond 1000 items, '
                        'some defects may fail to resolve')
    return {str(item['id']): item['project_issue']['id']
            for item in listing.get('results', []) if item.get('project_issue')}


def resolve_project_issue_id(issue, project_issue_id_map):
    """Return the project issue id: the STG-... number shown in the Stingray UI.

    Reports of Stingray 2025.5+ carry it in the 'project_issue_id' field, older
    versions need the id map. An unresolvable defect raises instead of guessing,
    so the exported ids always belong to one id namespace.
    """
    if 'project_issue_id' in issue:
        return issue['project_issue_id']
    parsed_id = issue['name'].split('.')[0].replace('STG-', '')
    if parsed_id in project_issue_id_map:
        return project_issue_id_map[parsed_id]
    raise RuntimeError(f'cannot resolve project issue id for defect {parsed_id}')


def build_finding(issue, issue_data_keys, import_scan_id, project_issue_id_map):
    project_issue_id = resolve_project_issue_id(issue, project_issue_id_map)
    cwe_list = issue.get('cwe') or []
    details = issue.get('details') or []
    localization = get_localization(issue_data_keys, details[0]) if details else ''
    # defect name looks like 'STG-777. Insecure Data Storage'
    name_parts = issue['name'].split(' ', 1)
    title = (name_parts[1] if len(name_parts) > 1 else name_parts[0])[:50]
    severity_level = issue.get('severity')
    if severity_level not in severity:
        logging.warning(f'Unknown severity {severity_level!r} of defect {issue["name"]!r}, '
                        f'importing as Info')
    base_url = url.rstrip('/')
    if base_url.endswith('/rest'):
        base_url = base_url[:-len('/rest')]
    issue_link = f"{base_url}/scans/{import_scan_id}/defects?defect={project_issue_id}"
    # the description layout is part of the DefectDojo deduplication hash,
    # do not change it without a strong reason
    return {
        "vuln_id_from_tool": f"{project_issue_id}",
        "cwe": int(make_num(cwe_list[0]) or 0) if cwe_list else 0,
        "title": title,
        "description": f"{issue.get('description', '')}\n"
                       f"\n{localization}\n",
        "severity": severity.get(severity_level, 'Info'),
        "mitigation": f"{issue.get('requirement', '')}",
        "references": f"{issue_link}\n\n{issue.get('recommendations', '')}\n\n"
                      f"CWE list:{'  '.join(map(str, cwe_list))}"
    }


def get_scan(import_scan_id):
    logging.info(f'Collecting scan {import_scan_id} results..')
    issue_data_keys = api_json(stingray.get_localization_issue_data_keys(), 'get localization keys')
    dast_json = api_json(stingray.download_scan_json_result(import_scan_id),
                         f'download scan {import_scan_id} json report')
    if 'defects' not in dast_json:
        raise RuntimeError(f'Scan {import_scan_id} report has no defects section, '
                           f'check the scan id and access rights, got: {str(dast_json)[:200]}')
    dast_issues = dast_json['defects']
    is_old_report = any(isinstance(issue, dict) and 'project_issue_id' not in issue
                        for issue in dast_issues)
    project_issue_id_map = get_project_issue_id_map(import_scan_id) if is_old_report else {}

    findings = []
    for issue in dast_issues:
        label = issue.get('name', '<unnamed>') if isinstance(issue, dict) else repr(issue)[:80]
        try:
            findings.append(build_finding(issue, issue_data_keys, import_scan_id,
                                          project_issue_id_map))
        except Exception as error:
            logging.warning(f'Skipping defect {label!r}: {error.__class__.__name__}: {error}')

    logging.info(f'{len(dast_issues)} issues was found')
    skipped = len(dast_issues) - len(findings)
    if skipped:
        logging.warning(f'{skipped} of {len(dast_issues)} defects were skipped '
                        f'because of the errors above')
    if dast_issues and not findings:
        raise RuntimeError('Every defect of the scan failed to parse, aborting the import: '
                           'an empty import could wrongly close existing DefectDojo findings')

    return {'findings': findings}


def import_scan_to_dojo(file_path):
    headers = {'Authorization': f'Token {dojo_api_key}'}
    data = {
        'engagement': engagement_id,
        'scan_type': 'Generic Findings Import',
        'environment': dojo_environment,
        'minimum_severity': dojo_min_severity,
        'scan_date': get_scan_creation_date(stingray, scan_id),
        'test_title': 'Stingray'
    }
    with open(file_path, 'rb') as report_file:
        return requests.post(f'{dojo_url}/api/v2/import-scan/',
                             data=data, files={'file': report_file}, headers=headers, verify=False)


if __name__ == '__main__':
    # logger
    log_level = logging.INFO
    log_format = "[%(levelname)s] (%(asctime)s): %(message)s"
    logging.basicConfig(level=log_level, format=log_format)
    logging.info('Start importing Stingray scan to DefectDojo')
    urllib3.disable_warnings()

    # arguments
    args = parse_args()
    url = args.url
    login = args.login
    password = args.password
    scan_id = args.scan_id
    dojo_url = args.dojo_url
    dojo_api_key = args.dojo_key
    engagement_id = args.engagement_id
    dojo_environment = args.dojo_environment
    dojo_min_severity = args.dojo_min_severity
    file_name = f'{args.file_name}_{scan_id}_defectDojo_format.json'

    # get scan from sting
    logging.info('Logging in Stingray..')
    stingray = mDast(url, login, password)
    logging.info(f"Logged in as {stingray.current_context['username']}")
    try:
        scan_info = get_scan(scan_id)
    except (RuntimeError, requests.RequestException) as error:
        logging.error(str(error))
        sys.exit(1)
    logging.info('Saving issues to json in generic DefectDojo format...')
    with open(file_name, 'w') as outfile:
        json.dump(scan_info, outfile, sort_keys=False, indent=4, ensure_ascii=False)
    logging.info(f'{file_name} with issues from scan {scan_id} was successfully created')

    # import to dojo
    logging.info(f'Importing scan issues {scan_id} from {file_name} to engagement {engagement_id}')
    try:
        import_dojo_resp = import_scan_to_dojo(file_name)
    except (RuntimeError, requests.RequestException) as error:
        logging.error(str(error))
        sys.exit(1)
    if import_dojo_resp.status_code == 201:
        logging.info('Success!')
    else:
        logging.error(f'Import failed - HTTP {import_dojo_resp.status_code}')
        try:
            logging.error(f'Error - {import_dojo_resp.json()}')
        except ValueError:
            logging.error(f'Error - {import_dojo_resp.text[:500]}')
        sys.exit(1)
